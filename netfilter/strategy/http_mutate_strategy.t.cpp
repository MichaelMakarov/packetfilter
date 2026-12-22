#include "http_mutate_strategy.hpp"

#include "netfilter/memory/memory_allocator.hpp"
#include "netfilter/protocol/checksum_helper.hpp"
#include "netfilter/protocol/http_helper.hpp"
#include "netfilter/protocol/ipv4_helper.hpp"
#include "netfilter/protocol/protocol_number.hpp"
#include "netfilter/protocol/tcp_helper.hpp"

#include <catch2/catch_test_macros.hpp>

#include <array>
#include <cstdint>
#include <cstring>
#include <memory>
#include <string>
#include <string_view>
#include <utility>

namespace netfilter::strategy::test {
namespace {

PacketContext make_ipv4_http_context(memory::MemoryAllocator &allocator, std::string_view http_payload) {
    size_t total_size = protocol::IPv4Helper::k_header_size + protocol::TCPHelper::k_header_size + http_payload.size();

    auto block = allocator.allocate();
    block.resize(total_size);

    uint8_t *ip_hdr  = block.head();
    uint8_t *tcp_hdr = ip_hdr + protocol::IPv4Helper::k_header_size;
    uint8_t *payload = tcp_hdr + protocol::TCPHelper::k_header_size;

    auto src_ip = std::array<uint8_t, 4>{192, 168, 1, 10};
    auto dst_ip = std::array<uint8_t, 4>{93, 184, 216, 34};

    protocol::IPv4Helper::set_hlen(ip_hdr, 5);
    protocol::IPv4Helper::set_total_length(ip_hdr, static_cast<uint16_t>(total_size));
    protocol::IPv4Helper::set_id(ip_hdr, 300);
    protocol::IPv4Helper::set_ttl(ip_hdr, 64);
    protocol::IPv4Helper::set_protocol(ip_hdr, protocol::ProtocolNumber::TCP);
    protocol::IPv4Helper::set_src_address(ip_hdr, src_ip);
    protocol::IPv4Helper::set_dst_address(ip_hdr, dst_ip);
    protocol::IPv4Helper::update_checksum(ip_hdr);

    protocol::TCPHelper::set_src_port(tcp_hdr, 51234);
    protocol::TCPHelper::set_dst_port(tcp_hdr, 80);
    protocol::TCPHelper::set_seq_number(tcp_hdr, 1000);
    protocol::TCPHelper::set_ack_number(tcp_hdr, 1);
    protocol::TCPHelper::set_data_offset(tcp_hdr, 5);
    protocol::TCPHelper::set_flag(tcp_hdr, protocol::TCPHelper::Flag::PSH, true);
    protocol::TCPHelper::set_flag(tcp_hdr, protocol::TCPHelper::Flag::ACK, true);
    protocol::TCPHelper::set_window_size(tcp_hdr, 65535);

    std::memcpy(payload, http_payload.data(), http_payload.size());

    uint16_t tcp_len = static_cast<uint16_t>(protocol::TCPHelper::k_header_size + http_payload.size());
    protocol::TCPHelper::update_checksum_ipv4(tcp_hdr, tcp_len, src_ip, dst_ip);

    auto req = protocol::HTTPHelper::parse_request({payload, http_payload.size()});

    auto ctx   = PacketContext();
    ctx.viewer = protocol::PacketViewer{
        .eth_hdr_p = block.head(),
        .ip_hdr_p  = ip_hdr,
        .l4_hdr_p  = tcp_hdr,
        .l5_hdr_p  = payload,
        .end_p     = block.tail(),
    };
    ctx.block         = std::move(block);
    ctx.is_ipv6       = false;
    ctx.app_protocol  = ApplicationProtocol::HTTP;
    ctx.header_offset = req ? req->header_offset : 0;
    ctx.target_offset = req ? req->host_offset : 0;
    ctx.target_length = req ? req->host.size() : 0;

    return ctx;
}

} // namespace

TEST_CASE("netfilter::strategy::HttpMutateStrategy skips non-HTTP packets") {
    auto allocator = memory::MemoryAllocator(512);
    auto strategy  = HttpMutateStrategy();

    auto ctx         = make_ipv4_http_context(allocator, "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n");
    ctx.app_protocol = ApplicationProtocol::TLS;

    strategy.apply(ctx);

    auto payload =
        std::string(reinterpret_cast<char const *>(ctx.viewer.l5_hdr_p), static_cast<size_t>(ctx.viewer.end_p - ctx.viewer.l5_hdr_p));
    CHECK(payload == "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n");
}

TEST_CASE("netfilter::strategy::HttpMutateStrategy mutates Host header and updates checksums") {
    auto allocator = memory::MemoryAllocator(512);
    auto strategy  = HttpMutateStrategy();

    SECTION("mixes Host casing and removes space after colon") {
        auto   ctx       = make_ipv4_http_context(allocator, "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n");
        size_t orig_size = ctx.block.size();

        strategy.apply(ctx);

        CHECK(ctx.block.size() == orig_size - 1);
        CHECK(static_cast<size_t>(ctx.viewer.end_p - ctx.viewer.eth_hdr_p) == orig_size - 1);

        auto payload =
            std::string(reinterpret_cast<char const *>(ctx.viewer.l5_hdr_p), static_cast<size_t>(ctx.viewer.end_p - ctx.viewer.l5_hdr_p));
        CHECK(payload == "GET / HTTP/1.1\r\nhOsT:example.com\r\n\r\n");

        auto host_slice = std::string(reinterpret_cast<char const *>(ctx.viewer.l5_hdr_p + ctx.target_offset), ctx.target_length);
        CHECK(host_slice == "example.com");

        CHECK(protocol::IPv4Helper::get_total_length(ctx.viewer.ip_hdr_p) == static_cast<uint16_t>(orig_size - 1));
        uint16_t ip_csum = protocol::ChecksumHelper().append({ctx.viewer.ip_hdr_p, protocol::IPv4Helper::k_header_size}).calculate();
        CHECK(ip_csum == 0x0000);

        auto     src_ip   = protocol::IPv4Helper::get_src_address(ctx.viewer.ip_hdr_p);
        auto     dst_ip   = protocol::IPv4Helper::get_dst_address(ctx.viewer.ip_hdr_p);
        uint16_t tcp_len  = static_cast<uint16_t>(ctx.block.size() - protocol::IPv4Helper::k_header_size);
        uint16_t tcp_csum = protocol::ChecksumHelper()
                                .append(src_ip)
                                .append(dst_ip)
                                .append_u16(static_cast<uint16_t>(protocol::ProtocolNumber::TCP))
                                .append_u16(tcp_len)
                                .append({ctx.viewer.l4_hdr_p, tcp_len})
                                .calculate();
        CHECK(tcp_csum == 0x0000);
    }

    SECTION("mixes Host casing when no space follows colon") {
        auto   ctx       = make_ipv4_http_context(allocator, "GET / HTTP/1.1\r\nHost:example.com\r\n\r\n");
        size_t orig_size = ctx.block.size();

        strategy.apply(ctx);

        CHECK(ctx.block.size() == orig_size);
        auto payload =
            std::string(reinterpret_cast<char const *>(ctx.viewer.l5_hdr_p), static_cast<size_t>(ctx.viewer.end_p - ctx.viewer.l5_hdr_p));
        CHECK(payload == "GET / HTTP/1.1\r\nhOsT:example.com\r\n\r\n");
    }
}

} // namespace netfilter::strategy::test

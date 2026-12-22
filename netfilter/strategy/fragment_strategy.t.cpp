#include "fragment_strategy.hpp"

#include "netfilter/protocol/checksum_helper.hpp"
#include "netfilter/protocol/ipv4_helper.hpp"
#include "netfilter/protocol/ipv6_helper.hpp"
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
#include <vector>

namespace netfilter::strategy::test {
namespace {

class RecordingSender final : public SenderInterface {
  public:
    std::vector<memory::MemoryBlock> sent_packets;

    void send(memory::MemoryBlock &&block) override {
        sent_packets.push_back(std::move(block));
    }
};

PacketContext
make_ipv4_tls_context(memory::MemoryAllocator &allocator, std::string_view domain, uint32_t seq_num = 1000, uint16_t ip_id = 200) {
    auto   prefix       = std::string_view("handshake_hdr_");
    auto   suffix       = std::string_view("_trailing_ext");
    size_t payload_size = prefix.size() + domain.size() + suffix.size();
    size_t total_size   = protocol::IPv4Helper::k_header_size + protocol::TCPHelper::k_header_size + payload_size;

    auto block = allocator.allocate();
    block.resize(total_size);

    uint8_t *ip_hdr  = block.head();
    uint8_t *tcp_hdr = ip_hdr + protocol::IPv4Helper::k_header_size;
    uint8_t *payload = tcp_hdr + protocol::TCPHelper::k_header_size;

    auto src_ip = std::array<uint8_t, 4>{192, 168, 1, 10};
    auto dst_ip = std::array<uint8_t, 4>{93, 184, 216, 34};

    protocol::IPv4Helper::set_hlen(ip_hdr, 5);
    protocol::IPv4Helper::set_total_length(ip_hdr, static_cast<uint16_t>(total_size));
    protocol::IPv4Helper::set_id(ip_hdr, ip_id);
    protocol::IPv4Helper::set_ttl(ip_hdr, 64);
    protocol::IPv4Helper::set_protocol(ip_hdr, protocol::ProtocolNumber::TCP);
    protocol::IPv4Helper::set_src_address(ip_hdr, src_ip);
    protocol::IPv4Helper::set_dst_address(ip_hdr, dst_ip);
    protocol::IPv4Helper::update_checksum(ip_hdr);

    protocol::TCPHelper::set_src_port(tcp_hdr, 51234);
    protocol::TCPHelper::set_dst_port(tcp_hdr, 443);
    protocol::TCPHelper::set_seq_number(tcp_hdr, seq_num);
    protocol::TCPHelper::set_ack_number(tcp_hdr, 1);
    protocol::TCPHelper::set_data_offset(tcp_hdr, 5);
    protocol::TCPHelper::set_flag(tcp_hdr, protocol::TCPHelper::Flag::PSH, true);
    protocol::TCPHelper::set_flag(tcp_hdr, protocol::TCPHelper::Flag::ACK, true);
    protocol::TCPHelper::set_window_size(tcp_hdr, 65535);

    std::memcpy(payload, prefix.data(), prefix.size());
    std::memcpy(payload + prefix.size(), domain.data(), domain.size());
    std::memcpy(payload + prefix.size() + domain.size(), suffix.data(), suffix.size());

    uint16_t tcp_len = static_cast<uint16_t>(protocol::TCPHelper::k_header_size + payload_size);
    protocol::TCPHelper::update_checksum_ipv4(tcp_hdr, tcp_len, src_ip, dst_ip);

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
    ctx.app_protocol  = ApplicationProtocol::TLS;
    ctx.target_offset = prefix.size();
    ctx.target_length = domain.size();

    return ctx;
}

PacketContext make_ipv6_http_context(memory::MemoryAllocator &allocator, std::string_view domain, uint32_t seq_num = 5000) {
    auto   prefix       = std::string_view("GET / HTTP/1.1\r\nHost: ");
    auto   suffix       = std::string_view("\r\n\r\n");
    size_t payload_size = prefix.size() + domain.size() + suffix.size();
    size_t total_size   = protocol::IPv6Helper::k_header_size + protocol::TCPHelper::k_header_size + payload_size;

    auto block = allocator.allocate();
    block.resize(total_size);

    uint8_t *ip_hdr  = block.head();
    uint8_t *tcp_hdr = ip_hdr + protocol::IPv6Helper::k_header_size;
    uint8_t *payload = tcp_hdr + protocol::TCPHelper::k_header_size;

    auto src_ip = std::array<uint8_t, 16>{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    auto dst_ip = std::array<uint8_t, 16>{0x26, 0x06, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2};

    uint16_t tcp_len = static_cast<uint16_t>(protocol::TCPHelper::k_header_size + payload_size);

    protocol::IPv6Helper::set_version(ip_hdr);
    protocol::IPv6Helper::set_payload_length(ip_hdr, tcp_len);
    protocol::IPv6Helper::set_next_header(ip_hdr, protocol::ProtocolNumber::TCP);
    protocol::IPv6Helper::set_hop_limit(ip_hdr, 64);
    protocol::IPv6Helper::set_src_address(ip_hdr, src_ip);
    protocol::IPv6Helper::set_dst_address(ip_hdr, dst_ip);

    protocol::TCPHelper::set_src_port(tcp_hdr, 50000);
    protocol::TCPHelper::set_dst_port(tcp_hdr, 80);
    protocol::TCPHelper::set_seq_number(tcp_hdr, seq_num);
    protocol::TCPHelper::set_ack_number(tcp_hdr, 1);
    protocol::TCPHelper::set_data_offset(tcp_hdr, 5);
    protocol::TCPHelper::set_flag(tcp_hdr, protocol::TCPHelper::Flag::PSH, true);
    protocol::TCPHelper::set_flag(tcp_hdr, protocol::TCPHelper::Flag::ACK, true);
    protocol::TCPHelper::set_window_size(tcp_hdr, 32768);

    std::memcpy(payload, prefix.data(), prefix.size());
    std::memcpy(payload + prefix.size(), domain.data(), domain.size());
    std::memcpy(payload + prefix.size() + domain.size(), suffix.data(), suffix.size());

    protocol::TCPHelper::update_checksum_ipv6(tcp_hdr, tcp_len, src_ip, dst_ip);

    auto ctx   = PacketContext();
    ctx.viewer = protocol::PacketViewer{
        .eth_hdr_p = block.head(),
        .ip_hdr_p  = ip_hdr,
        .l4_hdr_p  = tcp_hdr,
        .l5_hdr_p  = payload,
        .end_p     = block.tail(),
    };
    ctx.block         = std::move(block);
    ctx.is_ipv6       = true;
    ctx.app_protocol  = ApplicationProtocol::HTTP;
    ctx.target_offset = prefix.size();
    ctx.target_length = domain.size();

    return ctx;
}

} // namespace

TEST_CASE("netfilter::strategy::FragmentStrategy pass-through cases") {
    auto allocator = memory::MemoryAllocator(512);
    auto sender    = RecordingSender();

    SECTION("forwards original packet untouched when fragments_count is 1") {
        auto   strategy  = FragmentStrategy(allocator, sender, 1);
        auto   ctx       = make_ipv4_tls_context(allocator, "example.com");
        size_t orig_size = ctx.block.size();

        strategy.apply(ctx);

        REQUIRE(sender.sent_packets.size() == 1);
        CHECK(sender.sent_packets[0].size() == orig_size);
        CHECK_FALSE(static_cast<bool>(ctx.block));
    }

    SECTION("forwards original packet untouched when protocol is unknown") {
        auto   strategy  = FragmentStrategy(allocator, sender, 3);
        auto   ctx       = make_ipv4_tls_context(allocator, "example.com");
        size_t orig_size = ctx.block.size();
        ctx.app_protocol = ApplicationProtocol::unknown;

        strategy.apply(ctx);

        REQUIRE(sender.sent_packets.size() == 1);
        CHECK(sender.sent_packets[0].size() == orig_size);
    }
}

TEST_CASE("netfilter::strategy::FragmentStrategy IPv4 SNI splitting") {
    auto allocator = memory::MemoryAllocator(512);
    auto sender    = RecordingSender();
    auto strategy  = FragmentStrategy(allocator, sender, 2);
    auto ctx       = make_ipv4_tls_context(allocator, "youtube.com", 1000, 200);

    auto orig_payload =
        std::string(reinterpret_cast<char const *>(ctx.viewer.l5_hdr_p), static_cast<size_t>(ctx.viewer.end_p - ctx.viewer.l5_hdr_p));

    strategy.apply(ctx);

    REQUIRE(sender.sent_packets.size() == 2);

    size_t   headers_size = protocol::IPv4Helper::k_header_size + protocol::TCPHelper::k_header_size;
    auto     reassembled  = std::string();
    uint32_t expected_seq = 1000;

    for (size_t i = 0; i < sender.sent_packets.size(); ++i) {
        auto          &seg     = sender.sent_packets[i];
        uint8_t const *seg_ip  = seg.head();
        uint8_t const *seg_tcp = seg_ip + protocol::IPv4Helper::k_header_size;
        uint8_t const *seg_l5  = seg_tcp + protocol::TCPHelper::k_header_size;
        size_t         seg_len = seg.size() - headers_size;

        CHECK(protocol::IPv4Helper::get_total_length(seg_ip) == static_cast<uint16_t>(seg.size()));
        CHECK(protocol::IPv4Helper::get_id(seg_ip) == static_cast<uint16_t>(200 + i));
        CHECK(protocol::TCPHelper::get_seq_number(seg_tcp) == expected_seq);

        // PSH flag cleared on non-final fragments, preserved on final fragment
        bool is_last = (i == sender.sent_packets.size() - 1);
        CHECK(protocol::TCPHelper::has_flag(seg_tcp, protocol::TCPHelper::Flag::PSH) == is_last);
        CHECK(protocol::TCPHelper::has_flag(seg_tcp, protocol::TCPHelper::Flag::ACK));

        // Valid IPv4 header checksum
        uint16_t ip_csum = protocol::ChecksumHelper().append({seg_ip, protocol::IPv4Helper::k_header_size}).calculate();
        CHECK(ip_csum == 0x0000);

        // Valid TCP checksum
        auto     src_ip   = protocol::IPv4Helper::get_src_address(seg_ip);
        auto     dst_ip   = protocol::IPv4Helper::get_dst_address(seg_ip);
        uint16_t tcp_len  = static_cast<uint16_t>(seg.size() - protocol::IPv4Helper::k_header_size);
        uint16_t tcp_csum = protocol::ChecksumHelper()
                                .append(src_ip)
                                .append(dst_ip)
                                .append_u16(static_cast<uint16_t>(protocol::ProtocolNumber::TCP))
                                .append_u16(tcp_len)
                                .append({seg_tcp, tcp_len})
                                .calculate();
        CHECK(tcp_csum == 0x0000);
        reassembled.append(reinterpret_cast<char const *>(seg_l5), seg_len);
        expected_seq += static_cast<uint32_t>(seg_len);
    }
    // Reassembled payload matches original byte-for-byte
    CHECK(reassembled == orig_payload);
    // First fragment ends right inside the SNI ("youtube.com" -> split in the middle)
    size_t first_payload_len = sender.sent_packets[0].size() - headers_size;
    CHECK(first_payload_len == ctx.target_offset + ctx.target_length / 2);
}

TEST_CASE("netfilter::strategy::FragmentStrategy multi-fragment IPv6 splitting") {
    auto allocator = memory::MemoryAllocator(512);
    auto sender    = RecordingSender();
    auto strategy  = FragmentStrategy(allocator, sender, 3);
    auto ctx       = make_ipv6_http_context(allocator, "example.org", 5000);
    auto orig_payload =
        std::string(reinterpret_cast<char const *>(ctx.viewer.l5_hdr_p), static_cast<size_t>(ctx.viewer.end_p - ctx.viewer.l5_hdr_p));
    strategy.apply(ctx);
    REQUIRE(sender.sent_packets.size() == 3);
    size_t   headers_size = protocol::IPv6Helper::k_header_size + protocol::TCPHelper::k_header_size;
    auto     reassembled  = std::string();
    uint32_t expected_seq = 5000;
    for (size_t i = 0; i < sender.sent_packets.size(); ++i) {
        auto          &seg     = sender.sent_packets[i];
        uint8_t const *seg_ip  = seg.head();
        uint8_t const *seg_tcp = seg_ip + protocol::IPv6Helper::k_header_size;
        uint8_t const *seg_l5  = seg_tcp + protocol::TCPHelper::k_header_size;
        size_t         seg_len = seg.size() - headers_size;
        uint16_t       tcp_len = static_cast<uint16_t>(seg.size() - protocol::IPv6Helper::k_header_size);
        CHECK(protocol::IPv6Helper::get_payload_length(seg_ip) == tcp_len);
        CHECK(protocol::TCPHelper::get_seq_number(seg_tcp) == expected_seq);
        auto     src_ip   = protocol::IPv6Helper::get_src_address(seg_ip);
        auto     dst_ip   = protocol::IPv6Helper::get_dst_address(seg_ip);
        uint16_t tcp_csum = protocol::ChecksumHelper()
                                .append(src_ip)
                                .append(dst_ip)
                                .append_u32(tcp_len)
                                .append_u32(static_cast<uint32_t>(protocol::ProtocolNumber::TCP))
                                .append({seg_tcp, tcp_len})
                                .calculate();
        CHECK(tcp_csum == 0x0000);
        reassembled.append(reinterpret_cast<char const *>(seg_l5), seg_len);
        expected_seq += static_cast<uint32_t>(seg_len);
    }
    CHECK(reassembled == orig_payload);
}

} // namespace netfilter::strategy::test
#include "fake_packet_strategy.hpp"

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
    std::vector<std::vector<uint8_t>> sent_packets;

    void send(memory::MemoryBlock &&block) override {
        sent_packets.emplace_back(block.head(), block.tail());
    }
};

PacketContext make_ipv4_tls_context(memory::MemoryAllocator &allocator, std::string_view domain, uint16_t ip_id = 100) {
    auto   prefix       = std::string_view("prefix_");
    auto   suffix       = std::string_view("_suffix");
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
    protocol::TCPHelper::set_seq_number(tcp_hdr, 1000);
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

PacketContext make_ipv6_http_context(memory::MemoryAllocator &allocator, std::string_view domain) {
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
    protocol::TCPHelper::set_seq_number(tcp_hdr, 2000);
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

TEST_CASE("netfilter::strategy::FakePacketStrategy no-op conditions") {
    auto allocator = memory::MemoryAllocator(512);
    auto sender    = RecordingSender();

    SECTION("emits nothing when fake_count is 0") {
        auto strategy = FakePacketStrategy(allocator, sender, 0);
        auto ctx      = make_ipv4_tls_context(allocator, "example.com");

        strategy.apply(ctx);

        CHECK(sender.sent_packets.empty());
        CHECK(static_cast<bool>(ctx.block));
    }

    SECTION("emits nothing when application protocol is unknown") {
        auto strategy    = FakePacketStrategy(allocator, sender, 3);
        auto ctx         = make_ipv4_tls_context(allocator, "example.com");
        ctx.app_protocol = ApplicationProtocol::unknown;

        strategy.apply(ctx);

        CHECK(sender.sent_packets.empty());
    }
}

TEST_CASE("netfilter::strategy::FakePacketStrategy IPv4 decoy generation") {
    auto allocator = memory::MemoryAllocator(512);
    auto sender    = RecordingSender();
    auto strategy  = FakePacketStrategy(allocator, sender, 2, 4);
    auto ctx       = make_ipv4_tls_context(allocator, "youtube.com", 500);

    strategy.apply(ctx);

    REQUIRE(sender.sent_packets.size() == 2);

    uint8_t const *orig_l5 = ctx.viewer.l5_hdr_p;
    CHECK(std::string(reinterpret_cast<char const *>(orig_l5 + ctx.target_offset), ctx.target_length) == "youtube.com");
    CHECK(protocol::IPv4Helper::get_ttl(ctx.viewer.ip_hdr_p) == 64);

    for (size_t i = 0; i < sender.sent_packets.size(); ++i) {
        auto          &fake     = sender.sent_packets[i];
        uint8_t const *fake_ip  = fake.data();
        uint8_t const *fake_tcp = fake_ip + protocol::IPv4Helper::k_header_size;
        uint8_t const *fake_l5  = fake_tcp + protocol::TCPHelper::k_header_size;

        CHECK(protocol::IPv4Helper::get_ttl(fake_ip) == 4);
        CHECK(protocol::IPv4Helper::get_id(fake_ip) == static_cast<uint16_t>(500 + i + 1));

        uint16_t ip_csum_verify = protocol::ChecksumHelper().append({fake_ip, protocol::IPv4Helper::k_header_size}).calculate();
        CHECK(ip_csum_verify == 0x0000);

        auto overwritten = std::string(reinterpret_cast<char const *>(fake_l5 + ctx.target_offset), ctx.target_length);
        CHECK(overwritten == "aaaaaaaaaaa");
        CHECK(std::string(reinterpret_cast<char const *>(fake_l5), 7) == "prefix_");

        auto     src_ip          = protocol::IPv4Helper::get_src_address(fake_ip);
        auto     dst_ip          = protocol::IPv4Helper::get_dst_address(fake_ip);
        uint16_t tcp_len         = static_cast<uint16_t>(fake.size() - protocol::IPv4Helper::k_header_size);
        uint16_t tcp_csum_verify = protocol::ChecksumHelper()
                                       .append(src_ip)
                                       .append(dst_ip)
                                       .append_u16(static_cast<uint16_t>(protocol::ProtocolNumber::TCP))
                                       .append_u16(tcp_len)
                                       .append({fake_tcp, tcp_len})
                                       .calculate();
        CHECK(tcp_csum_verify != 0x0000);
    }
}

TEST_CASE("netfilter::strategy::FakePacketStrategy adaptive TTL from ConnectionState") {
    auto allocator = memory::MemoryAllocator(512);
    auto sender    = RecordingSender();
    auto strategy  = FakePacketStrategy(allocator, sender, 1, 3);

    SECTION("sets fake TTL to estimated_hop - 1") {
        auto ctx       = make_ipv4_tls_context(allocator, "example.com");
        ctx.conn_state = filter::ConnectionState{.server_ttl = 52, .estimated_hop = 12};

        strategy.apply(ctx);

        REQUIRE(sender.sent_packets.size() == 1);
        CHECK(protocol::IPv4Helper::get_ttl(sender.sent_packets[0].data()) == 11);
    }

    SECTION("clamps fake TTL to minimum 1 when estimated_hop is 1") {
        auto ctx       = make_ipv4_tls_context(allocator, "example.com");
        ctx.conn_state = filter::ConnectionState{.server_ttl = 63, .estimated_hop = 1};
        strategy.apply(ctx);
        REQUIRE(sender.sent_packets.size() == 1);
        CHECK(protocol::IPv4Helper::get_ttl(sender.sent_packets[0].data()) == 1);
    }
}

TEST_CASE("netfilter::strategy::FakePacketStrategy IPv6 decoy generation") {
    auto allocator = memory::MemoryAllocator(512);
    auto sender    = RecordingSender();
    auto strategy  = FakePacketStrategy(allocator, sender, 1, 5);
    auto ctx       = make_ipv6_http_context(allocator, "example.org");
    ctx.conn_state = filter::ConnectionState{.server_ttl = 57, .estimated_hop = 7};
    strategy.apply(ctx);
    REQUIRE(sender.sent_packets.size() == 1);
    auto          &fake     = sender.sent_packets[0];
    uint8_t const *fake_ip  = fake.data();
    uint8_t const *fake_tcp = fake_ip + protocol::IPv6Helper::k_header_size;
    uint8_t const *fake_l5  = fake_tcp + protocol::TCPHelper::k_header_size;
    CHECK(protocol::IPv6Helper::get_hop_limit(fake_ip) == 6);
    auto overwritten = std::string(reinterpret_cast<char const *>(fake_l5 + ctx.target_offset), ctx.target_length);
    CHECK(overwritten == "aaaaaaaaaaa");
    auto     src_ip          = protocol::IPv6Helper::get_src_address(fake_ip);
    auto     dst_ip          = protocol::IPv6Helper::get_dst_address(fake_ip);
    uint32_t tcp_len         = static_cast<uint32_t>(fake.size() - protocol::IPv6Helper::k_header_size);
    uint16_t tcp_csum_verify = protocol::ChecksumHelper()
                                   .append(src_ip)
                                   .append(dst_ip)
                                   .append_u32(tcp_len)
                                   .append_u32(static_cast<uint32_t>(protocol::ProtocolNumber::TCP))
                                   .append({fake_tcp, tcp_len})
                                   .calculate();
    CHECK(tcp_csum_verify != 0x0000);
}
} // namespace netfilter::strategy::test

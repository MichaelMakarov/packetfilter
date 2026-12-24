#include "packet_processor.hpp"

#include "netfilter/protocol/checksum_helper.hpp"
#include "netfilter/protocol/ipv4_helper.hpp"
#include "netfilter/protocol/protocol_number.hpp"
#include "netfilter/protocol/tcp_helper.hpp"
#include "netfilter/protocol/tls_extension.hpp"
#include "netfilter/protocol/tls_helper.hpp"

#include <catch2/catch_test_macros.hpp>

#include <array>
#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace netfilter::processor::test {
namespace {

class RecordingSender final : public strategy::SenderInterface {
  public:
    std::vector<memory::MemoryBlock> sent_packets;

    void send(memory::MemoryBlock &&block) override {
        sent_packets.push_back(std::move(block));
    }
};

void append_u16(std::vector<uint8_t> &buf, uint16_t val) {
    buf.push_back(static_cast<uint8_t>((val >> 8) & 0xff));
    buf.push_back(static_cast<uint8_t>(val & 0xff));
}

void append_u24(std::vector<uint8_t> &buf, uint32_t val) {
    buf.push_back(static_cast<uint8_t>((val >> 16) & 0xff));
    buf.push_back(static_cast<uint8_t>((val >> 8) & 0xff));
    buf.push_back(static_cast<uint8_t>(val & 0xff));
}

std::vector<uint8_t> build_tls_client_hello(std::string_view sni) {
    uint16_t sni_len  = static_cast<uint16_t>(sni.size());
    uint16_t list_len = static_cast<uint16_t>(3 + sni_len);
    uint16_t ext_len  = static_cast<uint16_t>(2 + list_len);

    auto extensions = std::vector<uint8_t>();
    append_u16(extensions, static_cast<uint16_t>(protocol::TLSExtension::server_name));
    append_u16(extensions, ext_len);
    append_u16(extensions, list_len);
    extensions.push_back(protocol::TLSHelper::k_sni_name_type_host_name);
    append_u16(extensions, sni_len);
    extensions.insert(extensions.end(), sni.begin(), sni.end());

    auto body = std::vector<uint8_t>();
    body.push_back(0x03);
    body.push_back(0x03);
    body.resize(body.size() + 32, 0xAA);
    body.push_back(0); // empty session ID
    append_u16(body, 2);
    append_u16(body, 0x1301);
    body.push_back(1);
    body.push_back(0x00);
    append_u16(body, static_cast<uint16_t>(extensions.size()));
    body.insert(body.end(), extensions.begin(), extensions.end());

    auto payload = std::vector<uint8_t>();
    payload.push_back(protocol::TLSHelper::k_record_type_handshake);
    payload.push_back(0x03);
    payload.push_back(0x01);
    append_u16(payload, static_cast<uint16_t>(4 + body.size()));
    payload.push_back(protocol::TLSHelper::k_handshake_client_hello);
    append_u24(payload, static_cast<uint32_t>(body.size()));
    payload.insert(payload.end(), body.begin(), body.end());

    return payload;
}

memory::MemoryBlock build_ipv4_tcp_packet(memory::MemoryAllocator      &allocator,
                                          std::array<uint8_t, 4> const &src_ip,
                                          std::array<uint8_t, 4> const &dst_ip,
                                          uint16_t                      src_port,
                                          uint16_t                      dst_port,
                                          uint8_t                       ttl,
                                          uint8_t                       tcp_flags,
                                          std::span<uint8_t const>      payload = {}) {
    size_t total_size = protocol::IPv4Helper::k_header_size + protocol::TCPHelper::k_header_size + payload.size();

    auto block = allocator.allocate();
    block.resize(total_size);

    uint8_t *ip_hdr_p  = block.head();
    uint8_t *tcp_hdr_p = ip_hdr_p + protocol::IPv4Helper::k_header_size;
    uint8_t *l5_hdr_p  = tcp_hdr_p + protocol::TCPHelper::k_header_size;

    protocol::IPv4Helper::set_hlen(ip_hdr_p, 5);
    protocol::IPv4Helper::set_total_length(ip_hdr_p, static_cast<uint16_t>(total_size));
    protocol::IPv4Helper::set_id(ip_hdr_p, 100);
    protocol::IPv4Helper::set_ttl(ip_hdr_p, ttl);
    protocol::IPv4Helper::set_protocol(ip_hdr_p, protocol::ProtocolNumber::TCP);
    protocol::IPv4Helper::set_src_address(ip_hdr_p, src_ip);
    protocol::IPv4Helper::set_dst_address(ip_hdr_p, dst_ip);
    protocol::IPv4Helper::update_checksum(ip_hdr_p);

    protocol::TCPHelper::set_src_port(tcp_hdr_p, src_port);
    protocol::TCPHelper::set_dst_port(tcp_hdr_p, dst_port);
    protocol::TCPHelper::set_seq_number(tcp_hdr_p, 1000);
    protocol::TCPHelper::set_ack_number(tcp_hdr_p, 1);
    protocol::TCPHelper::set_data_offset(tcp_hdr_p, 5);
    protocol::TCPHelper::set_flags(tcp_hdr_p, tcp_flags);
    protocol::TCPHelper::set_window_size(tcp_hdr_p, 65535);

    if (!payload.empty()) {
        std::memcpy(l5_hdr_p, payload.data(), payload.size());
    }

    uint16_t tcp_len = static_cast<uint16_t>(protocol::TCPHelper::k_header_size + payload.size());
    protocol::TCPHelper::update_checksum_ipv4(tcp_hdr_p, tcp_len, src_ip, dst_ip);

    return block;
}

} // namespace

TEST_CASE("netfilter::processor::PacketProcessor pass-through rules") {
    auto allocator = memory::MemoryAllocator(1024);
    auto sender    = RecordingSender();

    auto client_ip = std::array<uint8_t, 4>{192, 168, 1, 10};
    auto server_ip = std::array<uint8_t, 4>{93, 184, 216, 34};

    auto    tls_payload = build_tls_client_hello("youtube.com");
    uint8_t psh_ack     = static_cast<uint8_t>(protocol::TCPHelper::Flag::PSH) | static_cast<uint8_t>(protocol::TCPHelper::Flag::ACK);

    SECTION("forwards untouched when domain list is empty") {
        auto config            = ProcessorConfig();
        config.fake_count      = 2;
        config.fragments_count = 2;

        auto   processor = PacketProcessor(std::move(config), allocator, sender);
        auto   pkt       = build_ipv4_tcp_packet(allocator, client_ip, server_ip, 50000, 443, 64, psh_ack, tls_payload);
        size_t orig_sz   = pkt.size();

        processor.process(std::move(pkt), true);

        REQUIRE(sender.sent_packets.size() == 1);
        CHECK(sender.sent_packets[0].size() == orig_sz);
    }

    SECTION("forwards untouched when domain is not in allowlist") {
        auto config            = ProcessorConfig();
        config.fake_count      = 2;
        config.fragments_count = 2;
        config.domains.add("youtube.com");

        auto   processor     = PacketProcessor(std::move(config), allocator, sender);
        auto   other_payload = build_tls_client_hello("example.com");
        auto   pkt           = build_ipv4_tcp_packet(allocator, client_ip, server_ip, 50000, 443, 64, psh_ack, other_payload);
        size_t orig_sz       = pkt.size();

        processor.process(std::move(pkt), true);

        REQUIRE(sender.sent_packets.size() == 1);
        CHECK(sender.sent_packets[0].size() == orig_sz);
    }
}

TEST_CASE("netfilter::processor::PacketProcessor full TLS handshake flow with adaptive TTL") {
    auto allocator = memory::MemoryAllocator(1024);
    auto sender    = RecordingSender();

    auto config            = ProcessorConfig();
    config.fake_count      = 1;
    config.fragments_count = 2;
    config.domains.add("youtube.com");

    auto processor = PacketProcessor(std::move(config), allocator, sender);

    auto client_ip = std::array<uint8_t, 4>{192, 168, 1, 10};
    auto server_ip = std::array<uint8_t, 4>{93, 184, 216, 34};

    // 1. Inbound SYN-ACK from server with TTL = 53 (64 - 53 = 11 hops -> adaptive fake TTL = 10)
    uint8_t syn_ack = static_cast<uint8_t>(protocol::TCPHelper::Flag::SYN) | static_cast<uint8_t>(protocol::TCPHelper::Flag::ACK);
    auto    inbound = build_ipv4_tcp_packet(allocator, server_ip, client_ip, 443, 51234, 53, syn_ack);

    processor.process(std::move(inbound), false);
    REQUIRE(sender.sent_packets.size() == 1);
    sender.sent_packets.clear();

    // 2. Outbound TLS ClientHello to "https://youtube.com" -> emits 1 fake packet + 2 split fragments = 3 packets
    auto    tls_payload = build_tls_client_hello("www"
                                                 ".youtube.com");
    uint8_t psh_ack     = static_cast<uint8_t>(protocol::TCPHelper::Flag::PSH) | static_cast<uint8_t>(protocol::TCPHelper::Flag::ACK);
    auto    outbound    = build_ipv4_tcp_packet(allocator, client_ip, server_ip, 51234, 443, 64, psh_ack, tls_payload);

    processor.process(std::move(outbound), true);

    REQUIRE(sender.sent_packets.size() == 3);

    // Packet 0: Decoy with adaptive TTL = 10 and corrupted TCP checksum
    uint8_t const *fake_ip_p  = sender.sent_packets[0].head();
    uint8_t const *fake_tcp_p = fake_ip_p + protocol::IPv4Helper::k_header_size;
    CHECK(protocol::IPv4Helper::get_ttl(fake_ip_p) == 10);

    uint16_t fake_tcp_len = static_cast<uint16_t>(sender.sent_packets[0].size() - protocol::IPv4Helper::k_header_size);
    uint16_t fake_csum    = protocol::ChecksumHelper()
                                .append(client_ip)
                                .append(server_ip)
                                .append_u16(static_cast<uint16_t>(protocol::ProtocolNumber::TCP))
                                .append_u16(fake_tcp_len)
                                .append({fake_tcp_p, fake_tcp_len})
                                .calculate();
    CHECK(fake_csum != 0x0000);

    // Packets 1 & 2: Valid split TLS fragments
    CHECK(protocol::IPv4Helper::get_ttl(sender.sent_packets[1].head()) == 64);

    CHECK(protocol::IPv4Helper::get_ttl(sender.sent_packets[2].head()) == 64);
    size_t headers_size              = protocol::IPv4Helper::k_header_size + protocol::TCPHelper::k_header_size;
    size_t total_reassembled_payload = (sender.sent_packets[1].size() - headers_size) + (sender.sent_packets[2].size() - headers_size);
    CHECK(total_reassembled_payload == tls_payload.size());
}

TEST_CASE("netfilter::processor::PacketProcessor HTTP mutation + fragmentation") {
    auto allocator         = memory::MemoryAllocator(1024);
    auto sender            = RecordingSender();
    auto config            = ProcessorConfig();
    config.fake_count      = 0;
    config.fragments_count = 2;
    config.mutate_http     = true;
    config.domains.add("example.com");
    auto    processor  = PacketProcessor(std::move(config), allocator, sender);
    auto    client_ip  = std::array<uint8_t, 4>{192, 168, 1, 10};
    auto    server_ip  = std::array<uint8_t, 4>{93, 184, 216, 34};
    auto    http_str   = std::string_view("GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n");
    auto    http_bytes = std::span<uint8_t const>(reinterpret_cast<uint8_t const *>(http_str.data()), http_str.size());
    uint8_t psh_ack    = static_cast<uint8_t>(protocol::TCPHelper::Flag::PSH) | static_cast<uint8_t>(protocol::TCPHelper::Flag::ACK);
    auto    outbound   = build_ipv4_tcp_packet(allocator, client_ip, server_ip, 52000, 80, 64, psh_ack, http_bytes);
    processor.process(std::move(outbound), true);
    REQUIRE(sender.sent_packets.size() == 2);
    size_t headers_size = protocol::IPv4Helper::k_header_size + protocol::TCPHelper::k_header_size;
    auto   reassembled  = std::string();
    for (auto const &seg : sender.sent_packets) {
        reassembled.append(reinterpret_cast<char const *>(seg.head() + headers_size), seg.size() - headers_size);
    }
    CHECK(reassembled == "GET /index.html HTTP/1.1\r\nhOsT:example.com\r\n\r\n");
}

} // namespace netfilter::processor::test

#include "tcp_helper.hpp"

#include <catch2/catch_test_macros.hpp>

#include <array>
#include <cstdint>
#include <vector>

namespace netfilter::protocol::test {

TEST_CASE("netfilter::protocol::TCPHelper ports and sequence numbers") {
    auto header = std::array<uint8_t, 20>{};

    TCPHelper::set_src_port(header.data(), 54321);
    TCPHelper::set_dst_port(header.data(), 443);
    TCPHelper::set_seq_number(header.data(), 0x11223344);
    TCPHelper::set_ack_number(header.data(), 0xAABBCCDD);

    CHECK(TCPHelper::get_src_port(header.data()) == 54321);
    CHECK(TCPHelper::get_dst_port(header.data()) == 443);
    CHECK(TCPHelper::get_seq_number(header.data()) == 0x11223344);
    CHECK(TCPHelper::get_ack_number(header.data()) == 0xAABBCCDD);
}

TEST_CASE("netfilter::protocol::TCPHelper data offset and header size") {
    auto header = std::array<uint8_t, 20>{};
    header[12]  = 0x0F; // preserve lower 4 reserved bits

    TCPHelper::set_data_offset(header.data(), 5);
    CHECK(TCPHelper::get_data_offset(header.data()) == 5);
    CHECK(TCPHelper::get_header_size(header.data()) == 20);
    CHECK((header[12] & 0x0F) == 0x0F);

    TCPHelper::set_data_offset(header.data(), 8);
    CHECK(TCPHelper::get_data_offset(header.data()) == 8);
    CHECK(TCPHelper::get_header_size(header.data()) == 32);
}

TEST_CASE("netfilter::protocol::TCPHelper flags") {
    auto header = std::array<uint8_t, 20>{};

    SECTION("sets and reads individual flags") {
        TCPHelper::set_flag(header.data(), TCPHelper::Flag::SYN, true);
        CHECK(TCPHelper::has_flag(header.data(), TCPHelper::Flag::SYN));
        CHECK_FALSE(TCPHelper::has_flag(header.data(), TCPHelper::Flag::ACK));

        TCPHelper::set_flag(header.data(), TCPHelper::Flag::ACK, true);
        CHECK(TCPHelper::has_flag(header.data(), TCPHelper::Flag::SYN));
        CHECK(TCPHelper::has_flag(header.data(), TCPHelper::Flag::ACK));

        TCPHelper::set_flag(header.data(), TCPHelper::Flag::SYN, false);
        CHECK_FALSE(TCPHelper::has_flag(header.data(), TCPHelper::Flag::SYN));
        CHECK(TCPHelper::has_flag(header.data(), TCPHelper::Flag::ACK));
    }

    SECTION("sets and gets raw flags byte") {
        uint8_t psh_ack = static_cast<uint8_t>(TCPHelper::Flag::PSH) | static_cast<uint8_t>(TCPHelper::Flag::ACK);
        TCPHelper::set_flags(header.data(), psh_ack);

        CHECK(TCPHelper::get_flags(header.data()) == psh_ack);
        CHECK(TCPHelper::has_flag(header.data(), TCPHelper::Flag::PSH));
        CHECK(TCPHelper::has_flag(header.data(), TCPHelper::Flag::ACK));
        CHECK_FALSE(TCPHelper::has_flag(header.data(), TCPHelper::Flag::FIN));
    }
}

TEST_CASE("netfilter::protocol::TCPHelper window size, checksum, and urgent pointer") {
    auto header = std::array<uint8_t, 20>{};

    TCPHelper::set_window_size(header.data(), 65535);
    TCPHelper::set_checksum(header.data(), 0xBEEF);
    TCPHelper::set_urgent_pointer(header.data(), 0x0010);

    CHECK(TCPHelper::get_window_size(header.data()) == 65535);
    CHECK(TCPHelper::get_checksum(header.data()) == 0xBEEF);
    CHECK(TCPHelper::get_urgent_pointer(header.data()) == 0x0010);
}

TEST_CASE("netfilter::protocol::TCPHelper update_checksum_ipv4") {
    auto src_ip = std::array<uint8_t, 4>{0xC0, 0xA8, 0x01, 0x01}; // 192.168.1.1
    auto dst_ip = std::array<uint8_t, 4>{0xC0, 0xA8, 0x01, 0x02}; // 192.168.1.2

    SECTION("computes valid checksum with zero-length payload (SYN packet)") {
        auto packet = std::array<uint8_t, 20>{};
        TCPHelper::set_src_port(packet.data(), 12345);
        TCPHelper::set_dst_port(packet.data(), 443);
        TCPHelper::set_seq_number(packet.data(), 1000);
        TCPHelper::set_ack_number(packet.data(), 0);
        TCPHelper::set_data_offset(packet.data(), 5);
        TCPHelper::set_flag(packet.data(), TCPHelper::Flag::SYN, true);
        TCPHelper::set_window_size(packet.data(), 64240);
        TCPHelper::set_checksum(packet.data(), 0xFFFF);

        TCPHelper::update_checksum_ipv4(packet.data(), static_cast<uint16_t>(packet.size()), src_ip, dst_ip);

        uint16_t verification = ChecksumHelper()
                                    .append(src_ip)
                                    .append(dst_ip)
                                    .append_u16(static_cast<uint16_t>(ProtocolNumber::TCP))
                                    .append_u16(static_cast<uint16_t>(packet.size()))
                                    .append(packet)
                                    .calculate();
        CHECK(verification == 0x0000);
    }

    SECTION("computes valid checksum with even-length non-zero payload") {
        auto packet = std::vector<uint8_t>(20 + 6, 0);
        TCPHelper::set_src_port(packet.data(), 50000);
        TCPHelper::set_dst_port(packet.data(), 80);
        TCPHelper::set_seq_number(packet.data(), 1);
        TCPHelper::set_ack_number(packet.data(), 1);
        TCPHelper::set_data_offset(packet.data(), 5);
        TCPHelper::set_flag(packet.data(), TCPHelper::Flag::PSH, true);
        TCPHelper::set_flag(packet.data(), TCPHelper::Flag::ACK, true);
        TCPHelper::set_window_size(packet.data(), 32768);

        packet[20] = 'G';
        packet[21] = 'E';
        packet[22] = 'T';
        packet[23] = ' ';
        packet[24] = '/';
        packet[25] = '\n';

        TCPHelper::update_checksum_ipv4(packet.data(), static_cast<uint16_t>(packet.size()), src_ip, dst_ip);

        uint16_t verification = ChecksumHelper()
                                    .append(src_ip)
                                    .append(dst_ip)
                                    .append_u16(static_cast<uint16_t>(ProtocolNumber::TCP))
                                    .append_u16(static_cast<uint16_t>(packet.size()))
                                    .append(packet)
                                    .calculate();
        CHECK(verification == 0x0000);
    }

    SECTION("computes valid checksum with odd-length non-zero payload") {
        auto packet = std::vector<uint8_t>(20 + 5, 0);
        TCPHelper::set_src_port(packet.data(), 50000);
        TCPHelper::set_dst_port(packet.data(), 443);
        TCPHelper::set_seq_number(packet.data(), 42);
        TCPHelper::set_ack_number(packet.data(), 99);
        TCPHelper::set_data_offset(packet.data(), 5);
        TCPHelper::set_flag(packet.data(), TCPHelper::Flag::PSH, true);
        TCPHelper::set_flag(packet.data(), TCPHelper::Flag::ACK, true);
        TCPHelper::set_window_size(packet.data(), 16384);

        packet[20] = 0x16;
        packet[21] = 0x03;
        packet[22] = 0x01;
        packet[23] = 0x00;
        packet[24] = 0xF1;

        TCPHelper::update_checksum_ipv4(packet.data(), static_cast<uint16_t>(packet.size()), src_ip, dst_ip);

        uint16_t verification = ChecksumHelper()
                                    .append(src_ip)
                                    .append(dst_ip)
                                    .append_u16(static_cast<uint16_t>(ProtocolNumber::TCP))
                                    .append_u16(static_cast<uint16_t>(packet.size()))
                                    .append(packet)
                                    .calculate();
        CHECK(verification == 0x0000);
    }
}

TEST_CASE("netfilter::protocol::TCPHelper update_checksum_ipv6") {
    auto src_ip = std::array<uint8_t, 16>{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    auto dst_ip = std::array<uint8_t, 16>{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2};

    SECTION("computes valid checksum with zero-length payload") {
        auto packet = std::array<uint8_t, 20>{};
        TCPHelper::set_src_port(packet.data(), 44321);
        TCPHelper::set_dst_port(packet.data(), 443);
        TCPHelper::set_seq_number(packet.data(), 500);
        TCPHelper::set_data_offset(packet.data(), 5);
        TCPHelper::set_flag(packet.data(), TCPHelper::Flag::SYN, true);
        TCPHelper::set_window_size(packet.data(), 65535);
        TCPHelper::set_checksum(packet.data(), 0x1234);

        TCPHelper::update_checksum_ipv6(packet.data(), static_cast<uint32_t>(packet.size()), src_ip, dst_ip);

        uint16_t verification = ChecksumHelper()
                                    .append(src_ip)
                                    .append(dst_ip)
                                    .append_u32(static_cast<uint32_t>(packet.size()))
                                    .append_u32(static_cast<uint32_t>(ProtocolNumber::TCP))
                                    .append(packet)
                                    .calculate();
        CHECK(verification == 0x0000);
    }

    SECTION("computes valid checksum with odd-length non-zero payload") {
        auto packet = std::vector<uint8_t>(20 + 7, 0);
        TCPHelper::set_src_port(packet.data(), 44321);
        TCPHelper::set_dst_port(packet.data(), 443);
        TCPHelper::set_seq_number(packet.data(), 501);
        TCPHelper::set_ack_number(packet.data(), 1);
        TCPHelper::set_data_offset(packet.data(), 5);
        TCPHelper::set_flag(packet.data(), TCPHelper::Flag::PSH, true);
        TCPHelper::set_flag(packet.data(), TCPHelper::Flag::ACK, true);
        TCPHelper::set_window_size(packet.data(), 65535);

        packet[20] = 0x16;
        packet[21] = 0x03;
        packet[22] = 0x03;
        packet[23] = 0x00;
        packet[24] = 0x02;
        packet[25] = 0x01;
        packet[26] = 0x00;

        TCPHelper::update_checksum_ipv6(packet.data(), static_cast<uint32_t>(packet.size()), src_ip, dst_ip);

        uint16_t verification = ChecksumHelper()
                                    .append(src_ip)
                                    .append(dst_ip)
                                    .append_u32(static_cast<uint32_t>(packet.size()))
                                    .append_u32(static_cast<uint32_t>(ProtocolNumber::TCP))
                                    .append(packet)
                                    .calculate();
        CHECK(verification == 0x0000);
    }
}

} // namespace netfilter::protocol::test

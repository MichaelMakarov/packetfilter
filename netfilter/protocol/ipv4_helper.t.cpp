#include "ipv4_helper.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <array>
#include <cstdint>

namespace netfilter::protocol::test {

TEST_CASE("netfilter::protocol::IPv4Helper version and header length") {
    auto header = std::array<uint8_t, 20>{};

    SECTION("sets version 4 and IHL simultaneously") {
        IPv4Helper::set_hlen(header.data(), 5);

        CHECK(IPv4Helper::check_version(header.data()));
        CHECK(IPv4Helper::get_hlen(header.data()) == 5);
        CHECK(IPv4Helper::get_header_size(header.data()) == 20);
        CHECK(header[0] == 0x45);
    }

    SECTION("supports IPv4 header with options (IHL > 5)") {
        IPv4Helper::set_hlen(header.data(), 8);

        CHECK(IPv4Helper::check_version(header.data()));
        CHECK(IPv4Helper::get_hlen(header.data()) == 8);
        CHECK(IPv4Helper::get_header_size(header.data()) == 32);
    }

    SECTION("detects non-IPv4 version") {
        header[0] = 0x65;
        CHECK_FALSE(IPv4Helper::check_version(header.data()));
    }
}

TEST_CASE("netfilter::protocol::IPv4Helper total length and identification") {
    auto header = std::array<uint8_t, 20>{};

    IPv4Helper::set_total_length(header.data(), 1460);
    IPv4Helper::set_id(header.data(), 0xABCD);

    CHECK(IPv4Helper::get_total_length(header.data()) == 1460);
    CHECK(IPv4Helper::get_id(header.data()) == 0xABCD);
    CHECK(header[2] == 0x05);
    CHECK(header[3] == 0xB4);
    CHECK(header[4] == 0xAB);
    CHECK(header[5] == 0xCD);
}

TEST_CASE("netfilter::protocol::IPv4Helper flags and fragment offset") {
    auto header = std::array<uint8_t, 20>{};

    SECTION("sets DF flag only") {
        IPv4Helper::set_flags_and_offset(header.data(), true, false, 0);

        CHECK(IPv4Helper::get_df(header.data()));
        CHECK_FALSE(IPv4Helper::get_mf(header.data()));
        CHECK(IPv4Helper::get_offset(header.data()) == 0);
        CHECK(header[6] == 0b0100'0000);
        CHECK(header[7] == 0x00);
    }

    SECTION("sets MF flag and 13-bit fragment offset") {
        uint16_t offset = 0x1A2B;
        IPv4Helper::set_flags_and_offset(header.data(), false, true, offset);

        CHECK_FALSE(IPv4Helper::get_df(header.data()));
        CHECK(IPv4Helper::get_mf(header.data()));
        CHECK(IPv4Helper::get_offset(header.data()) == offset);
    }

    SECTION("masks offset bits above 13 bits") {
        IPv4Helper::set_flags_and_offset(header.data(), false, false, 0xFFFF);

        CHECK_FALSE(IPv4Helper::get_df(header.data()));
        CHECK_FALSE(IPv4Helper::get_mf(header.data()));
        CHECK(IPv4Helper::get_offset(header.data()) == 0x1FFF);
    }
}

TEST_CASE("netfilter::protocol::IPv4Helper TTL and protocol") {
    auto header = std::array<uint8_t, 20>{};

    IPv4Helper::set_ttl(header.data(), 64);
    IPv4Helper::set_protocol(header.data(), ProtocolNumber::TCP);

    CHECK(IPv4Helper::get_ttl(header.data()) == 64);
    CHECK(IPv4Helper::get_protocol(header.data()) == ProtocolNumber::TCP);
    CHECK(header[8] == 64);
    CHECK(header[9] == 6);
}

TEST_CASE("netfilter::protocol::IPv4Helper source and destination addresses") {
    auto header    = std::array<uint8_t, 20>{};
    auto src_bytes = std::array<uint8_t, 4>{192, 168, 1, 10};
    auto dst_bytes = std::array<uint8_t, 4>{8, 8, 8, 8};

    IPv4Helper::set_src_address(header.data(), src_bytes);
    IPv4Helper::set_dst_address(header.data(), dst_bytes);

    auto read_src = IPv4Helper::get_src_address(header.data());
    auto read_dst = IPv4Helper::get_dst_address(header.data());

    CHECK(std::ranges::equal(read_src, src_bytes));
    CHECK(std::ranges::equal(read_dst, dst_bytes));
}

TEST_CASE("netfilter::protocol::IPv4Helper update_checksum") {
    SECTION("computes RFC 1071 standard 20-byte IPv4 header checksum") {
        auto header    = std::array<uint8_t, 20>{};
        auto src_bytes = std::array<uint8_t, 4>{0xC0, 0xA8, 0x00, 0x01};
        auto dst_bytes = std::array<uint8_t, 4>{0xC0, 0xA8, 0x00, 0xC7};

        IPv4Helper::set_hlen(header.data(), 5);
        header[1] = 0x00;
        IPv4Helper::set_total_length(header.data(), 0x0073);
        IPv4Helper::set_id(header.data(), 0x0000);
        IPv4Helper::set_flags_and_offset(header.data(), true, false, 0);
        IPv4Helper::set_ttl(header.data(), 0x40);
        IPv4Helper::set_protocol(header.data(), ProtocolNumber::UDP);
        header[10] = 0xFF;
        header[11] = 0xFF;
        IPv4Helper::set_src_address(header.data(), src_bytes);
        IPv4Helper::set_dst_address(header.data(), dst_bytes);

        IPv4Helper::update_checksum(header.data());

        uint16_t checksum = Serializer::get_value<uint16_t, true>(header.data() + 10);
        CHECK(checksum == 0xB861);
        CHECK(header[10] == 0xB8);
        CHECK(header[11] == 0x61);
    }

    SECTION("computes checksum over extended header with IP options (IHL = 6)") {
        auto header    = std::array<uint8_t, 24>{};
        auto src_bytes = std::array<uint8_t, 4>{10, 0, 0, 1};
        auto dst_bytes = std::array<uint8_t, 4>{10, 0, 0, 2};

        IPv4Helper::set_hlen(header.data(), 6);
        IPv4Helper::set_total_length(header.data(), 44);
        IPv4Helper::set_ttl(header.data(), 64);
        IPv4Helper::set_protocol(header.data(), ProtocolNumber::TCP);
        IPv4Helper::set_src_address(header.data(), src_bytes);
        IPv4Helper::set_dst_address(header.data(), dst_bytes);
        header[20] = 0x01;
        header[21] = 0x01;
        header[22] = 0x01;
        header[23] = 0x00;

        IPv4Helper::update_checksum(header.data());

        uint16_t verification = ChecksumHelper().append(header).calculate();
        CHECK(verification == 0x0000);
    }
}

} // namespace netfilter::protocol::test

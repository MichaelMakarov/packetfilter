#include "ipv6_helper.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <array>
#include <cstdint>

namespace netfilter::protocol::test {

TEST_CASE("netfilter::protocol::IPv6Helper version, traffic class, and flow label") {
    auto header = std::array<uint8_t, 40>{};

    SECTION("sets version 6 without clobbering traffic class") {
        IPv6Helper::set_traffic_class(header.data(), 0xAB);
        IPv6Helper::set_version(header.data());

        CHECK(IPv6Helper::check_version(header.data()));
        CHECK(IPv6Helper::get_traffic_class(header.data()) == 0xAB);
        CHECK(header[0] == 0x6A);
    }

    SECTION("detects non-IPv6 version") {
        header[0] = 0x45;
        CHECK_FALSE(IPv6Helper::check_version(header.data()));
    }

    SECTION("sets and reads 20-bit flow label without clobbering traffic class") {
        IPv6Helper::set_version(header.data());
        IPv6Helper::set_traffic_class(header.data(), 0x5C);
        uint32_t flow_label = 0xABCDE;
        IPv6Helper::set_flow_label(header.data(), flow_label);

        CHECK(IPv6Helper::check_version(header.data()));
        CHECK(IPv6Helper::get_traffic_class(header.data()) == 0x5C);
        CHECK(IPv6Helper::get_flow_label(header.data()) == flow_label);
    }

    SECTION("masks flow label bits above 20 bits") {
        IPv6Helper::set_traffic_class(header.data(), 0x00);
        IPv6Helper::set_flow_label(header.data(), 0xFFFFFFFF);

        CHECK(IPv6Helper::get_traffic_class(header.data()) == 0x00);
        CHECK(IPv6Helper::get_flow_label(header.data()) == 0x000FFFFF);
    }
}

TEST_CASE("netfilter::protocol::IPv6Helper payload length, next header, and hop limit") {
    auto header = std::array<uint8_t, 40>{};

    IPv6Helper::set_payload_length(header.data(), 1440);
    IPv6Helper::set_next_header(header.data(), ProtocolNumber::TCP);
    IPv6Helper::set_hop_limit(header.data(), 64);

    CHECK(IPv6Helper::get_payload_length(header.data()) == 1440);
    CHECK(IPv6Helper::get_next_header(header.data()) == ProtocolNumber::TCP);
    CHECK(IPv6Helper::get_hop_limit(header.data()) == 64);
    CHECK(header[4] == 0x05);
    CHECK(header[5] == 0xA0);
    CHECK(header[6] == 6);
    CHECK(header[7] == 64);
}

TEST_CASE("netfilter::protocol::IPv6Helper source and destination addresses") {
    auto header    = std::array<uint8_t, 40>{};
    auto src_bytes = std::array<uint8_t, 16>{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    auto dst_bytes = std::array<uint8_t, 16>{0x26, 0x06, 0x47, 0x00, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11};

    IPv6Helper::set_src_address(header.data(), src_bytes);
    IPv6Helper::set_dst_address(header.data(), dst_bytes);

    auto read_src = IPv6Helper::get_src_address(header.data());
    auto read_dst = IPv6Helper::get_dst_address(header.data());

    CHECK(std::ranges::equal(read_src, src_bytes));
    CHECK(std::ranges::equal(read_dst, dst_bytes));
}

} // namespace netfilter::protocol::test

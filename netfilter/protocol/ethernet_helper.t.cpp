#include "ethernet_helper.hpp"

#include <catch2/catch_test_macros.hpp>

#include <array>
#include <cstdint>

namespace netfilter::protocol::test {

TEST_CASE("netfilter::protocol::EthernetHelper standard frames") {
    SECTION("parses IPv4 Ethernet II frame") {
        auto frame = std::array<uint8_t, 14>{
            0x00,
            0x11,
            0x22,
            0x33,
            0x44,
            0x55, // dst MAC
            0x66,
            0x77,
            0x88,
            0x99,
            0xAA,
            0xBB, // src MAC
            0x08,
            0x00 // EtherType: IPv4
        };

        auto result = EthernetHelper::parse(frame);

        REQUIRE(result.has_value());
        CHECK(result->ether_type == EthernetHelper::k_ipv4_protocol);
        CHECK(result->header_size == 14);
    }

    SECTION("parses IPv6 Ethernet II frame with trailing payload") {
        auto frame = std::array<uint8_t, 20>{
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, // dst MAC
            0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, // src MAC
            0x86, 0xDD,                         // EtherType: IPv6
            0x60, 0x00, 0x00, 0x00, 0x00, 0x00  // payload bytes
        };

        auto result = EthernetHelper::parse(frame);

        REQUIRE(result.has_value());
        CHECK(result->ether_type == EthernetHelper::k_ipv6_protocol);
        CHECK(result->header_size == 14);
    }
}

TEST_CASE("netfilter::protocol::EthernetHelper VLAN tagged frames") {
    SECTION("parses single 802.1Q VLAN tag") {
        auto frame = std::array<uint8_t, 18>{
            0x00,
            0x11,
            0x22,
            0x33,
            0x44,
            0x55, // dst MAC
            0x66,
            0x77,
            0x88,
            0x99,
            0xAA,
            0xBB, // src MAC
            0x81,
            0x00, // TPID: 802.1Q
            0x00,
            0x64, // TCI (VLAN ID 100)
            0x08,
            0x00 // Inner EtherType: IPv4
        };

        auto result = EthernetHelper::parse(frame);

        REQUIRE(result.has_value());
        CHECK(result->ether_type == EthernetHelper::k_ipv4_protocol);
        CHECK(result->header_size == 18);
    }

    SECTION("parses stacked 802.1ad QinQ double VLAN tags") {
        auto frame = std::array<uint8_t, 22>{
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, // dst MAC
            0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, // src MAC
            0x88, 0xA8,                         // Outer TPID: 802.1ad
            0x00, 0x0A,                         // Outer TCI
            0x81, 0x00,                         // Inner TPID: 802.1Q
            0x00, 0x14,                         // Inner TCI
            0x86, 0xDD                          // Inner EtherType: IPv6
        };

        auto result = EthernetHelper::parse(frame);

        REQUIRE(result.has_value());
        CHECK(result->ether_type == EthernetHelper::k_ipv6_protocol);
        CHECK(result->header_size == 22);
    }
}

TEST_CASE("netfilter::protocol::EthernetHelper invalid or truncated frames") {
    SECTION("returns nullopt on empty buffer") {
        auto frame  = std::array<uint8_t, 0>{};
        auto result = EthernetHelper::parse(frame);

        CHECK_FALSE(result.has_value());
    }

    SECTION("returns nullopt when shorter than 14-byte Ethernet header") {
        auto frame  = std::array<uint8_t, 13>{};
        auto result = EthernetHelper::parse(frame);

        CHECK_FALSE(result.has_value());
    }

    SECTION("returns nullopt when 802.1Q VLAN tag is truncated") {
        auto frame = std::array<uint8_t, 17>{
            0x00,
            0x11,
            0x22,
            0x33,
            0x44,
            0x55, // dst MAC
            0x66,
            0x77,
            0x88,
            0x99,
            0xAA,
            0xBB, // src MAC
            0x81,
            0x00, // TPID: 802.1Q
            0x00,
            0x64,
            0x08 // incomplete 4-byte tag (3 bytes)
        };

        auto result = EthernetHelper::parse(frame);

        CHECK_FALSE(result.has_value());
    }

    SECTION("returns nullopt when second QinQ tag is truncated") {
        auto frame = std::array<uint8_t, 20>{
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, // dst MAC
            0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, // src MAC
            0x88, 0xA8,                         // Outer TPID: 802.1ad
            0x00, 0x0A,                         // Outer TCI
            0x81, 0x00,                         // Inner TPID: 802.1Q
            0x00, 0x14                          // missing inner EtherType
        };

        auto result = EthernetHelper::parse(frame);

        CHECK_FALSE(result.has_value());
    }
}

} // namespace netfilter::protocol::test

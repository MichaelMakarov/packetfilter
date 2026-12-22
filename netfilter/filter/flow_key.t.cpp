#include "flow_key.hpp"

#include <catch2/catch_test_macros.hpp>

#include <array>
#include <cstdint>
#include <unordered_map>

namespace netfilter::filter::test {

TEST_CASE("netfilter::filter::FlowKey equality and protocol separation") {
    auto ipv4_client = std::array<uint8_t, 4>{192, 168, 1, 10};
    auto ipv4_server = std::array<uint8_t, 4>{8, 8, 8, 8};

    auto ipv6_client = std::array<uint8_t, 16>{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    auto ipv6_server = std::array<uint8_t, 16>{0x26, 0x06, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2};

    SECTION("default constructed keys are equal") {
        auto key1 = FlowKey();
        auto key2 = FlowKey();

        CHECK(key1 == key2);
        CHECK(key1.hash() == key2.hash());
    }

    SECTION("identical IPv4 keys are equal and produce identical hashes") {
        auto key1 = FlowKey(ipv4_client, ipv4_server, 51234, 443);
        auto key2 = FlowKey(ipv4_client, ipv4_server, 51234, 443);

        CHECK(key1 == key2);
        CHECK(key1.hash() == key2.hash());
    }

    SECTION("identical IPv6 keys are equal and produce identical hashes") {
        auto key1 = FlowKey(ipv6_client, ipv6_server, 60000, 443);
        auto key2 = FlowKey(ipv6_client, ipv6_server, 60000, 443);

        CHECK(key1 == key2);
        CHECK(key1.hash() == key2.hash());
    }

    SECTION("different ports or addresses are not equal") {
        auto base          = FlowKey(ipv4_client, ipv4_server, 51234, 443);
        auto diff_src_port = FlowKey(ipv4_client, ipv4_server, 51235, 443);
        auto diff_dst_port = FlowKey(ipv4_client, ipv4_server, 51234, 80);
        auto swapped_peers = FlowKey(ipv4_server, ipv4_client, 443, 51234);

        CHECK_FALSE(base == diff_src_port);
        CHECK_FALSE(base == diff_dst_port);
        CHECK_FALSE(base == swapped_peers);
    }

    SECTION("IPv4 and IPv6 keys with identical leading bytes do not collide") {
        auto v4_as_v6_client = std::array<uint8_t, 16>{192, 168, 1, 10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
        auto v4_as_v6_server = std::array<uint8_t, 16>{8, 8, 8, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};

        auto key_v4 = FlowKey(ipv4_client, ipv4_server, 51234, 443);
        auto key_v6 = FlowKey(v4_as_v6_client, v4_as_v6_server, 51234, 443);

        CHECK_FALSE(key_v4 == key_v6);
        CHECK(key_v4.hash() != key_v6.hash());
    }
}

TEST_CASE("netfilter::filter::FlowKey unordered_map integration") {
    struct Hasher {
        size_t operator()(FlowKey const &key) const noexcept {
            return key.hash();
        }
    };

    auto map    = std::unordered_map<FlowKey, uint8_t, Hasher>();
    auto client = std::array<uint8_t, 4>{10, 0, 0, 2};
    auto server = std::array<uint8_t, 4>{10, 0, 0, 1};

    auto key1 = FlowKey(client, server, 40001, 443);
    auto key2 = FlowKey(client, server, 40002, 443);

    map.emplace(key1, uint8_t{12});
    map.emplace(key2, uint8_t{8});

    CHECK(map.size() == 2);
    CHECK(map.at(key1) == 12);
    CHECK(map.at(key2) == 8);
}

} // namespace netfilter::filter::test

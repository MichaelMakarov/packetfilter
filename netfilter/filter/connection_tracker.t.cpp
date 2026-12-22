#include "connection_tracker.hpp"

#include <catch2/catch_test_macros.hpp>

#include <array>
#include <cstdint>

namespace netfilter::filter::test {

TEST_CASE("netfilter::filter::ConnectionTracker upsert and lookup") {
    auto tracker = ConnectionTracker();

    SECTION("inserts and retrieves IPv4 connection state") {
        auto client_ip = std::array<uint8_t, 4>{192, 168, 1, 10};
        auto server_ip = std::array<uint8_t, 4>{93, 184, 216, 34};
        auto key       = FlowKey(client_ip, server_ip, 51234, 443);

        CHECK_FALSE(tracker.find(key).has_value());
        CHECK(tracker.size() == 0);

        tracker.upsert(key, ConnectionState{.server_ttl = 52, .estimated_hop = 12});

        CHECK(tracker.size() == 1);
        auto state = tracker.find(key);
        REQUIRE(state.has_value());
        CHECK(state->server_ttl == 52);
        CHECK(state->estimated_hop == 12);
    }

    SECTION("updates existing entry without increasing size") {
        auto client_ip = std::array<uint8_t, 4>{10, 0, 0, 2};
        auto server_ip = std::array<uint8_t, 4>{10, 0, 0, 1};
        auto key       = FlowKey(client_ip, server_ip, 40000, 443);

        tracker.upsert(key, ConnectionState{.server_ttl = 55, .estimated_hop = 9});
        tracker.upsert(key, ConnectionState{.server_ttl = 54, .estimated_hop = 10});

        CHECK(tracker.size() == 1);
        auto state = tracker.find(key);
        REQUIRE(state.has_value());
        CHECK(state->server_ttl == 54);
        CHECK(state->estimated_hop == 10);
    }

    SECTION("tracks IPv6 flows independently of IPv4") {
        auto client_ip = std::array<uint8_t, 16>{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
        auto server_ip = std::array<uint8_t, 16>{0x26, 0x06, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2};
        auto key       = FlowKey(client_ip, server_ip, 60000, 443);

        tracker.upsert(key, ConnectionState{.server_ttl = 58, .estimated_hop = 6});

        CHECK(tracker.size() == 1);
        auto state = tracker.find(key);
        REQUIRE(state.has_value());
        CHECK(state->server_ttl == 58);
        CHECK(state->estimated_hop == 6);
    }
}

TEST_CASE("netfilter::filter::ConnectionTracker remove and clear") {
    auto tracker   = ConnectionTracker();
    auto client_ip = std::array<uint8_t, 4>{10, 0, 0, 2};
    auto server_ip = std::array<uint8_t, 4>{10, 0, 0, 1};
    auto key1      = FlowKey(client_ip, server_ip, 40000, 443);
    auto key2      = FlowKey(client_ip, server_ip, 40001, 443);

    tracker.upsert(key1, ConnectionState{.server_ttl = 55, .estimated_hop = 9});
    tracker.upsert(key2, ConnectionState{.server_ttl = 56, .estimated_hop = 8});
    CHECK(tracker.size() == 2);

    tracker.remove(key1);
    CHECK(tracker.size() == 1);
    CHECK_FALSE(tracker.find(key1).has_value());
    CHECK(tracker.find(key2).has_value());

    tracker.clear();
    CHECK(tracker.size() == 0);
    CHECK_FALSE(tracker.find(key2).has_value());
}

TEST_CASE("netfilter::filter::ConnectionTracker bounded capacity eviction") {
    auto tracker   = ConnectionTracker(2);
    auto client_ip = std::array<uint8_t, 4>{10, 0, 0, 1};
    auto server_ip = std::array<uint8_t, 4>{8, 8, 8, 8};

    auto key1 = FlowKey(client_ip, server_ip, 1001, 443);
    auto key2 = FlowKey(client_ip, server_ip, 1002, 443);
    auto key3 = FlowKey(client_ip, server_ip, 1003, 443);

    tracker.upsert(key1, ConnectionState{.server_ttl = 55, .estimated_hop = 9});
    tracker.upsert(key2, ConnectionState{.server_ttl = 56, .estimated_hop = 8});
    CHECK(tracker.size() == 2);

    // Adding a 3rd entry evicts the oldest entry (key1)
    tracker.upsert(key3, ConnectionState{.server_ttl = 57, .estimated_hop = 7});
    CHECK(tracker.size() == 2);
    CHECK_FALSE(tracker.find(key1).has_value());
    CHECK(tracker.find(key2).has_value());
    CHECK(tracker.find(key3).has_value());
}

} // namespace netfilter::filter::test

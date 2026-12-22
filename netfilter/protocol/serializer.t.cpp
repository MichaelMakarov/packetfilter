#include "serializer.hpp"

#include <catch2/catch_test_macros.hpp>

#include <array>
#include <cstdint>
#include <cstring>

namespace netfilter::protocol::test {

TEST_CASE("netfilter::protocol::Serializer get_value network to host order") {
    SECTION("reads uint8_t") {
        auto    buffer = std::array<uint8_t, 1>{0x42};
        uint8_t val    = Serializer::get_value<uint8_t, true>(buffer.data());

        CHECK(val == 0x42);
    }

    SECTION("reads uint16_t from big-endian bytes") {
        auto     buffer = std::array<uint8_t, 2>{0x08, 0x00};
        uint16_t val    = Serializer::get_value<uint16_t, true>(buffer.data());

        CHECK(val == 0x0800);
    }

    SECTION("reads uint32_t from big-endian bytes") {
        auto     buffer = std::array<uint8_t, 4>{0x12, 0x34, 0x56, 0x78};
        uint32_t val    = Serializer::get_value<uint32_t, true>(buffer.data());

        CHECK(val == 0x12345678);
    }

    SECTION("reads uint64_t from big-endian bytes") {
        auto     buffer = std::array<uint8_t, 8>{0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF};
        uint64_t val    = Serializer::get_value<uint64_t, true>(buffer.data());

        CHECK(val == 0x0123456789ABCDEFULL);
    }

    SECTION("reads unaligned offset safely") {
        auto     buffer = std::array<uint8_t, 6>{0xFF, 0x01, 0x02, 0x03, 0x04, 0xFF};
        uint32_t val    = Serializer::get_value<uint32_t, true>(buffer.data() + 1);

        CHECK(val == 0x01020304);
    }
}

TEST_CASE("netfilter::protocol::Serializer get_value raw order without swapping") {
    auto buffer = std::array<uint8_t, 4>{0x11, 0x22, 0x33, 0x44};

    uint32_t expected = 0;
    std::memcpy(&expected, buffer.data(), sizeof(expected));

    uint32_t actual = Serializer::get_value<uint32_t, false>(buffer.data());
    CHECK(actual == expected);
}

TEST_CASE("netfilter::protocol::Serializer set_value host to network order") {
    SECTION("writes uint8_t") {
        auto buffer = std::array<uint8_t, 1>{};
        Serializer::set_value<true>(buffer.data(), uint8_t{0x7F});

        CHECK(buffer == std::array<uint8_t, 1>{0x7F});
    }

    SECTION("writes uint16_t in big-endian byte order") {
        auto buffer = std::array<uint8_t, 2>{};
        Serializer::set_value<true>(buffer.data(), uint16_t{0x86DD});

        CHECK(buffer == std::array<uint8_t, 2>{0x86, 0xDD});
    }

    SECTION("writes uint32_t in big-endian byte order") {
        auto buffer = std::array<uint8_t, 4>{};
        Serializer::set_value<true>(buffer.data(), uint32_t{0xDEADBEEF});

        CHECK(buffer == std::array<uint8_t, 4>{0xDE, 0xAD, 0xBE, 0xEF});
    }

    SECTION("writes uint64_t in big-endian byte order") {
        auto buffer = std::array<uint8_t, 8>{};
        Serializer::set_value<true>(buffer.data(), uint64_t{0x1122334455667788ULL});

        CHECK(buffer == std::array<uint8_t, 8>{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88});
    }

    SECTION("writes to unaligned offset safely") {
        auto buffer = std::array<uint8_t, 4>{0xAA, 0x00, 0x00, 0xBB};
        Serializer::set_value<true>(buffer.data() + 1, uint16_t{0x1234});

        CHECK(buffer == std::array<uint8_t, 4>{0xAA, 0x12, 0x34, 0xBB});
    }
}

TEST_CASE("netfilter::protocol::Serializer set_value raw order without swapping") {
    auto     buffer = std::array<uint8_t, 4>{};
    uint32_t input  = 0xAABBCCDD;

    Serializer::set_value<false>(buffer.data(), input);

    auto expected = std::array<uint8_t, 4>{};
    std::memcpy(expected.data(), &input, sizeof(input));

    CHECK(buffer == expected);
}

TEST_CASE("netfilter::protocol::Serializer roundtrip") {
    auto     buffer   = std::array<uint8_t, 4>{};
    uint32_t original = 0xCAFEBABE;

    Serializer::set_value<true>(buffer.data(), original);
    uint32_t decoded = Serializer::get_value<uint32_t, true>(buffer.data());

    CHECK(decoded == original);
}

} // namespace netfilter::protocol::test

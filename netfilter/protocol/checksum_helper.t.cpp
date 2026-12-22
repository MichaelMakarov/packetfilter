#include "checksum_helper.hpp"

#include <catch2/catch_test_macros.hpp>

#include <array>
#include <cstdint>

namespace netfilter::protocol::test {

TEST_CASE("netfilter::protocol::ChecksumHelper empty and reset state") {
    SECTION("default constructed helper produces 0xFFFF") {
        auto helper = ChecksumHelper();
        CHECK(helper.calculate() == 0xFFFF);
    }

    SECTION("empty span leaves accumulator unchanged") {
        auto empty  = std::array<uint8_t, 0>{};
        auto helper = ChecksumHelper();
        helper.append(empty);

        CHECK(helper.calculate() == 0xFFFF);
    }

    SECTION("reset clears accumulated sum") {
        auto data   = std::array<uint8_t, 2>{0x12, 0x34};
        auto helper = ChecksumHelper();
        helper.append(data);
        CHECK(helper.calculate() != 0xFFFF);

        helper.reset();
        CHECK(helper.calculate() == 0xFFFF);
    }
}

TEST_CASE("netfilter::protocol::ChecksumHelper RFC 1071 vectors and carry folding") {
    SECTION("computes RFC 1071 Section 3 example vector") {
        auto     data     = std::array<uint8_t, 8>{0x00, 0x01, 0xF2, 0x03, 0xF4, 0xF5, 0xF6, 0xF7};
        uint16_t checksum = ChecksumHelper().append(data).calculate();

        CHECK(checksum == 0x220D);
    }

    SECTION("folds multiple 16-bit carry overflows") {
        auto     data     = std::array<uint8_t, 6>{0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
        uint16_t checksum = ChecksumHelper().append(data).calculate();

        CHECK(checksum == 0x0000);
    }

    SECTION("calculate is const and does not mutate internal state") {
        auto data   = std::array<uint8_t, 4>{0x12, 0x34, 0x56, 0x78};
        auto helper = ChecksumHelper();
        helper.append(data);

        uint16_t first_call  = helper.calculate();
        uint16_t second_call = helper.calculate();

        CHECK(first_call == second_call);
    }
}

TEST_CASE("netfilter::protocol::ChecksumHelper odd-length buffers") {
    SECTION("pads single trailing byte on the right with zero") {
        auto odd_data    = std::array<uint8_t, 3>{0x12, 0x34, 0x56};
        auto padded_data = std::array<uint8_t, 4>{0x12, 0x34, 0x56, 0x00};

        uint16_t odd_checksum    = ChecksumHelper().append(odd_data).calculate();
        uint16_t padded_checksum = ChecksumHelper().append(padded_data).calculate();

        CHECK(odd_checksum == padded_checksum);
    }

    SECTION("handles single-byte buffer") {
        auto     single_byte = std::array<uint8_t, 1>{0xAB};
        uint16_t checksum    = ChecksumHelper().append(single_byte).calculate();

        CHECK(checksum == static_cast<uint16_t>(~0xAB00U));
    }
}

TEST_CASE("netfilter::protocol::ChecksumHelper multi-chunk and integer appends") {
    SECTION("chaining multiple even-length spans matches contiguous buffer") {
        auto full  = std::array<uint8_t, 8>{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88};
        auto part1 = std::array<uint8_t, 4>{0x11, 0x22, 0x33, 0x44};
        auto part2 = std::array<uint8_t, 4>{0x55, 0x66, 0x77, 0x88};

        uint16_t single_csum  = ChecksumHelper().append(full).calculate();
        uint16_t chained_csum = ChecksumHelper().append(part1).append(part2).calculate();

        CHECK(chained_csum == single_csum);
    }

    SECTION("append_u16 and append_u32 match big-endian byte spans") {
        auto bytes = std::array<uint8_t, 6>{0xC0, 0xA8, 0x01, 0x01, 0x00, 0x06};

        uint16_t span_csum = ChecksumHelper().append(bytes).calculate();
        uint16_t int_csum  = ChecksumHelper().append_u32(0xC0A80101).append_u16(0x0006).calculate();

        CHECK(int_csum == span_csum);
    }
}

} // namespace netfilter::protocol::test

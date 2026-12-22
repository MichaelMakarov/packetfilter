#include "memory_block.hpp"

#include <catch2/catch_test_macros.hpp>

#include <array>
#include <stdexcept>
#include <type_traits>
#include <utility>

namespace netfilter::memory::test {

TEST_CASE("netfilter::memory::MemoryBlock type traits") {
    STATIC_REQUIRE(std::is_default_constructible_v<MemoryBlock>);
    STATIC_REQUIRE_FALSE(std::is_copy_constructible_v<MemoryBlock>);
    STATIC_REQUIRE_FALSE(std::is_copy_assignable_v<MemoryBlock>);
    STATIC_REQUIRE(std::is_nothrow_move_constructible_v<MemoryBlock>);
    STATIC_REQUIRE(std::is_nothrow_move_assignable_v<MemoryBlock>);
}

TEST_CASE("netfilter::memory::MemoryBlock default construction") {
    auto block = MemoryBlock();

    CHECK_FALSE(static_cast<bool>(block));
    CHECK(block.head() == nullptr);
    CHECK(block.tail() == nullptr);
    CHECK(block.size() == 0);
}

TEST_CASE("netfilter::memory::MemoryBlock parameterized construction and destruction") {
    auto     buffer         = std::array<uint8_t, 64>{};
    bool     deleter_called = false;
    uint8_t *deleted_ptr    = nullptr;

    {
        auto block = MemoryBlock(buffer.data(), buffer.size(), [&](uint8_t *ptr) {
            deleter_called = true;
            deleted_ptr    = ptr;
        });

        CHECK(static_cast<bool>(block));
        CHECK(block.head() == buffer.data());
        CHECK(block.tail() == buffer.data() + buffer.size());
        CHECK(block.size() == buffer.size());
        CHECK_FALSE(deleter_called);
    }

    CHECK(deleter_called);
    CHECK(deleted_ptr == buffer.data());
}

TEST_CASE("netfilter::memory::MemoryBlock nullptr construction") {
    bool deleter_called = false;

    SECTION("allows nullptr with zero size and skips deleter") {
        {
            auto block = MemoryBlock(nullptr, 0, [&](uint8_t *) { deleter_called = true; });

            CHECK_FALSE(static_cast<bool>(block));
            CHECK(block.head() == nullptr);
            CHECK(block.tail() == nullptr);
            CHECK(block.size() == 0);
        }

        CHECK_FALSE(deleter_called);
    }

    SECTION("throws invalid_argument when ptr is nullptr and size is non-zero") {
        CHECK_THROWS_AS(MemoryBlock(nullptr, 16, nullptr), std::invalid_argument);
    }
}

TEST_CASE("netfilter::memory::MemoryBlock resize") {
    auto buffer = std::array<uint8_t, 64>{};
    auto block  = MemoryBlock(buffer.data(), buffer.size(), nullptr);

    SECTION("shrinks tail pointer within bounds") {
        block.resize(32);
        CHECK(block.head() == buffer.data());
        CHECK(block.tail() == buffer.data() + 32);
        CHECK(block.size() == 32);

        block.resize(0);
        CHECK(block.head() == buffer.data());
        CHECK(block.tail() == buffer.data());
        CHECK(block.size() == 0);
    }

    SECTION("throws invalid_argument when new size exceeds current size") {
        CHECK_THROWS_AS(block.resize(65), std::invalid_argument);
        CHECK(block.size() == 64);

        block.resize(20);
        CHECK_THROWS_AS(block.resize(21), std::invalid_argument);
        CHECK(block.size() == 20);
    }
}

TEST_CASE("netfilter::memory::MemoryBlock shift_right and shift_left") {
    auto buffer = std::array<uint8_t, 64>{};
    auto block  = MemoryBlock(buffer.data(), buffer.size(), nullptr);

    SECTION("shift_right advances head pointer") {
        block.shift_right(16);
        CHECK(block.head() == buffer.data() + 16);
        CHECK(block.tail() == buffer.data() + 64);
        CHECK(block.size() == 48);

        block.shift_right(48);
        CHECK(block.head() == block.tail());
        CHECK(block.size() == 0);
    }

    SECTION("shift_right throws invalid_argument when exceeding tail") {
        CHECK_THROWS_AS(block.shift_right(65), std::invalid_argument);
        CHECK(block.head() == buffer.data());
        CHECK(block.size() == 64);
    }

    SECTION("shift_left rewinds head pointer after shift_right") {
        block.shift_right(20);
        CHECK(block.size() == 44);

        block.shift_left(12);
        CHECK(block.head() == buffer.data() + 8);
        CHECK(block.size() == 56);

        block.shift_left(8);
        CHECK(block.head() == buffer.data());
        CHECK(block.size() == 64);
    }

    SECTION("shift_left throws invalid_argument when moving before data_ptr") {
        CHECK_THROWS_AS(block.shift_left(1), std::invalid_argument);

        block.shift_right(10);
        CHECK_THROWS_AS(block.shift_left(11), std::invalid_argument);
        CHECK(block.head() == buffer.data() + 10);
        CHECK(block.size() == 54);
    }
}

TEST_CASE("netfilter::memory::MemoryBlock combined packet operations") {
    auto buffer = std::array<uint8_t, 128>{};
    auto block  = MemoryBlock(buffer.data(), buffer.size(), nullptr);

    block.shift_right(20);
    block.resize(80);
    block.shift_left(14);

    CHECK(block.head() == buffer.data() + 6);
    CHECK(block.tail() == buffer.data() + 100);
    CHECK(block.size() == 94);
}

TEST_CASE("netfilter::memory::MemoryBlock move semantics") {
    auto buffer       = std::array<uint8_t, 32>{};
    int  delete_count = 0;

    SECTION("move constructor transfers state and nulls source") {
        {
            auto source = MemoryBlock(buffer.data(), buffer.size(), [&](uint8_t *) { ++delete_count; });
            source.shift_right(8);

            auto destination = MemoryBlock(std::move(source));

            CHECK_FALSE(static_cast<bool>(source));
            CHECK(source.head() == nullptr);
            CHECK(source.tail() == nullptr);
            CHECK(source.size() == 0);

            CHECK(static_cast<bool>(destination));
            CHECK(destination.head() == buffer.data() + 8);
            CHECK(destination.tail() == buffer.data() + 32);
            CHECK(destination.size() == 24);
        }

        CHECK(delete_count == 1);
    }

    SECTION("move assignment transfers state and cleans up previous target") {
        auto other_buffer   = std::array<uint8_t, 32>{};
        bool source_deleted = false;
        bool dest_deleted   = false;

        {
            auto source = MemoryBlock(buffer.data(), buffer.size(), [&](uint8_t *) { source_deleted = true; });
            source.shift_right(4);

            auto destination = MemoryBlock(other_buffer.data(), other_buffer.size(), [&](uint8_t *) { dest_deleted = true; });

            destination = std::move(source);

            CHECK(dest_deleted);
            CHECK_FALSE(source_deleted);
            CHECK_FALSE(static_cast<bool>(source));
            CHECK(destination.head() == buffer.data() + 4);
            CHECK(destination.size() == 28);
        }

        CHECK(source_deleted);
    }

    SECTION("self move assignment leaves block intact") {
        auto block = MemoryBlock(buffer.data(), buffer.size(), [&](uint8_t *) { ++delete_count; });
        block.shift_right(6);

        auto *alias = &block;
        block       = std::move(*alias);

        CHECK(delete_count == 0);
        CHECK(static_cast<bool>(block));
        CHECK(block.head() == buffer.data() + 6);
        CHECK(block.size() == 26);
    }
}

} // namespace netfilter::memory::test

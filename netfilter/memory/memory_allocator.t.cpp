#include "memory_allocator.hpp"

#include <catch2/catch_test_macros.hpp>

#include <cstdint>
#include <cstring>
#include <set>
#include <utility>
#include <vector>

namespace netfilter::memory::test {

TEST_CASE("netfilter::memory::MemoryAllocator basic allocation and alignment") {
    SECTION("allocates block aligned up to sizeof(void*)") {
        auto allocator = MemoryAllocator(13);
        auto block     = allocator.allocate();

        CHECK(static_cast<bool>(block));
        CHECK(block.head() != nullptr);
        CHECK(block.size() == 16);
    }

    SECTION("preserves exact size when already aligned") {
        auto allocator = MemoryAllocator(64);
        auto block     = allocator.allocate();

        CHECK(static_cast<bool>(block));
        CHECK(block.size() == 64);
    }

    SECTION("clamps small or zero sizes up to sizeof(void*)") {
        auto zero_allocator = MemoryAllocator(0);
        auto zero_block     = zero_allocator.allocate();
        CHECK(static_cast<bool>(zero_block));
        CHECK(zero_block.size() == sizeof(void *));

        auto small_allocator = MemoryAllocator(1);
        auto small_block     = small_allocator.allocate();
        CHECK(static_cast<bool>(small_block));
        CHECK(small_block.size() == sizeof(void *));
    }
}

TEST_CASE("netfilter::memory::MemoryAllocator block reuse on destruction") {
    auto allocator = MemoryAllocator(32);

    uint8_t *first_ptr = nullptr;
    {
        auto block = allocator.allocate();
        REQUIRE(static_cast<bool>(block));
        first_ptr = block.head();
        std::memset(first_ptr, 0xAB, block.size());
    }

    auto reused_block = allocator.allocate();
    CHECK(reused_block.head() == first_ptr);
    CHECK(reused_block.size() == 32);
}

TEST_CASE("netfilter::memory::MemoryAllocator multi-chain allocation") {
    auto allocator = MemoryAllocator(64);
    auto blocks    = std::vector<MemoryBlock>();
    auto addresses = std::set<uint8_t *>();

    constexpr size_t total_blocks = 300;
    blocks.reserve(total_blocks);

    for (size_t i = 0; i < total_blocks; ++i) {
        auto block = allocator.allocate();
        REQUIRE(static_cast<bool>(block));
        CHECK(block.size() == 64);

        auto [it, inserted] = addresses.insert(block.head());
        CHECK(inserted);

        std::memset(block.head(), static_cast<int>(i & 0xFF), block.size());
        blocks.push_back(std::move(block));
    }

    CHECK(addresses.size() == total_blocks);
}

TEST_CASE("netfilter::memory::MemoryAllocator copy, move, and lifetime safety") {
    SECTION("keeps chains alive until last block is destroyed") {
        auto block = MemoryBlock();

        {
            auto allocator = MemoryAllocator(128);
            block          = allocator.allocate();
            REQUIRE(static_cast<bool>(block));
            std::memset(block.head(), 0x5A, block.size());
        }

        REQUIRE(static_cast<bool>(block));
        CHECK(block.size() == 128);
        CHECK(block.head()[0] == 0x5A);
        CHECK(block.head()[127] == 0x5A);
    }

    SECTION("copied allocator shares the same underlying pool") {
        auto allocator1 = MemoryAllocator(32);
        auto allocator2 = allocator1;

        uint8_t *ptr = nullptr;
        {
            auto block = allocator1.allocate();
            REQUIRE(static_cast<bool>(block));
            ptr = block.head();
        }

        auto reused = allocator2.allocate();
        CHECK(reused.head() == ptr);
    }
}

} // namespace netfilter::memory::test

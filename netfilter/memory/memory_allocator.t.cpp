#include "memory_allocator.hpp"

#include <catch2/catch_test_macros.hpp>

#include <cstdint>
#include <cstring>
#include <memory>
#include <set>
#include <utility>
#include <vector>

namespace netfilter::memory::test {

TEST_CASE("netfilter::memory::MemoryAllocator basic allocation and alignment") {
    SECTION("allocates block aligned up to sizeof(void*)") {
        auto allocator = std::make_shared<MemoryAllocator>(13);
        auto block     = allocator->allocate();

        CHECK(static_cast<bool>(block));
        CHECK(block.head() != nullptr);
        CHECK(block.size() == 16);
    }

    SECTION("preserves exact size when already aligned") {
        auto allocator = std::make_shared<MemoryAllocator>(64);
        auto block     = allocator->allocate();

        CHECK(static_cast<bool>(block));
        CHECK(block.size() == 64);
    }

    SECTION("clamps small or zero sizes up to sizeof(void*)") {
        auto zero_allocator = std::make_shared<MemoryAllocator>(0);
        auto zero_block     = zero_allocator->allocate();
        CHECK(static_cast<bool>(zero_block));
        CHECK(zero_block.size() == sizeof(void *));

        auto small_allocator = std::make_shared<MemoryAllocator>(1);
        auto small_block     = small_allocator->allocate();
        CHECK(static_cast<bool>(small_block));
        CHECK(small_block.size() == sizeof(void *));
    }
}

TEST_CASE("netfilter::memory::MemoryAllocator block reuse on destruction") {
    auto allocator = std::make_shared<MemoryAllocator>(32);

    uint8_t *first_ptr = nullptr;
    {
        auto block = allocator->allocate();
        REQUIRE(static_cast<bool>(block));
        first_ptr = block.head();
        std::memset(first_ptr, 0xAB, block.size());
    }

    auto reused_block = allocator->allocate();
    CHECK(reused_block.head() == first_ptr);
    CHECK(reused_block.size() == 32);
}

TEST_CASE("netfilter::memory::MemoryAllocator multi-chain allocation") {
    auto allocator = std::make_shared<MemoryAllocator>(64);
    auto blocks    = std::vector<MemoryBlock>();
    auto addresses = std::set<uint8_t *>();

    constexpr size_t total_blocks = 300;
    blocks.reserve(total_blocks);

    for (size_t i = 0; i < total_blocks; ++i) {
        auto block = allocator->allocate();
        REQUIRE(static_cast<bool>(block));
        CHECK(block.size() == 64);

        auto [it, inserted] = addresses.insert(block.head());
        CHECK(inserted);

        std::memset(block.head(), static_cast<int>(i & 0xFF), block.size());
        blocks.push_back(std::move(block));
    }

    CHECK(addresses.size() == total_blocks);
}

TEST_CASE("netfilter::memory::MemoryAllocator keeps chains alive until last block is destroyed") {
    auto block = MemoryBlock();

    {
        auto allocator = std::make_shared<MemoryAllocator>(128);
        block          = allocator->allocate();
        REQUIRE(static_cast<bool>(block));
        std::memset(block.head(), 0x5A, block.size());
    }

    REQUIRE(static_cast<bool>(block));
    CHECK(block.size() == 128);
    CHECK(block.head()[0] == 0x5A);
    CHECK(block.head()[127] == 0x5A);
}

} // namespace netfilter::memory::test

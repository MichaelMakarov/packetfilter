#pragma once

#include "serializer.hpp"

#include <cstddef>
#include <cstdint>
#include <span>

namespace netfilter::protocol {

class ChecksumHelper {
    uint32_t sum_ = 0;

  public:
    ChecksumHelper() = default;

    explicit ChecksumHelper(uint32_t initial_sum) noexcept
        : sum_{initial_sum} {
    }

    /**
     * @brief Append 16-bit big-endian words from a buffer into the running sum.
     *        Handles odd-length buffers by zero-padding the trailing byte on the right.
     */
    ChecksumHelper &append(std::span<uint8_t const> buffer) {
        size_t i = 0;

        for (; i + 1 < buffer.size(); i += 2) {
            sum_ += Serializer::get_value<uint16_t, true>(buffer.data() + i);
        }

        if (i < buffer.size()) {
            sum_ += static_cast<uint32_t>(buffer[i]) << 8;
        }

        return *this;
    }

    /**
     * @brief Append a single 16-bit host-order word (useful for pseudo-header fields like protocol or length).
     */
    ChecksumHelper &append_u16(uint16_t value) {
        sum_ += value;
        return *this;
    }

    /**
     * @brief Append a 32-bit host-order word (useful for IPv4 src/dst addresses in TCP/UDP pseudo-headers).
     */
    ChecksumHelper &append_u32(uint32_t value) {
        sum_ += (value >> 16) + (value & 0xffff);
        return *this;
    }

    /**
     * @brief Fold carries and compute the final 16-bit RFC 1071 one's-complement checksum.
     */
    [[nodiscard]] uint16_t calculate() const {
        uint32_t sum = sum_;
        while ((sum >> 16) != 0) {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        return static_cast<uint16_t>(~sum);
    }

    void reset() noexcept {
        sum_ = 0;
    }
};

} // namespace netfilter::protocol

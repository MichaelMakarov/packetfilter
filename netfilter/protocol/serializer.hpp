#pragma once

#include <bit>
#include <cstdint>
#include <cstring>
#include <type_traits>

namespace netfilter::protocol {

class Serializer {
    static constexpr bool k_reordering = std::endian::native == std::endian::little;

  public:
    template <typename T, bool to_host_order = true>
    static T get_value(uint8_t const *buffer_p) noexcept {
        T value;
        std::memcpy(&value, buffer_p, sizeof(value));
        if constexpr (to_host_order && k_reordering && std::is_integral_v<T>) {
            return std::byteswap(value);
        }
        return value;
    }

    template <bool from_host_order = true, typename T>
    static void set_value(uint8_t *buffer_p, T value) noexcept {
        if constexpr (from_host_order && k_reordering && std::is_integral_v<T>) {
            value = std::byteswap(value);
        }
        std::memcpy(buffer_p, &value, sizeof(value));
    }
};

} // namespace netfilter::protocol
#include "flow_key.hpp"

#include <algorithm>
#include <cstddef>
#include <cstring>

namespace netfilter::filter {

inline constexpr size_t k_elem_size = sizeof(uint64_t);

inline void hash_combine(size_t &seed, uint64_t value) noexcept {
    seed ^= value + 0x9e3779b97f4a7c15ULL + (seed << 6) + (seed >> 2);
}

FlowKey::FlowKey(protocol::IPv4Address client_addr, protocol::IPv4Address server_addr, uint16_t client_port, uint16_t server_port)
    : client_port_(client_port)
    , server_port_(server_port)
    , is_ipv6_(false) {
    std::ranges::copy(client_addr, client_addr_.begin());
    std::ranges::copy(server_addr, server_addr_.begin());
}

FlowKey::FlowKey(protocol::IPv6Address client_addr, protocol::IPv6Address server_addr, uint16_t client_port, uint16_t server_port)
    : client_port_(client_port)
    , server_port_(server_port)
    , is_ipv6_(true) {
    std::ranges::copy(client_addr, client_addr_.begin());
    std::ranges::copy(server_addr, server_addr_.begin());
}

size_t FlowKey::hash() const noexcept {
    size_t seed  = static_cast<size_t>(is_ipv6_);
    auto   array = std::array<uint64_t, 5>();
    std::memcpy(&array[0], client_addr_.data(), k_elem_size);
    std::memcpy(&array[1], client_addr_.data() + k_elem_size, k_elem_size);
    std::memcpy(&array[2], server_addr_.data(), k_elem_size);
    std::memcpy(&array[3], server_addr_.data() + k_elem_size, k_elem_size);
    array[4] = static_cast<uint64_t>(client_port_) << 16 | static_cast<uint64_t>(server_port_);
    for (uint64_t value : array) {
        hash_combine(seed, value);
    }
    return seed;
}

} // namespace netfilter::filter
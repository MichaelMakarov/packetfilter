#pragma once

#include "netfilter/protocol/type_def.hpp"

#include <array>
#include <cstdint>

namespace netfilter::filter {

class FlowKey {
    using Buffer = std::array<uint8_t, 16>;

    Buffer   client_addr_{};
    Buffer   server_addr_{};
    uint16_t client_port_ = 0;
    uint16_t server_port_ = 0;
    bool     is_ipv6_     = false;

  public:
    FlowKey() = default;

    FlowKey(protocol::IPv4Address client_addr, protocol::IPv4Address server_addr, uint16_t client_port, uint16_t server_port);

    FlowKey(protocol::IPv6Address client_addr, protocol::IPv6Address server_addr, uint16_t client_port, uint16_t server_port);

    size_t hash() const noexcept;

    friend bool operator==(FlowKey const &left, FlowKey const &right) = default;
};

} // namespace netfilter::filter
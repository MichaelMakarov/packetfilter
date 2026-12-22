#pragma once

#include <cstdint>
#include <span>

namespace netfilter::protocol {

using IPv4Address = std::span<uint8_t const, 4>;
using IPv6Address = std::span<uint8_t const, 16>;

} // namespace netfilter::protocol
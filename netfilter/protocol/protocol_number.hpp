#pragma once

#include <cstdint>

namespace netfilter::protocol {

enum class ProtocolNumber : uint8_t {
    unknown   = 0,
    ICMP      = 1,
    TCP       = 6,
    UDP       = 17,
    IPv6      = 41,
    IPv6Route = 43,
    IPv6Frag  = 44,
    GRE       = 47,
    TLSP      = 56,
    IPv6ICMP  = 58,
    IPv6NoNxt = 59,
    IPv6Opts  = 60,
    SCTP      = 132,
};

} // namespace netfilter::protocol
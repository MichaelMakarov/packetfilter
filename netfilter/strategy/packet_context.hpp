#pragma once

#include "netfilter/filter/connection_state.hpp"
#include "netfilter/memory/memory_block.hpp"
#include "netfilter/protocol/packet_viewer.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <vector>

namespace netfilter::strategy {

enum class ApplicationProtocol : uint8_t {
    unknown,
    TLS,
    HTTP,
};

struct PacketContext {
    memory::MemoryBlock                  block;
    protocol::PacketViewer               viewer;
    bool                                 is_ipv6       = false;
    ApplicationProtocol                  app_protocol  = ApplicationProtocol::unknown;
    size_t                               target_offset = 0; // Offset of SNI (TLS) or Host value (HTTP) inside L5 payload
    size_t                               target_length = 0; // Length of SNI or Host value
    size_t                               header_offset = 0; // Offset of "Host:" header name (HTTP only)
    std::optional<filter::ConnectionState> conn_state;
};

using PacketBatch = std::vector<memory::MemoryBlock>;

} // namespace netfilter::strategy

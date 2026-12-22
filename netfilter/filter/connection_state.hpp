#pragma once

#include <cstdint>

namespace netfilter::filter {

/**
 * @brief Observed state of the cleint-server connection
 */
struct ConnectionState {
    uint8_t server_ttl    = 0; // Last observed inbound TTL / Hop-Limit from server
    uint8_t estimated_hop = 0; // Estimated hop distance to server (0 if unknown)
};

} // namespace netfilter::filter
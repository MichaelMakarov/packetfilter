#pragma once

#include <cstdint>

namespace netfilter::protocol {

/**
 * @brief A non-owning viewer of protocol headers and payload inside an IP packet.
 *        When no Ethernet header is present, eth_hdr_p == ip_hdr_p.
 */
struct PacketViewer {
    uint8_t *eth_hdr_p = nullptr; // pointer to start of frame (equals ip_hdr_p if no Ethernet header)
    uint8_t *ip_hdr_p  = nullptr; // pointer to IPv4/IPv6 header
    uint8_t *l4_hdr_p  = nullptr; // pointer to transport protocol header
    uint8_t *l5_hdr_p  = nullptr; // pointer to application protocol payload
    uint8_t *end_p     = nullptr; // pointer to one-past-the-end of the packet
};

} // namespace netfilter::protocol

#pragma once

#include <cstddef>
#include <cstdint>

namespace netfilter::filter {

/**
 * @brief A read-only non-owning viewer of Layer 3/4/5 headers and payload inside an IP packet.
 */
struct PacketViewer {
    uint8_t const *ip_hdr_p = nullptr; // pointer to IPv4/IPv6 header
    uint8_t const *l4_hdr_p = nullptr; // pointer to transport protocol header
    uint8_t const *l5_hdr_p = nullptr; // pointer to application protocol payload
    uint8_t const *end_p    = nullptr; // pointer to one-past-the-end of the packet

    size_t size() const noexcept {
        return static_cast<size_t>(end_p - ip_hdr_p);
    }

    size_t l4_offset() const noexcept {
        return static_cast<size_t>(l4_hdr_p - ip_hdr_p);
    }

    size_t l5_offset() const noexcept {
        return static_cast<size_t>(l5_hdr_p - ip_hdr_p);
    }
};

} // namespace netfilter::filter

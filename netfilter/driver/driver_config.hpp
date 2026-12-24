#pragma once

#include <cstddef>
#include <cstdint>
#include <span>

namespace netfilter::driver {

struct DriverConfig {
    static inline constexpr size_t   k_jumbo_frame_buffer_size = 16384; // Fits 9000-byte MTU jumbo frames
    static inline constexpr size_t   k_max_ip_buffer_size      = 65536; // Fits max 65535-byte IPv4/IPv6 + LSO/GSO packets
    static inline constexpr uint16_t k_http_port               = 80;    // IANA HTTP port
    static inline constexpr uint16_t k_tls_port                = 443;   // IANA TLS port

    std::span<uint16_t const> tcp_ports;
    size_t                    buffer_size = k_jumbo_frame_buffer_size;
};

} // namespace netfilter::driver

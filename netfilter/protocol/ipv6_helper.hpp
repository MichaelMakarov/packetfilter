#pragma once

#include "protocol_number.hpp"
#include "serializer.hpp"
#include "type_def.hpp"

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <span>

namespace netfilter::protocol {

class IPv6Helper {
  public:
    static inline constexpr uint8_t k_version     = 6;
    static inline constexpr size_t  k_header_size = 40;

    static bool check_version(uint8_t const *header_p) noexcept {
        return (header_p[0] >> 4) == k_version;
    }

    static void set_version(uint8_t *header_p) noexcept {
        header_p[0] = static_cast<uint8_t>((k_version << 4) | (header_p[0] & 0x0f));
    }

    static uint8_t get_traffic_class(uint8_t const *header_p) noexcept {
        return static_cast<uint8_t>(((header_p[0] & 0x0f) << 4) | (header_p[1] >> 4));
    }

    static void set_traffic_class(uint8_t *header_p, uint8_t traffic_class) noexcept {
        header_p[0] = static_cast<uint8_t>((header_p[0] & 0xf0) | (traffic_class >> 4));
        header_p[1] = static_cast<uint8_t>((traffic_class << 4) | (header_p[1] & 0x0f));
    }

    static uint32_t get_flow_label(uint8_t const *header_p) noexcept {
        return (static_cast<uint32_t>(header_p[1] & 0x0f) << 16) | (static_cast<uint32_t>(header_p[2]) << 8) |
               static_cast<uint32_t>(header_p[3]);
    }

    static void set_flow_label(uint8_t *header_p, uint32_t flow_label) noexcept {
        header_p[1] = static_cast<uint8_t>((header_p[1] & 0xf0) | ((flow_label >> 16) & 0x0f));
        header_p[2] = static_cast<uint8_t>((flow_label >> 8) & 0xff);
        header_p[3] = static_cast<uint8_t>(flow_label & 0xff);
    }

    static uint16_t get_payload_length(uint8_t const *header_p) noexcept {
        return Serializer::get_value<uint16_t, true>(header_p + 4);
    }

    static void set_payload_length(uint8_t *header_p, uint16_t payload_len) noexcept {
        Serializer::set_value<true>(header_p + 4, payload_len);
    }

    static ProtocolNumber get_next_header(uint8_t const *header_p) noexcept {
        return static_cast<ProtocolNumber>(header_p[6]);
    }

    static void set_next_header(uint8_t *header_p, ProtocolNumber next_header) noexcept {
        header_p[6] = static_cast<uint8_t>(next_header);
    }

    static uint8_t get_hop_limit(uint8_t const *header_p) noexcept {
        return header_p[7];
    }

    static void set_hop_limit(uint8_t *header_p, uint8_t hop_limit) noexcept {
        header_p[7] = hop_limit;
    }

    static IPv6Address get_src_address(uint8_t const *header_p) noexcept {
        return IPv6Address(header_p + 8, 16);
    }

    static void set_src_address(uint8_t *header_p, IPv6Address addr) noexcept {
        std::memcpy(header_p + 8, addr.data(), 16);
    }

    static IPv6Address get_dst_address(uint8_t const *header_p) noexcept {
        return IPv6Address(header_p + 24, 16);
    }

    static void set_dst_address(uint8_t *header_p, IPv6Address addr) noexcept {
        std::memcpy(header_p + 24, addr.data(), 16);
    }
};

} // namespace netfilter::protocol

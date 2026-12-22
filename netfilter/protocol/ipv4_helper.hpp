#pragma once

#include "checksum_helper.hpp"
#include "protocol_number.hpp"
#include "serializer.hpp"
#include "type_def.hpp"

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <span>

namespace netfilter::protocol {

class IPv4Helper {
  public:
    static inline constexpr uint8_t k_version     = 4;
    static inline constexpr size_t  k_header_size = 20;

    static bool check_version(uint8_t const *header_p) noexcept {
        return (header_p[0] >> 4) == k_version;
    }

    static uint8_t get_hlen(uint8_t const *header_p) noexcept {
        return header_p[0] & 0x0f;
    }

    static void set_hlen(uint8_t *header_p, uint8_t value) noexcept {
        header_p[0] = static_cast<uint8_t>((k_version << 4) | (value & 0x0f));
    }

    static size_t get_header_size(uint8_t const *header_p) noexcept {
        return static_cast<size_t>(get_hlen(header_p)) << 2;
    }

    static uint16_t get_total_length(uint8_t const *header_p) noexcept {
        return Serializer::get_value<uint16_t, true>(header_p + 2);
    }

    static void set_total_length(uint8_t *header_p, uint16_t total_len) noexcept {
        Serializer::set_value<true>(header_p + 2, total_len);
    }

    static uint16_t get_id(uint8_t const *header_p) noexcept {
        return Serializer::get_value<uint16_t, true>(header_p + 4);
    }

    static void set_id(uint8_t *header_p, uint16_t id) noexcept {
        Serializer::set_value<true>(header_p + 4, id);
    }

    static bool get_df(uint8_t const *header_p) noexcept {
        return (header_p[6] & 0b0100'0000) != 0;
    }

    static bool get_mf(uint8_t const *header_p) noexcept {
        return (header_p[6] & 0b0010'0000) != 0;
    }

    static uint16_t get_offset(uint8_t const *header_p) noexcept {
        return static_cast<uint16_t>(((header_p[6] & 0x1f) << 8) | header_p[7]);
    }

    static void set_flags_and_offset(uint8_t *header_p, bool df, bool mf, uint16_t offset) noexcept {
        header_p[6] = static_cast<uint8_t>((df << 6) | (mf << 5) | ((offset >> 8) & 0x1f));
        header_p[7] = static_cast<uint8_t>(offset);
    }

    static uint8_t get_ttl(uint8_t const *header_p) noexcept {
        return header_p[8];
    }

    static void set_ttl(uint8_t *header_p, uint8_t ttl) noexcept {
        header_p[8] = ttl;
    }

    static ProtocolNumber get_protocol(uint8_t const *header_p) noexcept {
        return static_cast<ProtocolNumber>(header_p[9]);
    }

    static void set_protocol(uint8_t *header_p, ProtocolNumber protocol) noexcept {
        header_p[9] = static_cast<uint8_t>(protocol);
    }

    static void update_checksum(uint8_t *header_p) noexcept {
        // RFC 1071
        size_t   header_size = get_header_size(header_p);
        uint16_t checksum    = ChecksumHelper().append({header_p, 10}).append({header_p + 12, header_size - 12}).calculate();
        Serializer::set_value<true>(header_p + 10, checksum);
    }

    static IPv4Address get_src_address(uint8_t const *header_p) noexcept {
        return IPv4Address(header_p + 12, 4);
    }

    static void set_src_address(uint8_t *header_p, IPv4Address addr) noexcept {
        std::memcpy(header_p + 12, addr.data(), 4);
    }

    static IPv4Address get_dst_address(uint8_t const *header_p) noexcept {
        return IPv4Address(header_p + 16, 4);
    }

    static void set_dst_address(uint8_t *header_p, IPv4Address addr) noexcept {
        std::memcpy(header_p + 16, addr.data(), 4);
    }
};

} // namespace netfilter::protocol

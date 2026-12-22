#pragma once

#include "checksum_helper.hpp"
#include "protocol_number.hpp"
#include "serializer.hpp"
#include "type_def.hpp"

#include <cstddef>
#include <cstdint>
#include <span>

namespace netfilter::protocol {

class TCPHelper {
  public:
    static inline constexpr size_t k_header_size = 20; // minimum TCP header size in bytes

    enum class Flag : uint8_t {
        FIN = 0b0000'0001,
        SYN = 0b0000'0010,
        RST = 0b0000'0100,
        PSH = 0b0000'1000,
        ACK = 0b0001'0000,
        URG = 0b0010'0000,
        ECE = 0b0100'0000,
        CWR = 0b1000'0000,
    };

    static uint16_t get_src_port(uint8_t const *header_p) noexcept {
        return Serializer::get_value<uint16_t, true>(header_p);
    }

    static void set_src_port(uint8_t *header_p, uint16_t port) noexcept {
        Serializer::set_value<true>(header_p, port);
    }

    static uint16_t get_dst_port(uint8_t const *header_p) noexcept {
        return Serializer::get_value<uint16_t, true>(header_p + 2);
    }

    static void set_dst_port(uint8_t *header_p, uint16_t port) noexcept {
        Serializer::set_value<true>(header_p + 2, port);
    }

    static uint32_t get_seq_number(uint8_t const *header_p) noexcept {
        return Serializer::get_value<uint32_t, true>(header_p + 4);
    }

    static void set_seq_number(uint8_t *header_p, uint32_t seq) noexcept {
        Serializer::set_value<true>(header_p + 4, seq);
    }

    static uint32_t get_ack_number(uint8_t const *header_p) noexcept {
        return Serializer::get_value<uint32_t, true>(header_p + 8);
    }

    static void set_ack_number(uint8_t *header_p, uint32_t ack) noexcept {
        Serializer::set_value<true>(header_p + 8, ack);
    }

    static uint8_t get_data_offset(uint8_t const *header_p) noexcept {
        return header_p[12] >> 4;
    }

    static void set_data_offset(uint8_t *header_p, uint8_t value) noexcept {
        header_p[12] = static_cast<uint8_t>((value << 4) | (header_p[12] & 0x0f));
    }

    static size_t get_header_size(uint8_t const *header_p) noexcept {
        return static_cast<size_t>(get_data_offset(header_p)) << 2;
    }

    static uint8_t get_flags(uint8_t const *header_p) noexcept {
        return header_p[13];
    }

    static void set_flags(uint8_t *header_p, uint8_t flags) noexcept {
        header_p[13] = flags;
    }

    static bool has_flag(uint8_t const *header_p, Flag flag) noexcept {
        return (header_p[13] & static_cast<uint8_t>(flag)) != 0;
    }

    static void set_flag(uint8_t *header_p, Flag flag, bool enabled) noexcept {
        uint8_t mask = static_cast<uint8_t>(flag);
        if (enabled) {
            header_p[13] |= mask;
        } else {
            header_p[13] &= static_cast<uint8_t>(~mask);
        }
    }

    static uint16_t get_window_size(uint8_t const *header_p) noexcept {
        return Serializer::get_value<uint16_t, true>(header_p + 14);
    }

    static void set_window_size(uint8_t *header_p, uint16_t window) noexcept {
        Serializer::set_value<true>(header_p + 14, window);
    }

    static uint16_t get_checksum(uint8_t const *header_p) noexcept {
        return Serializer::get_value<uint16_t, true>(header_p + 16);
    }

    static void set_checksum(uint8_t *header_p, uint16_t checksum) noexcept {
        Serializer::set_value<true>(header_p + 16, checksum);
    }

    static void update_checksum_ipv4(uint8_t *tcp_header_p, uint16_t tcp_total_len, IPv4Address src_addr, IPv4Address dst_addr) noexcept {
        uint16_t checksum = ChecksumHelper()
                                .append(src_addr)
                                .append(dst_addr)
                                .append_u16(static_cast<uint16_t>(ProtocolNumber::TCP))
                                .append_u16(tcp_total_len)
                                .append({tcp_header_p, 16})
                                .append({tcp_header_p + 18, static_cast<size_t>(tcp_total_len) - 18})
                                .calculate();
        Serializer::set_value<true>(tcp_header_p + 16, checksum);
    }

    static void update_checksum_ipv6(uint8_t *tcp_header_p, uint32_t tcp_total_len, IPv6Address src_addr, IPv6Address dst_addr) noexcept {
        uint16_t checksum = ChecksumHelper()
                                .append(src_addr)
                                .append(dst_addr)
                                .append_u32(tcp_total_len)
                                .append_u32(static_cast<uint32_t>(ProtocolNumber::TCP))
                                .append({tcp_header_p, 16})
                                .append({tcp_header_p + 18, static_cast<size_t>(tcp_total_len) - 18})
                                .calculate();
        Serializer::set_value<true>(tcp_header_p + 16, checksum);
    }

    static uint16_t get_urgent_pointer(uint8_t const *header_p) noexcept {
        return Serializer::get_value<uint16_t, true>(header_p + 18);
    }

    static void set_urgent_pointer(uint8_t *header_p, uint16_t urgent_ptr) noexcept {
        Serializer::set_value<true>(header_p + 18, urgent_ptr);
    }
};

} // namespace netfilter::protocol

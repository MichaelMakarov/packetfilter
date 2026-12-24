// packet_dissector.cpp
#include "packet_dissector.hpp"

#include "netfilter/protocol/ipv4_helper.hpp"
#include "netfilter/protocol/ipv6_helper.hpp"
#include "netfilter/protocol/serializer.hpp"
#include "netfilter/protocol/tcp_helper.hpp"

#include <cstddef>

namespace netfilter::filter {
namespace {

bool is_ipv6_extension_header(protocol::ProtocolNumber next_hdr) noexcept {
    return next_hdr == protocol::ProtocolNumber::unknown || // IPv6 Hop-by-Hop Options (0)
           next_hdr == protocol::ProtocolNumber::IPv6Route || next_hdr == protocol::ProtocolNumber::IPv6Frag ||
           next_hdr == protocol::ProtocolNumber::IPv6Opts;
}

} // namespace

std::optional<DissectedPacket> PacketDissector::dissect(std::span<uint8_t const> buffer) noexcept {
    if (buffer.empty()) [[unlikely]] {
        return std::nullopt;
    }

    auto result            = DissectedPacket();
    result.viewer.ip_hdr_p = buffer.data();
    result.viewer.end_p    = buffer.data() + buffer.size();

    uint8_t version = result.viewer.ip_hdr_p[0] >> 4;

    if (version == protocol::IPv4Helper::k_version) {
        if (buffer.size() < protocol::IPv4Helper::k_header_size) [[unlikely]] {
            return std::nullopt;
        }

        size_t   ihl_bytes = protocol::IPv4Helper::get_header_size(result.viewer.ip_hdr_p);
        uint16_t total_len = protocol::IPv4Helper::get_total_length(result.viewer.ip_hdr_p);

        if (ihl_bytes < protocol::IPv4Helper::k_header_size || total_len < ihl_bytes || total_len > buffer.size()) [[unlikely]] {
            return std::nullopt;
        }

        result.viewer.end_p = result.viewer.ip_hdr_p + total_len;

        if (protocol::IPv4Helper::get_offset(result.viewer.ip_hdr_p) != 0) [[unlikely]] {
            return std::nullopt;
        }

        result.is_ipv6         = false;
        result.l4_protocol     = protocol::IPv4Helper::get_protocol(result.viewer.ip_hdr_p);
        result.viewer.l4_hdr_p = result.viewer.ip_hdr_p + ihl_bytes;

    } else if (version == protocol::IPv6Helper::k_version) {
        if (buffer.size() < protocol::IPv6Helper::k_header_size) [[unlikely]] {
            return std::nullopt;
        }

        uint16_t payload_len = protocol::IPv6Helper::get_payload_length(result.viewer.ip_hdr_p);
        size_t   total_len   = protocol::IPv6Helper::k_header_size + static_cast<size_t>(payload_len);

        if (total_len > buffer.size()) [[unlikely]] {
            return std::nullopt;
        }

        result.viewer.end_p = result.viewer.ip_hdr_p + total_len;
        result.is_ipv6      = true;

        auto           next_hdr = protocol::IPv6Helper::get_next_header(result.viewer.ip_hdr_p);
        uint8_t const *cursor_p = result.viewer.ip_hdr_p + protocol::IPv6Helper::k_header_size;

        while (is_ipv6_extension_header(next_hdr)) {
            if (cursor_p + 2 > result.viewer.end_p) [[unlikely]] {
                return std::nullopt;
            }

            auto   upcoming = static_cast<protocol::ProtocolNumber>(cursor_p[0]);
            size_t ext_len  = 0;

            if (next_hdr == protocol::ProtocolNumber::IPv6Frag) {
                ext_len = 8;
                if (cursor_p + ext_len > result.viewer.end_p) [[unlikely]] {
                    return std::nullopt;
                }
                uint16_t frag_offset = protocol::Serializer::get_value<uint16_t, true>(cursor_p + 2) >> 3;
                if (frag_offset != 0) [[unlikely]] {
                    return std::nullopt;
                }
            } else {
                ext_len = (static_cast<size_t>(cursor_p[1]) + 1) * 8;
                if (cursor_p + ext_len > result.viewer.end_p) [[unlikely]] {
                    return std::nullopt;
                }
            }

            cursor_p += ext_len;
            next_hdr = upcoming;
        }

        result.l4_protocol     = next_hdr;
        result.viewer.l4_hdr_p = cursor_p;

    } else {
        return std::nullopt;
    }

    size_t remaining_l4 = static_cast<size_t>(result.viewer.end_p - result.viewer.l4_hdr_p);

    if (result.l4_protocol == protocol::ProtocolNumber::TCP) {
        if (remaining_l4 < protocol::TCPHelper::k_header_size) [[unlikely]] {
            return std::nullopt;
        }

        size_t tcp_hdr_size = protocol::TCPHelper::get_header_size(result.viewer.l4_hdr_p);
        if (tcp_hdr_size < protocol::TCPHelper::k_header_size || tcp_hdr_size > remaining_l4) [[unlikely]] {
            return std::nullopt;
        }

        result.viewer.l5_hdr_p = result.viewer.l4_hdr_p + tcp_hdr_size;

    } else {
        result.viewer.l5_hdr_p = result.viewer.l4_hdr_p;
    }

    return result;
}

} // namespace netfilter::filter

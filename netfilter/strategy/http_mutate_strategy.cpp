#include "http_mutate_strategy.hpp"

#include "netfilter/protocol/ipv4_helper.hpp"
#include "netfilter/protocol/ipv6_helper.hpp"
#include "netfilter/protocol/tcp_helper.hpp"

#include <cstring>

namespace netfilter::strategy {

void HttpMutateStrategy::apply(PacketContext &ctx) const {
    if (ctx.app_protocol != ApplicationProtocol::HTTP) {
        return;
    }

    size_t total_size   = static_cast<size_t>(ctx.viewer.end_p - ctx.viewer.eth_hdr_p);
    size_t ip_offset    = static_cast<size_t>(ctx.viewer.ip_hdr_p - ctx.viewer.eth_hdr_p);
    size_t l4_offset    = static_cast<size_t>(ctx.viewer.l4_hdr_p - ctx.viewer.eth_hdr_p);
    size_t payload_size = static_cast<size_t>(ctx.viewer.end_p - ctx.viewer.l5_hdr_p);

    if (ctx.header_offset + 5 > payload_size) [[unlikely]] {
        return;
    }

    uint8_t *header_p = ctx.viewer.l5_hdr_p + ctx.header_offset;

    // 1. Mix "Host:" casing -> "hOsT:"
    header_p[0] = 'h';
    header_p[1] = 'O';
    header_p[2] = 's';
    header_p[3] = 'T';

    // 2. Remove single space after "Host:" if present (e.g., "hOsT: example.com" -> "hOsT:example.com")
    bool length_changed = false;
    if (ctx.header_offset + 5 < payload_size && header_p[5] == ' ') {
        size_t tail_bytes = payload_size - (ctx.header_offset + 6);
        std::memmove(header_p + 5, header_p + 6, tail_bytes);

        --total_size;
        ctx.block.resize(total_size);
        ctx.viewer.end_p = ctx.block.tail();

        if (ctx.target_offset > ctx.header_offset + 5) {
            --ctx.target_offset;
        }
        length_changed = true;
    }

    // 3. Recalculate IP length (if shrunk) and IP/TCP checksums
    uint16_t tcp_total_len = static_cast<uint16_t>(total_size - l4_offset);

    if (ctx.is_ipv6) {
        if (length_changed) {
            uint16_t ipv6_payload_len = static_cast<uint16_t>(total_size - ip_offset - protocol::IPv6Helper::k_header_size);
            protocol::IPv6Helper::set_payload_length(ctx.viewer.ip_hdr_p, ipv6_payload_len);
        }
        auto src_addr = protocol::IPv6Helper::get_src_address(ctx.viewer.ip_hdr_p);
        auto dst_addr = protocol::IPv6Helper::get_dst_address(ctx.viewer.ip_hdr_p);
        protocol::TCPHelper::update_checksum_ipv6(ctx.viewer.l4_hdr_p, tcp_total_len, src_addr, dst_addr);
    } else {
        if (length_changed) {
            uint16_t ipv4_total_len = static_cast<uint16_t>(total_size - ip_offset);
            protocol::IPv4Helper::set_total_length(ctx.viewer.ip_hdr_p, ipv4_total_len);
            protocol::IPv4Helper::update_checksum(ctx.viewer.ip_hdr_p);
        }
        auto src_addr = protocol::IPv4Helper::get_src_address(ctx.viewer.ip_hdr_p);
        auto dst_addr = protocol::IPv4Helper::get_dst_address(ctx.viewer.ip_hdr_p);
        protocol::TCPHelper::update_checksum_ipv4(ctx.viewer.l4_hdr_p, tcp_total_len, src_addr, dst_addr);
    }
}

} // namespace netfilter::strategy

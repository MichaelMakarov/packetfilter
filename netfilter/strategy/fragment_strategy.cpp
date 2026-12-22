#include "fragment_strategy.hpp"

#include "netfilter/protocol/ipv4_helper.hpp"
#include "netfilter/protocol/ipv6_helper.hpp"
#include "netfilter/protocol/tcp_helper.hpp"

#include <algorithm>
#include <cstring>
#include <utility>
#include <vector>

namespace netfilter::strategy {

FragmentStrategy::FragmentStrategy(memory::MemoryAllocator &allocator, SenderInterface &sender, size_t fragments_count) noexcept
    : allocator_{allocator}
    , sender_{sender}
    , fragments_count_{fragments_count} {
}

void FragmentStrategy::apply(PacketContext &ctx) const {
    size_t payload_size = static_cast<size_t>(ctx.viewer.end_p - ctx.viewer.l5_hdr_p);

    if (fragments_count_ <= 1 || payload_size < fragments_count_ || ctx.app_protocol == ApplicationProtocol::unknown) {
        sender_.send(std::move(ctx.block));
        return;
    }

    size_t headers_size = static_cast<size_t>(ctx.viewer.l5_hdr_p - ctx.viewer.eth_hdr_p);
    size_t ip_offset    = static_cast<size_t>(ctx.viewer.ip_hdr_p - ctx.viewer.eth_hdr_p);
    size_t l4_offset    = static_cast<size_t>(ctx.viewer.l4_hdr_p - ctx.viewer.eth_hdr_p);

    // First split lands inside SNI / HTTP Host (or at byte 1 if target_length is 0)
    size_t first_split = ctx.target_length > 0 ? (ctx.target_offset + std::max<size_t>(1, ctx.target_length / 2)) : 1;
    first_split        = std::clamp<size_t>(first_split, 1, payload_size - (fragments_count_ - 1));

    // Build chunk boundaries
    auto split_points = std::vector<size_t>();
    split_points.reserve(fragments_count_ + 1);
    split_points.push_back(0);
    split_points.push_back(first_split);

    size_t remaining_bytes  = payload_size - first_split;
    size_t remaining_chunks = fragments_count_ - 1;
    size_t cursor           = first_split;

    for (size_t c = 1; c < remaining_chunks; ++c) {
        size_t chunk_len = remaining_bytes / (remaining_chunks - c + 1);
        cursor += std::max<size_t>(1, chunk_len);
        split_points.push_back(cursor);
    }
    split_points.push_back(payload_size);

    uint32_t base_seq = protocol::TCPHelper::get_seq_number(ctx.viewer.l4_hdr_p);
    uint16_t base_id  = ctx.is_ipv6 ? 0 : protocol::IPv4Helper::get_id(ctx.viewer.ip_hdr_p);

    for (size_t idx = 0; idx < fragments_count_; ++idx) {
        size_t chunk_start = split_points[idx];
        size_t chunk_len   = split_points[idx + 1] - chunk_start;
        size_t seg_size    = headers_size + chunk_len;
        bool   is_last     = (idx == fragments_count_ - 1);

        auto seg_block = allocator_.allocate();
        if (seg_block.size() < seg_size) {
            continue;
        }
        seg_block.resize(seg_size);

        // Copy L2 + L3 + L4 headers and slice of L5 payload
        std::memcpy(seg_block.head(), ctx.viewer.eth_hdr_p, headers_size);
        std::memcpy(seg_block.head() + headers_size, ctx.viewer.l5_hdr_p + chunk_start, chunk_len);

        uint8_t *seg_ip  = seg_block.head() + ip_offset;
        uint8_t *seg_tcp = seg_block.head() + l4_offset;

        protocol::TCPHelper::set_seq_number(seg_tcp, static_cast<uint32_t>(base_seq + chunk_start));
        if (!is_last) {
            protocol::TCPHelper::set_flag(seg_tcp, protocol::TCPHelper::Flag::PSH, false);
        }

        uint16_t tcp_total_len = static_cast<uint16_t>(seg_size - l4_offset);

        if (ctx.is_ipv6) {
            uint16_t ipv6_payload_len = static_cast<uint16_t>(seg_size - ip_offset - protocol::IPv6Helper::k_header_size);
            protocol::IPv6Helper::set_payload_length(seg_ip, ipv6_payload_len);

            auto src_addr = protocol::IPv6Helper::get_src_address(seg_ip);
            auto dst_addr = protocol::IPv6Helper::get_dst_address(seg_ip);
            protocol::TCPHelper::update_checksum_ipv6(seg_tcp, tcp_total_len, src_addr, dst_addr);
        } else {
            uint16_t ipv4_total_len = static_cast<uint16_t>(seg_size - ip_offset);
            protocol::IPv4Helper::set_total_length(seg_ip, ipv4_total_len);
            protocol::IPv4Helper::set_id(seg_ip, static_cast<uint16_t>(base_id + idx));
            protocol::IPv4Helper::update_checksum(seg_ip);

            auto src_addr = protocol::IPv4Helper::get_src_address(seg_ip);
            auto dst_addr = protocol::IPv4Helper::get_dst_address(seg_ip);
            protocol::TCPHelper::update_checksum_ipv4(seg_tcp, tcp_total_len, src_addr, dst_addr);
        }

        sender_.send(std::move(seg_block));
    }
}

} // namespace netfilter::strategy

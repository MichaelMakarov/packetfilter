#include "fake_packet_strategy.hpp"

#include "netfilter/protocol/ipv4_helper.hpp"
#include "netfilter/protocol/ipv6_helper.hpp"
#include "netfilter/protocol/tcp_helper.hpp"

#include <algorithm>
#include <cstring>
#include <utility>

namespace netfilter::strategy {

FakePacketStrategy::FakePacketStrategy(memory::MemoryAllocator &allocator,
                                       SenderInterface         &sender,
                                       size_t                   fake_count,
                                       uint8_t                  default_ttl) noexcept
    : allocator_{allocator}
    , sender_{sender}
    , fake_count_{fake_count}
    , default_ttl_{default_ttl} {
}

void FakePacketStrategy::apply(PacketContext &ctx) const {
    if (fake_count_ == 0 || ctx.app_protocol == ApplicationProtocol::unknown) {
        return;
    }

    size_t total_size = static_cast<size_t>(ctx.viewer.end_p - ctx.viewer.eth_hdr_p);
    size_t ip_offset  = static_cast<size_t>(ctx.viewer.ip_hdr_p - ctx.viewer.eth_hdr_p);
    size_t l4_offset  = static_cast<size_t>(ctx.viewer.l4_hdr_p - ctx.viewer.eth_hdr_p);
    size_t l5_offset  = static_cast<size_t>(ctx.viewer.l5_hdr_p - ctx.viewer.eth_hdr_p);

    uint8_t fake_ttl = default_ttl_;
    if (ctx.conn_state.has_value() && ctx.conn_state->estimated_hop > 0) {
        fake_ttl = static_cast<uint8_t>(std::max<uint8_t>(1, static_cast<uint8_t>(ctx.conn_state->estimated_hop - 1)));
    }

    for (size_t i = 0; i < fake_count_; ++i) {
        auto fake_block = allocator_.allocate();
        if (fake_block.size() < total_size) {
            continue;
        }
        fake_block.resize(total_size);
        std::memcpy(fake_block.head(), ctx.viewer.eth_hdr_p, total_size);

        uint8_t *fake_ip  = fake_block.head() + ip_offset;
        uint8_t *fake_tcp = fake_block.head() + l4_offset;
        uint8_t *fake_l5  = fake_block.head() + l5_offset;

        // Overwrite SNI / Host bytes with dummy domain characters
        if (ctx.target_length > 0 && l5_offset + ctx.target_offset + ctx.target_length <= total_size) {
            std::memset(fake_l5 + ctx.target_offset, 'a', ctx.target_length);
        }

        uint16_t tcp_total_len = static_cast<uint16_t>(total_size - l4_offset);

        if (ctx.is_ipv6) {
            protocol::IPv6Helper::set_hop_limit(fake_ip, fake_ttl);
            auto src_addr = protocol::IPv6Helper::get_src_address(fake_ip);
            auto dst_addr = protocol::IPv6Helper::get_dst_address(fake_ip);
            protocol::TCPHelper::update_checksum_ipv6(fake_tcp, tcp_total_len, src_addr, dst_addr);
        } else {
            protocol::IPv4Helper::set_ttl(fake_ip, fake_ttl);
            uint16_t base_id = protocol::IPv4Helper::get_id(fake_ip);
            protocol::IPv4Helper::set_id(fake_ip, static_cast<uint16_t>(base_id + i + 1));
            protocol::IPv4Helper::update_checksum(fake_ip);

            auto src_addr = protocol::IPv4Helper::get_src_address(fake_ip);
            auto dst_addr = protocol::IPv4Helper::get_dst_address(fake_ip);
            protocol::TCPHelper::update_checksum_ipv4(fake_tcp, tcp_total_len, src_addr, dst_addr);
        }

        // Intentionally corrupt TCP checksum so destination server drops the decoy
        uint16_t valid_csum = protocol::TCPHelper::get_checksum(fake_tcp);
        protocol::TCPHelper::set_checksum(fake_tcp, static_cast<uint16_t>(valid_csum ^ 0xFFFF));

        sender_.send(std::move(fake_block));
    }
}

} // namespace netfilter::strategy

#include "packet_processor.hpp"

#include "netfilter/filter/packet_dissector.hpp"
#include "netfilter/protocol/http_helper.hpp"
#include "netfilter/protocol/ipv4_helper.hpp"
#include "netfilter/protocol/ipv6_helper.hpp"
#include "netfilter/protocol/protocol_number.hpp"
#include "netfilter/protocol/tcp_helper.hpp"
#include "netfilter/protocol/tls_helper.hpp"
#include "netfilter/strategy/fake_packet_strategy.hpp"
#include "netfilter/strategy/fragment_strategy.hpp"
#include "netfilter/strategy/http_mutate_strategy.hpp"

#include <cstdint>
#include <span>
#include <utility>

namespace netfilter::processor {
namespace {

uint8_t estimate_hops(uint8_t observed_ttl) noexcept {
    if (observed_ttl == 0) {
        return 0;
    }
    uint8_t initial_ttl = 255;
    if (observed_ttl <= 64) {
        initial_ttl = 64;
    } else if (observed_ttl <= 128) {
        initial_ttl = 128;
    }
    return static_cast<uint8_t>(initial_ttl - observed_ttl);
}

} // namespace

PacketProcessor::PacketProcessor(ProcessorConfig config, memory::MemoryAllocator allocator, strategy::SenderInterface &sender)
    : config_{std::move(config)}
    , allocator_{std::move(allocator)}
    , sender_{sender} {
    if (config_.mutate_http) {
        strategies_.push_back(std::make_unique<strategy::HttpMutateStrategy>());
    }
    if (config_.fake_count > 0) {
        strategies_.push_back(std::make_unique<strategy::FakePacketStrategy>(allocator_, sender_, config_.fake_count));
    }
    strategies_.push_back(std::make_unique<strategy::FragmentStrategy>(allocator_, sender_, config_.fragments_count));
}

filter::FlowKey PacketProcessor::make_flow_key(filter::DissectedPacket const &dissected, bool is_outbound) noexcept {
    uint16_t src_port = protocol::TCPHelper::get_src_port(dissected.viewer.l4_hdr_p);
    uint16_t dst_port = protocol::TCPHelper::get_dst_port(dissected.viewer.l4_hdr_p);

    if (dissected.is_ipv6) {
        auto src_addr = protocol::IPv6Helper::get_src_address(dissected.viewer.ip_hdr_p);
        auto dst_addr = protocol::IPv6Helper::get_dst_address(dissected.viewer.ip_hdr_p);
        return is_outbound ? filter::FlowKey(src_addr, dst_addr, src_port, dst_port)
                           : filter::FlowKey(dst_addr, src_addr, dst_port, src_port);
    }

    auto src_addr = protocol::IPv4Helper::get_src_address(dissected.viewer.ip_hdr_p);
    auto dst_addr = protocol::IPv4Helper::get_dst_address(dissected.viewer.ip_hdr_p);
    return is_outbound ? filter::FlowKey(src_addr, dst_addr, src_port, dst_port) : filter::FlowKey(dst_addr, src_addr, dst_port, src_port);
}

void PacketProcessor::handle_inbound(filter::DissectedPacket const &dissected) {
    auto key = make_flow_key(dissected, false);

    if (protocol::TCPHelper::has_flag(dissected.viewer.l4_hdr_p, protocol::TCPHelper::Flag::FIN) ||
        protocol::TCPHelper::has_flag(dissected.viewer.l4_hdr_p, protocol::TCPHelper::Flag::RST)) {
        tracker_.remove(key);
        return;
    }

    if (protocol::TCPHelper::has_flag(dissected.viewer.l4_hdr_p, protocol::TCPHelper::Flag::SYN)) {
        uint8_t observed_ttl = dissected.is_ipv6 ? protocol::IPv6Helper::get_hop_limit(dissected.viewer.ip_hdr_p)
                                                 : protocol::IPv4Helper::get_ttl(dissected.viewer.ip_hdr_p);

        tracker_.upsert(key,
                        filter::ConnectionState{
                            .server_ttl    = observed_ttl,
                            .estimated_hop = estimate_hops(observed_ttl),
                        });
    }
}

void PacketProcessor::handle_outbound(memory::MemoryBlock &&block, filter::DissectedPacket const &dissected) {
    auto key = make_flow_key(dissected, true);

    if (protocol::TCPHelper::has_flag(dissected.viewer.l4_hdr_p, protocol::TCPHelper::Flag::FIN) ||
        protocol::TCPHelper::has_flag(dissected.viewer.l4_hdr_p, protocol::TCPHelper::Flag::RST)) {
        tracker_.remove(key);
        sender_.send(std::move(block));
        return;
    }

    size_t total_size   = dissected.viewer.size();
    size_t l5_offset    = dissected.viewer.l5_offset();
    size_t payload_size = total_size - l5_offset;

    if (payload_size == 0 || config_.domains.empty()) {
        sender_.send(std::move(block));
        return;
    }

    auto payload = std::span<uint8_t const>(dissected.viewer.l5_hdr_p, payload_size);
    auto ctx     = strategy::PacketContext();

    if (auto tls = protocol::TLSHelper::parse_client_hello(payload)) {
        if (!config_.domains.matches(tls->sni)) {
            sender_.send(std::move(block));
            return;
        }
        ctx.app_protocol  = strategy::ApplicationProtocol::TLS;
        ctx.target_offset = tls->sni_offset;
        ctx.target_length = tls->sni.size();
    } else if (auto http = protocol::HTTPHelper::parse_request(payload)) {
        if (!config_.domains.matches(http->host)) {
            sender_.send(std::move(block));
            return;
        }
        ctx.app_protocol  = strategy::ApplicationProtocol::HTTP;
        ctx.header_offset = http->header_offset;
        ctx.target_offset = http->host_offset;
        ctx.target_length = http->host.size();
    } else {
        sender_.send(std::move(block));
        return;
    }

    ctx.block      = std::move(block);
    ctx.viewer     = dissected.viewer;
    ctx.is_ipv6    = dissected.is_ipv6;
    ctx.conn_state = tracker_.find(key);

    for (auto const &strategy : strategies_) {
        strategy->apply(ctx);
    }
}

void PacketProcessor::process(memory::MemoryBlock &&block, bool is_outbound) {
    if (!block) [[unlikely]] {
        return;
    }

    auto dissected = filter::PacketDissector::dissect({block.head(), block.size()});
    if (!dissected.has_value() || dissected->l4_protocol != protocol::ProtocolNumber::TCP) {
        sender_.send(std::move(block));
        return;
    }

    if (is_outbound) {
        handle_outbound(std::move(block), *dissected);
    } else {
        handle_inbound(dissected.value());
        sender_.send(std::move(block));
    }
}

} // namespace netfilter::processor

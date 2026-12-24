#pragma once

#include "packet_viewer.hpp"

#include "netfilter/protocol/protocol_number.hpp"

namespace netfilter::filter {

struct DissectedPacket {
    PacketViewer             viewer;
    protocol::ProtocolNumber l4_protocol = protocol::ProtocolNumber::unknown;
    bool                     is_ipv6     = false;
};

} // namespace netfilter::filter

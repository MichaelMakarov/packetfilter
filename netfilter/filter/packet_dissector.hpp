#pragma once

#include "dissected_packet.hpp"

#include <cstdint>
#include <optional>
#include <span>

namespace netfilter::filter {

class PacketDissector {
  public:
    static std::optional<DissectedPacket> dissect(std::span<uint8_t const> buffer) noexcept;
};

} // namespace netfilter::filter

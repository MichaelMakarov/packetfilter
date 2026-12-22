#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>

namespace netfilter::protocol {

class EthernetHelper {
  public:
    static inline constexpr size_t   k_header_size     = 14;     // header size: dst 6 bytes + src 6 bytes + protocol 2 bytes
    static inline constexpr size_t   k_8021q_tag_size  = 4;      // 802.1Q VLAN tag size
    static inline constexpr uint16_t k_ipv4_protocol   = 0x0800; // IPv4 protocol
    static inline constexpr uint16_t k_ipv6_protocol   = 0x86dd; // IPv6 protocol
    static inline constexpr uint16_t k_8021q_protocol  = 0x8100; // 802.1Q protocol (VLAN tag)
    static inline constexpr uint16_t k_8021ad_protocol = 0x88a8; // 802.1ad (QinQ double VLAN tag)

    struct Result {
        uint16_t ether_type;
        size_t   header_size;
    };

    /**
     * @brief Parse the ethernet frame from the buffer and get the next protocol type and header size.
     * @param buffer A buffer that contains the ethernet frame
     * @return nullopt if an error occured due to the invalid format otherwise return a result
     */
    static std::optional<Result> parse(std::span<uint8_t> buffer);
};

} // namespace netfilter::protocol

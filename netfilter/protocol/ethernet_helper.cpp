#include "ethernet_helper.hpp"
#include "serializer.hpp"

#include <cstdint>

namespace netfilter::protocol {

std::optional<EthernetHelper::Result> EthernetHelper::parse(std::span<uint8_t> buffer) {
    if (buffer.size() < k_header_size) [[unlikely]] {
        return std::nullopt;
    }

    auto result        = Result();
    result.ether_type  = Serializer::get_value<uint16_t, true>(buffer.data() + 12);
    result.header_size = k_header_size;

    while (result.ether_type == k_8021q_protocol || result.ether_type == k_8021ad_protocol) {
        if (buffer.size() < result.header_size + k_8021q_tag_size) [[unlikely]] {
            return std::nullopt;
        }
        result.ether_type = Serializer::get_value<uint16_t, true>(buffer.data() + result.header_size + 2);
        result.header_size += k_8021q_tag_size;
    }

    return result;
}

} // namespace netfilter::protocol
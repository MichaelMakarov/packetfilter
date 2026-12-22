#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>

namespace netfilter::protocol {

class TLSHelper {
  public:
    static inline constexpr uint8_t k_record_type_handshake   = 0x16;
    static inline constexpr uint8_t k_handshake_client_hello  = 0x01;
    static inline constexpr uint8_t k_sni_name_type_host_name = 0x00;

    static inline constexpr size_t k_record_header_size    = 5;  // type (1) + version (2) + length (2)
    static inline constexpr size_t k_handshake_header_size = 4;  // msg_type (1) + length (3)
    static inline constexpr size_t k_client_hello_min_size = 34; // version (2) + random (32)

    struct ClientHello {
        std::string_view sni;        // Extracted SNI hostname (zero-copy view into payload)
        size_t           sni_offset; // Byte offset of the first character of SNI from payload start
    };

    /**
     * @brief Quick check whether the TCP payload begins with a TLS Handshake ClientHello record.
     */
    static bool is_client_hello(std::span<uint8_t const> payload) noexcept;

    /**
     * @brief Parse a TLS ClientHello message to extract the SNI hostname and its byte offset.
     *        Safely bounds-checks every length field against truncated or malformed packets.
     */
    static std::optional<ClientHello> parse_client_hello(std::span<uint8_t const> payload) noexcept;

  private:
    static std::optional<ClientHello> parse_sni_extension(std::span<uint8_t const> payload, size_t ext_offset, size_t ext_len) noexcept;
};

} // namespace netfilter::protocol

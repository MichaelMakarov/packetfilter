#include "tls_helper.hpp"

#include "serializer.hpp"
#include "tls_extension.hpp"

namespace netfilter::protocol {

bool TLSHelper::is_client_hello(std::span<uint8_t const> payload) noexcept {
    if (payload.size() < k_record_header_size + k_handshake_header_size) [[unlikely]] {
        return false;
    }
    return payload[0] == k_record_type_handshake && payload[1] == 0x03 && // TLS major version 3 (TLS 1.0 - 1.3 record layer)
           payload[5] == k_handshake_client_hello;
}

std::optional<TLSHelper::ClientHello> TLSHelper::parse_client_hello(std::span<uint8_t const> payload) noexcept {
    if (!is_client_hello(payload)) {
        return std::nullopt;
    }

    uint16_t record_len = Serializer::get_value<uint16_t, true>(&payload[3]);
    size_t   record_end = k_record_header_size + static_cast<size_t>(record_len);
    if (record_end > payload.size()) {
        // Packet may be segmented across multiple TCP frames (e.g., post-quantum key shares); clamp to available payload
        record_end = payload.size();
    }

    // Offset 5: Handshake header (1 byte type + 3 bytes length)
    size_t offset = k_record_header_size + k_handshake_header_size;

    // Skip ClientVersion (2 bytes) + Random (32 bytes)
    if (offset + k_client_hello_min_size > record_end) [[unlikely]] {
        return std::nullopt;
    }
    offset += k_client_hello_min_size;

    // Session ID (1-byte length + data)
    if (offset + 1 > record_end) [[unlikely]] {
        return std::nullopt;
    }
    uint8_t session_id_len = payload[offset];
    offset += 1 + static_cast<size_t>(session_id_len);

    // Cipher Suites (2-byte length + data)
    if (offset + 2 > record_end) [[unlikely]] {
        return std::nullopt;
    }
    uint16_t cipher_suites_len = Serializer::get_value<uint16_t, true>(&payload[offset]);
    offset += 2 + static_cast<size_t>(cipher_suites_len);

    // Compression Methods (1-byte length + data)
    if (offset + 1 > record_end) [[unlikely]] {
        return std::nullopt;
    }
    uint8_t compression_methods_len = payload[offset];
    offset += 1 + static_cast<size_t>(compression_methods_len);

    // Extensions total length (2 bytes)
    if (offset + 2 > record_end) [[unlikely]] {
        return std::nullopt;
    }
    uint16_t extensions_len = Serializer::get_value<uint16_t, true>(&payload[offset]);
    offset += 2;

    size_t extensions_end = offset + static_cast<size_t>(extensions_len);
    if (extensions_end > record_end) {
        extensions_end = record_end;
    }

    // Iterate through TLS extensions to find SNI
    while (offset + 4 <= extensions_end) {
        auto     ext_type = static_cast<TLSExtension>(Serializer::get_value<uint16_t, true>(&payload[offset]));
        uint16_t ext_len  = Serializer::get_value<uint16_t, true>(&payload[offset + 2]);
        offset += 4;

        if (offset + static_cast<size_t>(ext_len) > extensions_end) [[unlikely]] {
            return std::nullopt;
        }

        if (ext_type == TLSExtension::server_name) {
            return parse_sni_extension(payload, offset, static_cast<size_t>(ext_len));
        }

        offset += static_cast<size_t>(ext_len);
    }

    return std::nullopt;
}

std::optional<TLSHelper::ClientHello>
TLSHelper::parse_sni_extension(std::span<uint8_t const> payload, size_t ext_offset, size_t ext_len) noexcept {
    if (ext_len < 2) [[unlikely]] {
        return std::nullopt;
    }

    uint16_t list_len = Serializer::get_value<uint16_t, true>(&payload[ext_offset]);
    size_t   pos      = ext_offset + 2;
    size_t   list_end = pos + static_cast<size_t>(list_len);

    if (list_end > ext_offset + ext_len) [[unlikely]] {
        return std::nullopt;
    }

    while (pos + 3 <= list_end) {
        uint8_t  name_type = payload[pos];
        uint16_t name_len  = Serializer::get_value<uint16_t, true>(&payload[pos + 1]);
        pos += 3;

        if (pos + static_cast<size_t>(name_len) > list_end) [[unlikely]] {
            return std::nullopt;
        }

        if (name_type == k_sni_name_type_host_name && name_len > 0) {
            auto sni = std::string_view(reinterpret_cast<char const *>(&payload[pos]), name_len);
            return ClientHello{.sni = sni, .sni_offset = pos};
        }

        pos += static_cast<size_t>(name_len);
    }

    return std::nullopt;
}

} // namespace netfilter::protocol

#include "protocol_helper.hpp"

namespace netfilter {
namespace {


} // namespace

std::span<uint8_t const> netfilter::TLSHelper::get_client_hello_sni(std::span<uint8_t const> buffer) {
    if (buffer.size() < 5) {
        return {};
    }
    // check that it is handshake and TLS 1.0
    bool const is_tls = buffer[0] == 0x16 && buffer[1] == 0x03 && buffer[2] == 0x01;
    if (!is_tls) {
        return {};
    }

    size_t const tls_length = buffer[3] << 8 + buffer[4] + 5;
    if (buffer.size() != tls_length) {
        return {};
    }
    if (buffer[5] != 0x01) { // check client hello
        return {};
    }

    size_t offset = 11; // skip TLS header begin, handshake type, length and legacy version
    offset += 32;       // skip random (32 bytes)
    if (offset + 1 > tls_length) {
        return {};
    }

    size_t const session_id_length = buffer[offset];
    offset += 1 + session_id_length;
    if (offset + 2 > tls_length) { // skip session id and cipher suites length
        return {};
    }

    size_t const cipher_suites_length = buffer[offset] << 8 | buffer[offset + 1];
    offset += 2 + cipher_suites_length;
    if (offset + 1 > tls_length) { // skip cipher suites and compression methods length
        return {};
    }

    size_t const compression_methods_length = buffer[offset];
    offset += 1 + compression_methods_length;
    if (offset + 2 > tls_length) { // skip compression methods and extensions length
        return {};
    }

    size_t extensions_length = buffer[offset] << 8 | buffer[offset + 1];
    offset += 2;
    if (offset + extensions_length > tls_length) [[unlikely]] {
        return {};
    }
    while (offset + 4 < tls_length) {
        uint16_t type = buffer[offset] << 8 | buffer[offset + 1];
        uint16_t length = buffer[offset + 2] << 8 | buffer[offset + 3];
        offset += 4;
        if (type != TLSExtension::server_name) {
            offset += length;
            continue;
        }

        // parsing server name extension
        if (offset + 5 >= tls_length) [[unlikely]] {
            return {};
        }
        uint16_t list_length = buffer[offset] << 8 | buffer[offset + 1];
        uint8_t name_type = buffer[offset + 2];
        uint16_t name_length = buffer[3] << 8 | buffer[4];
        offset += 5;
        if (name_type != 0) [[unlikely]] {
            // it is not host name
            return {};
        }
        if (offset + name_length > tls_length) [[unlikely]] {
            return {};
        }
        if (name_length + 3 != list_length || list_length + 2 != length) [[unlikely]] {
            return {};
        }
        // found server name
        return buffer.subspan(offset, name_length);
    }
    
    return {};
}

} // namespace netfilter
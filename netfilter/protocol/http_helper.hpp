#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>

namespace netfilter::protocol {

class HTTPHelper {
  public:
    struct Request {
        std::string_view method;        // e.g., "GET", "POST", "HEAD"
        std::string_view host;          // Hostname without port (zero-copy view into payload)
        size_t           header_offset; // Byte offset of the "Host:" header name from payload start
        size_t           host_offset;   // Byte offset of the first character of the hostname from payload start
    };

    /**
     * @brief Quick check whether the TCP payload starts with a standard HTTP/1.x request method.
     */
    static bool is_http_request(std::span<uint8_t const> payload) noexcept;

    /**
     * @brief Parse an HTTP/1.x request header block to extract the method, Host value, and byte offsets.
     *        Handles case-insensitive "Host:" matching, optional whitespace, and optional ":port" suffix.
     */
    static std::optional<Request> parse_request(std::span<uint8_t const> payload) noexcept;
};

} // namespace netfilter::protocol

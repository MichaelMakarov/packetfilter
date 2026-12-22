#include "http_helper.hpp"

#include <array>

namespace netfilter::protocol {
namespace {

constexpr auto k_http_methods = std::array<std::string_view, 9>{
    "GET ",
    "POST ",
    "HEAD ",
    "PUT ",
    "DELETE ",
    "OPTIONS ",
    "PATCH ",
    "CONNECT ",
    "TRACE ",
};

constexpr char to_lower_ascii(char ch) noexcept {
    if (ch >= 'A' && ch <= 'Z') {
        return static_cast<char>(ch + ('a' - 'A'));
    }
    return ch;
}

constexpr bool iequals_ascii(std::string_view lhs, std::string_view rhs) noexcept {
    if (lhs.size() != rhs.size()) {
        return false;
    }
    for (size_t i = 0; i < lhs.size(); ++i) {
        if (to_lower_ascii(lhs[i]) != to_lower_ascii(rhs[i])) {
            return false;
        }
    }
    return true;
}

constexpr std::string_view trim_ows(std::string_view sv) noexcept {
    while (!sv.empty() && (sv.front() == ' ' || sv.front() == '\t')) {
        sv.remove_prefix(1);
    }
    while (!sv.empty() && (sv.back() == ' ' || sv.back() == '\t')) {
        sv.remove_suffix(1);
    }
    return sv;
}

constexpr std::string_view strip_port(std::string_view host_value) noexcept {
    if (host_value.empty()) {
        return host_value;
    }
    // IPv6 literal in Host header, e.g. "[2001:db8::1]:8080"
    if (host_value.front() == '[') {
        size_t close_bracket = host_value.find(']');
        if (close_bracket != std::string_view::npos) {
            return host_value.substr(0, close_bracket + 1);
        }
        return host_value;
    }
    size_t colon_pos = host_value.find(':');
    if (colon_pos != std::string_view::npos) {
        return host_value.substr(0, colon_pos);
    }
    return host_value;
}

} // namespace

bool HTTPHelper::is_http_request(std::span<uint8_t const> payload) noexcept {
    if (payload.size() < 4) [[unlikely]] {
        return false;
    }

    auto view = std::string_view(reinterpret_cast<char const *>(payload.data()), payload.size());
    for (auto method : k_http_methods) {
        if (view.starts_with(method)) {
            return true;
        }
    }
    return false;
}

std::optional<HTTPHelper::Request> HTTPHelper::parse_request(std::span<uint8_t const> payload) noexcept {
    if (!is_http_request(payload)) {
        return std::nullopt;
    }

    auto view = std::string_view(reinterpret_cast<char const *>(payload.data()), payload.size());

    size_t method_end = view.find(' ');
    if (method_end == std::string_view::npos) [[unlikely]] {
        return std::nullopt;
    }
    auto method = view.substr(0, method_end);

    // Find end of request line
    size_t line_end = view.find("\r\n");
    if (line_end == std::string_view::npos) [[unlikely]] {
        return std::nullopt;
    }

    size_t line_start = line_end + 2;

    // Iterate over HTTP headers until empty line ("\r\n\r\n") or end of payload
    while (line_start < view.size()) {
        size_t next_crlf = view.find("\r\n", line_start);
        if (next_crlf == std::string_view::npos) {
            // Packet may be segmented mid-headers; check up to end of available payload
            next_crlf = view.size();
        }

        // Empty line marks end of HTTP headers
        if (next_crlf == line_start) {
            break;
        }

        auto   line      = view.substr(line_start, next_crlf - line_start);
        size_t colon_pos = line.find(':');

        if (colon_pos != std::string_view::npos) {
            auto header_name = line.substr(0, colon_pos);
            if (iequals_ascii(header_name, "host")) {
                auto raw_value = line.substr(colon_pos + 1);
                auto trimmed   = trim_ows(raw_value);
                auto hostname  = strip_port(trimmed);

                if (hostname.empty()) [[unlikely]] {
                    return std::nullopt;
                }

                size_t host_offset = static_cast<size_t>(hostname.data() - view.data());
                return Request{
                    .method        = method,
                    .host          = hostname,
                    .header_offset = line_start,
                    .host_offset   = host_offset,
                };
            }
        }

        if (next_crlf == view.size()) {
            break;
        }
        line_start = next_crlf + 2;
    }

    return std::nullopt;
}

} // namespace netfilter::protocol

#include "http_helper.hpp"

#include <catch2/catch_test_macros.hpp>

#include <cstdint>
#include <span>
#include <string>
#include <string_view>

namespace netfilter::protocol::test {
namespace {

std::span<uint8_t const> as_bytes(std::string_view sv) noexcept {
    return std::span<uint8_t const>(reinterpret_cast<uint8_t const *>(sv.data()), sv.size());
}

} // namespace

TEST_CASE("netfilter::protocol::HTTPHelper is_http_request") {
    SECTION("recognizes standard HTTP/1.1 methods") {
        CHECK(HTTPHelper::is_http_request(as_bytes("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")));
        CHECK(HTTPHelper::is_http_request(as_bytes("POST /api/v1 HTTP/1.1\r\nHost: example.com\r\n\r\n")));
        CHECK(HTTPHelper::is_http_request(as_bytes("HEAD /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n")));
        CHECK(HTTPHelper::is_http_request(as_bytes("CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")));
    }

    SECTION("rejects non-HTTP payloads and lowercase methods") {
        CHECK_FALSE(HTTPHelper::is_http_request(as_bytes("")));
        CHECK_FALSE(HTTPHelper::is_http_request(as_bytes("GET")));
        CHECK_FALSE(HTTPHelper::is_http_request(as_bytes("get / HTTP/1.1\r\n")));
        CHECK_FALSE(HTTPHelper::is_http_request(as_bytes("\x16\x03\x01\x00\x20")));
    }
}

TEST_CASE("netfilter::protocol::HTTPHelper parse_request") {
    SECTION("extracts method, Host, and exact byte offsets") {
        auto raw    = std::string_view("GET /watch?v=123 HTTP/1.1\r\nUser-Agent: curl/8.0\r\nHost: example.com\r\nAccept: */*\r\n\r\n");
        auto result = HTTPHelper::parse_request(as_bytes(raw));

        REQUIRE(result.has_value());
        CHECK(std::string(result->method) == "GET");
        CHECK(std::string(result->host) == "example.com");
        CHECK(std::string(raw.substr(result->header_offset, 5)) == "Host:");
        CHECK(std::string(raw.substr(result->host_offset, result->host.size())) == "example.com");
    }

    SECTION("handles case-insensitive Host header and extra whitespace") {
        auto raw    = std::string_view("POST /login HTTP/1.1\r\nhOsT:   \tapi.example.org\t \r\nContent-Length: 0\r\n\r\n");
        auto result = HTTPHelper::parse_request(as_bytes(raw));

        REQUIRE(result.has_value());
        CHECK(std::string(result->method) == "POST");
        CHECK(std::string(result->host) == "api.example.org");
        CHECK(std::string(raw.substr(result->header_offset, 5)) == "hOsT:");
        CHECK(std::string(raw.substr(result->host_offset, result->host.size())) == "api.example.org");
    }

    SECTION("strips port suffix from Host header") {
        auto raw    = std::string_view("GET / HTTP/1.1\r\nHost: example.net:8080\r\n\r\n");
        auto result = HTTPHelper::parse_request(as_bytes(raw));

        REQUIRE(result.has_value());
        CHECK(std::string(result->host) == "example.net");
        CHECK(std::string(raw.substr(result->host_offset, result->host.size())) == "example.net");
    }

    SECTION("preserves IPv6 literal in Host header while stripping port") {
        auto raw    = std::string_view("GET / HTTP/1.1\r\nHost: [2001:db8::1]:8080\r\n\r\n");
        auto result = HTTPHelper::parse_request(as_bytes(raw));

        REQUIRE(result.has_value());
        CHECK(std::string(result->host) == "[2001:db8::1]");
    }

    SECTION("parses Host even when packet is segmented before end of headers") {
        auto raw    = std::string_view("GET / HTTP/1.1\r\nHost: example.com\r\nX-Long-Header: partial");
        auto result = HTTPHelper::parse_request(as_bytes(raw));

        REQUIRE(result.has_value());
        CHECK(std::string(result->host) == "example.com");
    }

    SECTION("returns nullopt when Host header is missing or empty") {
        CHECK_FALSE(HTTPHelper::parse_request(as_bytes("GET / HTTP/1.1\r\nUser-Agent: test\r\n\r\n")).has_value());
        CHECK_FALSE(HTTPHelper::parse_request(as_bytes("GET / HTTP/1.1\r\nHost:   \r\n\r\n")).has_value());
        CHECK_FALSE(HTTPHelper::parse_request(as_bytes("GET / HTTP/1.1")).has_value());
    }
}

} // namespace netfilter::protocol::test

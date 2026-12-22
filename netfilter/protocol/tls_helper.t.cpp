#include "tls_helper.hpp"

#include "serializer.hpp"
#include "tls_extension.hpp"

#include <catch2/catch_test_macros.hpp>

#include <array>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace netfilter::protocol::test {
namespace {

void append_u16(std::vector<uint8_t> &buf, uint16_t val) {
    buf.push_back(static_cast<uint8_t>((val >> 8) & 0xff));
    buf.push_back(static_cast<uint8_t>(val & 0xff));
}

void append_u24(std::vector<uint8_t> &buf, uint32_t val) {
    buf.push_back(static_cast<uint8_t>((val >> 16) & 0xff));
    buf.push_back(static_cast<uint8_t>((val >> 8) & 0xff));
    buf.push_back(static_cast<uint8_t>(val & 0xff));
}

std::vector<uint8_t> build_client_hello(std::string_view sni, bool include_preceding_ext = false, size_t session_id_len = 32) {
    auto extensions = std::vector<uint8_t>();

    if (include_preceding_ext) {
        append_u16(extensions, static_cast<uint16_t>(TLSExtension::supported_groups));
        append_u16(extensions, 4);
        append_u16(extensions, 2);
        append_u16(extensions, 0x001d);
    }

    if (!sni.empty()) {
        uint16_t sni_len  = static_cast<uint16_t>(sni.size());
        uint16_t list_len = static_cast<uint16_t>(3 + sni_len);
        uint16_t ext_len  = static_cast<uint16_t>(2 + list_len);

        append_u16(extensions, static_cast<uint16_t>(TLSExtension::server_name));
        append_u16(extensions, ext_len);
        append_u16(extensions, list_len);
        extensions.push_back(TLSHelper::k_sni_name_type_host_name);
        append_u16(extensions, sni_len);
        extensions.insert(extensions.end(), sni.begin(), sni.end());
    }

    auto body = std::vector<uint8_t>();
    body.push_back(0x03);
    body.push_back(0x03);
    body.resize(body.size() + 32, 0xAA);
    body.push_back(static_cast<uint8_t>(session_id_len));
    body.resize(body.size() + session_id_len, 0xBB);
    append_u16(body, 4);
    append_u16(body, 0x1301);
    append_u16(body, 0x1302);
    body.push_back(1);
    body.push_back(0x00);
    append_u16(body, static_cast<uint16_t>(extensions.size()));
    body.insert(body.end(), extensions.begin(), extensions.end());

    auto packet = std::vector<uint8_t>();
    packet.push_back(TLSHelper::k_record_type_handshake);
    packet.push_back(0x03);
    packet.push_back(0x01);
    append_u16(packet, static_cast<uint16_t>(4 + body.size()));
    packet.push_back(TLSHelper::k_handshake_client_hello);
    append_u24(packet, static_cast<uint32_t>(body.size()));
    packet.insert(packet.end(), body.begin(), body.end());

    return packet;
}

} // namespace

TEST_CASE("netfilter::protocol::TLSHelper is_client_hello") {
    SECTION("returns true for valid ClientHello prefix") {
        auto packet = build_client_hello("example.com");
        CHECK(TLSHelper::is_client_hello(packet));
    }

    SECTION("returns false for non-handshake TLS record (Application Data 0x17)") {
        auto packet = std::array<uint8_t, 16>{0x17, 0x03, 0x03, 0x00, 0x0B, 0x01};
        CHECK_FALSE(TLSHelper::is_client_hello(packet));
    }

    SECTION("returns false for ServerHello (0x02)") {
        auto packet = std::array<uint8_t, 16>{0x16, 0x03, 0x03, 0x00, 0x0B, 0x02};
        CHECK_FALSE(TLSHelper::is_client_hello(packet));
    }

    SECTION("returns false when payload is shorter than minimum headers") {
        auto packet = std::array<uint8_t, 8>{0x16, 0x03, 0x01, 0x00, 0x04, 0x01, 0x00, 0x00};
        CHECK_FALSE(TLSHelper::is_client_hello(packet));
    }
}

TEST_CASE("netfilter::protocol::TLSHelper parse_client_hello") {
    SECTION("extracts SNI and exact byte offset") {
        auto packet = build_client_hello("youtube.com", false, 32);
        auto result = TLSHelper::parse_client_hello(packet);

        REQUIRE(result.has_value());
        CHECK(std::string(result->sni) == "youtube.com");
        CHECK(result->sni_offset < packet.size());

        auto slice = std::string(reinterpret_cast<char const *>(packet.data() + result->sni_offset), result->sni.size());
        CHECK(slice == "youtube.com");
    }

    SECTION("skips preceding extensions to locate server_name") {
        auto packet = build_client_hello("subdomain.example.org", true, 0);
        auto result = TLSHelper::parse_client_hello(packet);

        REQUIRE(result.has_value());
        CHECK(std::string(result->sni) == "subdomain.example.org");
    }

    SECTION("extracts SNI even when TLS record is segmented across multiple TCP packets") {
        auto packet = build_client_hello("segmented.example.net", false, 32);
        Serializer::set_value<true>(packet.data() + 3, uint16_t{2048});

        auto result = TLSHelper::parse_client_hello(packet);

        REQUIRE(result.has_value());
        CHECK(std::string(result->sni) == "segmented.example.net");
    }

    SECTION("returns nullopt when SNI extension is absent") {
        auto packet = build_client_hello("", true, 32);
        auto result = TLSHelper::parse_client_hello(packet);

        CHECK_FALSE(result.has_value());
    }

    SECTION("returns nullopt when truncated before extensions") {
        auto packet    = build_client_hello("example.com");
        auto truncated = std::span<uint8_t const>(packet.data(), 45);
        auto result    = TLSHelper::parse_client_hello(truncated);

        CHECK_FALSE(result.has_value());
    }

    SECTION("returns nullopt on corrupted extension length exceeding record bounds") {
        auto packet = build_client_hello("example.com");
        Serializer::set_value<true>(packet.data() + 88, uint16_t{0xFFFF});

        auto result = TLSHelper::parse_client_hello(packet);

        CHECK_FALSE(result.has_value());
    }
}

} // namespace netfilter::protocol::test

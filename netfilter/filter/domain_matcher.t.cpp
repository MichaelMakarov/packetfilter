#include "domain_matcher.hpp"

#include <catch2/catch_test_macros.hpp>

namespace netfilter::filter::test {

TEST_CASE("netfilter::filter::DomainMatcher empty state") {
    auto matcher = DomainMatcher();

    CHECK(matcher.empty());
    CHECK(matcher.size() == 0);
    CHECK_FALSE(matcher.matches("example.com"));
    CHECK_FALSE(matcher.matches(""));
}

TEST_CASE("netfilter::filter::DomainMatcher exact and subdomain matching") {
    auto matcher = DomainMatcher();
    matcher.add("youtube.com");
    matcher.add("googlevideo.com");

    CHECK_FALSE(matcher.empty());
    CHECK(matcher.size() == 2);

    SECTION("matches exact configured domains") {
        CHECK(matcher.matches("youtube.com"));
        CHECK(matcher.matches("googlevideo.com"));
    }

    SECTION("matches single and multi-level subdomains") {
        CHECK(matcher.matches("www.youtube.com"));
        CHECK(matcher.matches("m.youtube.com"));
        CHECK(matcher.matches("rr3---sn-axq7sn7z.googlevideo.com"));
        CHECK(matcher.matches("a.b.c.youtube.com"));
    }

    SECTION("does not match partial label suffixes or unrelated domains") {
        CHECK_FALSE(matcher.matches("notyoutube.com"));
        CHECK_FALSE(matcher.matches("youtube.com.evil.org"));
        CHECK_FALSE(matcher.matches("com"));
        CHECK_FALSE(matcher.matches("example.org"));
    }
}

TEST_CASE("netfilter::filter::DomainMatcher normalization and edge cases") {
    auto matcher = DomainMatcher();

    SECTION("handles case-insensitive insertion and lookup") {
        matcher.add("ExAmPlE.CoM");

        CHECK(matcher.matches("example.com"));
        CHECK(matcher.matches("WWW.EXAMPLE.COM"));
        CHECK_FALSE(matcher.matches("Sub.Example.Org"));
    }

    SECTION("handles leading/trailing dots and duplicate entries") {
        matcher.add(".example.com.");
        matcher.add("example.com");

        CHECK(matcher.size() == 1);
        CHECK(matcher.matches("example.com."));
        CHECK(matcher.matches("www.example.com."));
    }

    SECTION("ignores empty or dot-only rules") {
        matcher.add("");
        matcher.add(".");
        matcher.add("...");

        CHECK(matcher.empty());
        CHECK(matcher.size() == 0);
    }

    SECTION("supports overlapping parent and child rules") {
        matcher.add("https://example.com");
        matcher.add("example.com");

        CHECK(matcher.size() == 2);
        CHECK(matcher.matches("example.com"));
        CHECK(matcher.matches("https://example.com"));
        CHECK(matcher.matches("https://example.com"));
    }

    SECTION("clear resets matcher state") {
        matcher.add("example.com");
        REQUIRE(matcher.size() == 1);

        matcher.clear();
        CHECK(matcher.empty());
        CHECK(matcher.size() == 0);
        CHECK_FALSE(matcher.matches("example.com"));
    }
}

} // namespace netfilter::filter::test

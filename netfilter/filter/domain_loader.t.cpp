#include "domain_loader.hpp"

#include <catch2/catch_test_macros.hpp>

#include <filesystem>
#include <fstream>
#include <sstream>
#include <system_error>

namespace netfilter::filter::test {

TEST_CASE("netfilter::filter::DomainLoader load_line normalization") {
    auto matcher = DomainMatcher();

    SECTION("ignores empty lines and comments") {
        CHECK_FALSE(DomainLoader::load_line("", matcher));
        CHECK_FALSE(DomainLoader::load_line("   \t\r\n", matcher));
        CHECK_FALSE(DomainLoader::load_line("# full line hash comment", matcher));
        CHECK_FALSE(DomainLoader::load_line("; full line semicolon comment", matcher));
        CHECK_FALSE(DomainLoader::load_line("// full line slash comment", matcher));
        CHECK(matcher.empty());
    }

    SECTION("strips inline comments, whitespace, wildcards, schemes, paths, and ports") {
        CHECK(DomainLoader::load_line("  youtube.com  # video platform", matcher));
        CHECK(DomainLoader::load_line("*.googlevideo.com", matcher));
        CHECK(DomainLoader::load_line("https://example.com", matcher));
        CHECK(DomainLoader::load_line("0.0.0.0 blocked.org", matcher));
        CHECK(DomainLoader::load_line("127.0.0.1\tads.tracker.net # hosts entry", matcher));

        CHECK(matcher.size() == 5);
        CHECK(matcher.matches("www"
                              ".youtube.com"));
        CHECK(matcher.matches("rr1"
                              ".googlevideo.com"));
        CHECK(matcher.matches("example.com"));
        CHECK(matcher.matches("sub"
                              ".blocked.org"));
        CHECK(matcher.matches("ads.tracker.net"));
    }

    SECTION("returns false on duplicate domains") {
        CHECK(DomainLoader::load_line("youtube.com", matcher));
        CHECK_FALSE(DomainLoader::load_line("*.YOUTUBE.COM", matcher));
        CHECK(matcher.size() == 1);
    }
}

TEST_CASE("netfilter::filter::DomainLoader load_stream") {
    auto matcher = DomainMatcher();
    auto stream  = std::istringstream("# Target domains\n"
                                      "\n"
                                      "youtube.com\n"
                                      "googlevideo.com\n"
                                      "  # another comment\n"
                                      "discord.com\n");

    size_t loaded = DomainLoader::load_stream(stream, matcher);

    CHECK(loaded == 3);
    CHECK(matcher.size() == 3);
    CHECK(matcher.matches("youtube.com"));
    CHECK(matcher.matches("googlevideo.com"));
    CHECK(matcher.matches("discord.com"));
}

TEST_CASE("netfilter::filter::DomainLoader load_file") {
    auto matcher = DomainMatcher();

    SECTION("loads domains from an existing file") {
        auto temp_path = std::filesystem::temp_directory_path() / "netfilter_test_domains.txt";
        {
            auto out = std::ofstream(temp_path);
            out << "# Test domain file\n";
            out << "example.org\n";
            out << "*.example.net\n";
        }

        size_t loaded = DomainLoader::load_file(temp_path, matcher);
        std::filesystem::remove(temp_path);

        CHECK(loaded == 2);
        CHECK(matcher.matches("example.org"));
        CHECK(matcher.matches("sub"
                              ".example.net"));
    }

    SECTION("throws std::system_error when file does not exist") {
        auto missing_path = std::filesystem::temp_directory_path() / "non_existent_domain_list_12345.txt";
        CHECK_THROWS_AS(DomainLoader::load_file(missing_path, matcher), std::system_error);
    }
}

} // namespace netfilter::filter::test

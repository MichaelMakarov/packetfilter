#include "domain_loader.hpp"

#include <cerrno>
#include <fstream>
#include <string>
#include <system_error>

namespace netfilter::filter {
namespace {

constexpr std::string_view trim_whitespace(std::string_view sv) noexcept {
    while (!sv.empty() && (sv.front() == ' ' || sv.front() == '\t' || sv.front() == '\r' || sv.front() == '\n')) {
        sv.remove_prefix(1);
    }
    while (!sv.empty() && (sv.back() == ' ' || sv.back() == '\t' || sv.back() == '\r' || sv.back() == '\n')) {
        sv.remove_suffix(1);
    }
    return sv;
}

constexpr std::string_view strip_comment(std::string_view sv) noexcept {
    for (size_t i = 0; i < sv.size(); ++i) {
        if (sv[i] == '#' || sv[i] == ';') {
            return sv.substr(0, i);
        }
        if (sv[i] == '/' && i + 1 < sv.size() && sv[i + 1] == '/') {
            if (i == 0 || sv[i - 1] == ' ' || sv[i - 1] == '\t') {
                return sv.substr(0, i);
            }
        }
    }
    return sv;
}

constexpr std::string_view extract_host_token(std::string_view line) noexcept {
    // Handle hosts-file format ("0.0.0.0 example.com" or "127.0.0.1\texample.com")
    size_t sep = line.find_first_of(" \t");
    if (sep != std::string_view::npos) {
        auto second = trim_whitespace(line.substr(sep + 1));
        if (!second.empty()) {
            size_t next_sep = second.find_first_of(" \t");
            line            = (next_sep == std::string_view::npos) ? second : second.substr(0, next_sep);
        } else {
            line = line.substr(0, sep);
        }
    }

    // Strip optional scheme ("http://", "https://")
    if (size_t scheme_pos = line.find("://"); scheme_pos != std::string_view::npos) {
        line.remove_prefix(scheme_pos + 3);
    }

    // Strip optional path/query ("/...")
    if (size_t slash_pos = line.find('/'); slash_pos != std::string_view::npos) {
        line = line.substr(0, slash_pos);
    }

    // Strip optional port (":443")
    if (size_t colon_pos = line.find(':'); colon_pos != std::string_view::npos) {
        line = line.substr(0, colon_pos);
    }

    // Strip wildcard prefix ("*.youtube.com" -> "youtube.com")
    while (line.starts_with("*.")) {
        line.remove_prefix(2);
    }

    return trim_whitespace(line);
}

} // namespace

bool DomainLoader::load_line(std::string_view line, DomainMatcher &matcher) {
    line = strip_comment(line);
    line = trim_whitespace(line);
    if (line.empty()) {
        return false;
    }

    auto domain = extract_host_token(line);
    if (domain.empty()) {
        return false;
    }

    size_t before = matcher.size();
    matcher.add(domain);
    return matcher.size() > before;
}

size_t DomainLoader::load_stream(std::istream &input, DomainMatcher &matcher) {
    size_t added = 0;
    auto   line  = std::string();

    while (std::getline(input, line)) {
        if (load_line(line, matcher)) {
            ++added;
        }
    }

    return added;
}

size_t DomainLoader::load_file(std::filesystem::path const &file_path, DomainMatcher &matcher) {
    auto file = std::ifstream(file_path);
    if (!file.is_open()) {
        throw std::system_error(errno, std::generic_category(), "Failed to open domain list file: " + file_path.string());
    }

    return load_stream(file, matcher);
}

} // namespace netfilter::filter

#include "domain_matcher.hpp"

#include <algorithm>
#include <array>

namespace netfilter::filter {
namespace {

constexpr char to_lower_ascii(char ch) noexcept {
    if (ch >= 'A' && ch <= 'Z') {
        return static_cast<char>(ch + ('a' - 'A'));
    }
    return ch;
}

constexpr std::string_view strip_dots(std::string_view domain) noexcept {
    while (!domain.empty() && domain.front() == '.') {
        domain.remove_prefix(1);
    }
    while (!domain.empty() && domain.back() == '.') {
        domain.remove_suffix(1);
    }
    return domain;
}

std::string normalize_label(std::string_view label) {
    auto result = std::string(label);
    std::ranges::transform(result, result.begin(), to_lower_ascii);
    return result;
}

} // namespace

void DomainMatcher::add(std::string_view domain) {
    domain = strip_dots(domain);
    if (domain.empty()) {
        return;
    }

    Node  *current = &root_;
    size_t end     = domain.size();

    while (end > 0) {
        size_t dot_pos     = domain.rfind('.', end - 1);
        size_t label_start = (dot_pos == std::string_view::npos) ? 0 : dot_pos + 1;
        auto   label       = domain.substr(label_start, end - label_start);

        if (!label.empty()) {
            auto normalized = normalize_label(label);
            current         = &current->children[std::move(normalized)];
        }

        if (dot_pos == std::string_view::npos) {
            break;
        }
        end = dot_pos;
    }

    if (!current->is_terminal) {
        current->is_terminal = true;
        ++count_;
    }
}

bool DomainMatcher::matches(std::string_view host) const {
    if (empty()) {
        return false;
    }

    host = strip_dots(host);
    if (host.empty()) {
        return false;
    }

    // Stack buffer for lowercase label comparison (RFC 1035 max DNS label length is 63 bytes)
    auto        label_buf = std::array<char, 64>{};
    Node const *current   = &root_;
    size_t      end       = host.size();

    while (end > 0) {
        size_t dot_pos     = host.rfind('.', end - 1);
        size_t label_start = (dot_pos == std::string_view::npos) ? 0 : dot_pos + 1;
        auto   label       = host.substr(label_start, end - label_start);

        if (label.empty() || label.size() > label_buf.size()) {
            return false;
        }

        for (size_t i = 0; i < label.size(); ++i) {
            label_buf[i] = to_lower_ascii(label[i]);
        }

        auto lower_label = std::string_view(label_buf.data(), label.size());
        auto it          = current->children.find(lower_label);
        if (it == current->children.end()) {
            return false;
        }

        current = &it->second;
        if (current->is_terminal) {
            return true;
        }

        if (dot_pos == std::string_view::npos) {
            break;
        }
        end = dot_pos;
    }

    return false;
}

void DomainMatcher::clear() noexcept {
    root_.children.clear();
    root_.is_terminal = false;
    count_            = 0;
}

} // namespace netfilter::filter

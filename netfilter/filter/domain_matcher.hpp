#pragma once

#include <cstddef>
#include <functional>
#include <string>
#include <string_view>
#include <unordered_map>

namespace netfilter::filter {

class DomainMatcher {
    struct StringHash : public std::hash<std::string_view> {
        using is_transparent = void;
    };

    struct Node {
        using Children = std::unordered_map<std::string, Node, StringHash, std::equal_to<>>;

        Children children;
        bool     is_terminal = false;
    };

    Node   root_;
    size_t count_ = 0;

  public:
    /**
     * @brief Insert a domain rule (e.g., "youtube.com" matches "youtube.com" and "*.youtube.com").
     */
    void add(std::string_view domain);

    /**
     * @brief Check if the given hostname matches any configured domain or subdomain.
     *        Returns false immediately if no domains are configured.
     */
    [[nodiscard]] bool matches(std::string_view host) const;

    [[nodiscard]] bool empty() const noexcept {
        return count_ == 0;
    }

    [[nodiscard]] size_t size() const noexcept {
        return count_;
    }

    void clear() noexcept;
};

} // namespace netfilter::filter

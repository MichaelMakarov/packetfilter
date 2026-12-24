#pragma once

#include "domain_matcher.hpp"

#include <cstddef>
#include <filesystem>
#include <istream>
#include <string_view>

namespace netfilter::filter {

class DomainLoader {
  public:
    /**
     * @brief Parse a single line and add the extracted domain (if valid) to `matcher`.
     * @return True if a domain was added, false if the line was empty or a comment.
     */
    static bool load_line(std::string_view line, DomainMatcher &matcher);

    /**
     * @brief Read lines from an input stream and populate `matcher`.
     * @return Number of valid domain rules added.
     */
    static size_t load_stream(std::istream &input, DomainMatcher &matcher);

    /**
     * @brief Open a domain list file and populate `matcher`.
     * @throws std::system_error if the file cannot be opened.
     * @return Number of valid domain rules added.
     */
    static size_t load_file(std::filesystem::path const &file_path, DomainMatcher &matcher);
};

} // namespace netfilter::filter

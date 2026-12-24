#pragma once

#include "netfilter/filter/domain_matcher.hpp"

#include <cstddef>

namespace netfilter::processor {

struct ProcessorConfig {
    size_t                fake_count      = 0;
    size_t                fragments_count = 2;
    bool                  mutate_http     = true;
    filter::DomainMatcher domains;
};

} // namespace netfilter::processor

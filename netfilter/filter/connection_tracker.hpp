#pragma once

#include "connection_state.hpp"
#include "flow_key.hpp"

#include <cstddef>
#include <optional>
#include <unordered_map>
#include <vector>

namespace netfilter::filter {

class ConnectionTracker {
    struct Hasher {
        size_t operator()(FlowKey const &key) const noexcept {
            return key.hash();
        }
    };

    using Map  = std::unordered_map<FlowKey, ConnectionState, Hasher>;
    using Ring = std::vector<FlowKey>;

    size_t max_entries_;
    Map    flows_;
    Ring   eviction_ring_;
    size_t ring_cursor_ = 0;

  public:
    static inline constexpr size_t k_default_max_entries = 4096;

    explicit ConnectionTracker(size_t max_entries = k_default_max_entries);

    void upsert(FlowKey const &key, ConnectionState state);

    std::optional<ConnectionState> find(FlowKey const &key) const noexcept;

    void remove(FlowKey const &key) noexcept;

    size_t size() const noexcept {
        return flows_.size();
    }

    void clear() noexcept;
};

} // namespace netfilter::filter

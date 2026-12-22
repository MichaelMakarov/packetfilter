#include "connection_tracker.hpp"

#include <algorithm>

namespace netfilter::filter {

ConnectionTracker::ConnectionTracker(size_t max_entries)
    : max_entries_{std::max<size_t>(1, max_entries)} {
    flows_.reserve(max_entries_);
    eviction_ring_.reserve(max_entries_);
}

void ConnectionTracker::upsert(FlowKey const &key, ConnectionState state) {
    auto [iter, inserted] = flows_.insert_or_assign(key, state);
    if (!inserted) {
        return;
    }

    if (eviction_ring_.size() < max_entries_) {
        eviction_ring_.push_back(key);
    } else {
        flows_.erase(eviction_ring_[ring_cursor_]);
        eviction_ring_[ring_cursor_] = key;
        ring_cursor_                 = (ring_cursor_ + 1) % max_entries_;
    }
}

std::optional<ConnectionState> ConnectionTracker::find(FlowKey const &key) const noexcept {
    auto it = flows_.find(key);
    if (it == flows_.end()) {
        return std::nullopt;
    }
    return it->second;
}

void ConnectionTracker::remove(FlowKey const &key) noexcept {
    flows_.erase(key);
}

void ConnectionTracker::clear() noexcept {
    flows_.clear();
    eviction_ring_.clear();
    ring_cursor_ = 0;
}

} // namespace netfilter::filter

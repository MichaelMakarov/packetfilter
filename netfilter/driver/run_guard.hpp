#pragma once

#include <atomic>

namespace netfilter::driver {

class RunGuard {
    enum class State {
        inactive,
        running,
        stopping,
    };

    std::atomic<State> state_ = State::inactive;

  public:
    bool try_start() noexcept {
        State state = State::inactive;
        return state_.compare_exchange_strong(state, State::running, std::memory_order_acq_rel, std::memory_order_relaxed);
    }

    bool try_stop() noexcept {
        State state = State::running;
        return state_.compare_exchange_strong(state, State::stopping, std::memory_order_acq_rel, std::memory_order_relaxed);
    }

    bool is_running() const noexcept {
        return state_.load(std::memory_order_acquire) == State::running;
    }

    void reset() noexcept {
        state_.store(State::inactive, std::memory_order_release);
    }
};

} // namespace netfilter::driver
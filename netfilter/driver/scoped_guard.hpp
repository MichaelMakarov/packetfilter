#pragma once

#include "run_guard.hpp"

namespace netfilter::driver {

class ScopedGuard {
    RunGuard &guard_;

  public:
    explicit ScopedGuard(RunGuard &guard) noexcept
        : guard_(guard) {
    }

    ~ScopedGuard() noexcept {
        guard_.reset();
    }

    ScopedGuard(ScopedGuard const &)     = delete;
    ScopedGuard(ScopedGuard &&) noexcept = delete;

    ScopedGuard &operator=(ScopedGuard const &)     = delete;
    ScopedGuard &operator=(ScopedGuard &&) noexcept = delete;
};

} // namespace netfilter::driver
#include "scoped_guard.hpp"

#include "run_guard.hpp"

#include <catch2/catch_test_macros.hpp>

#include <stdexcept>

namespace netfilter::driver::test {

TEST_CASE("netfilter::driver::ScopedGuard RAII reset") {
    auto guard = RunGuard();

    SECTION("resets guard on normal scope exit") {
        {
            REQUIRE(guard.try_start());
            auto scoped = ScopedGuard(guard);
            CHECK(guard.is_running());
        }

        CHECK_FALSE(guard.is_running());
        CHECK(guard.try_start());
    }

    SECTION("resets guard when an exception is thrown") {
        try {
            REQUIRE(guard.try_start());
            auto scoped = ScopedGuard(guard);
            throw std::runtime_error("simulated failure");
        } catch (std::runtime_error const &) {
        }

        CHECK_FALSE(guard.is_running());
        CHECK(guard.try_start());
    }
}

} // namespace netfilter::driver::test

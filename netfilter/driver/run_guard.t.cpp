#include "run_guard.hpp"

#include <catch2/catch_test_macros.hpp>

#include <atomic>
#include <thread>

namespace netfilter::driver::test {

TEST_CASE("netfilter::driver::RunGuard state transitions") {
    auto guard = RunGuard();

    SECTION("starts inactive and rejects stop when not running") {
        CHECK_FALSE(guard.is_running());
        CHECK_FALSE(guard.try_stop());
    }

    SECTION("allows single start and single stop transition") {
        CHECK(guard.try_start());
        CHECK(guard.is_running());

        CHECK_FALSE(guard.try_start());

        CHECK(guard.try_stop());
        CHECK_FALSE(guard.is_running());

        CHECK_FALSE(guard.try_stop());
        CHECK_FALSE(guard.try_start());

        guard.reset();
        CHECK(guard.try_start());
    }
}

TEST_CASE("netfilter::driver::RunGuard concurrent start and stop") {
    auto guard   = RunGuard();
    auto ready   = std::atomic<int>{0};
    auto winners = std::atomic<int>{0};

    auto worker = [&]() {
        bool won = guard.try_start();
        ready.fetch_add(1, std::memory_order_release);

        if (!won) {
            return;
        }
        winners.fetch_add(1, std::memory_order_relaxed);

        while (guard.is_running()) {
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        guard.reset();
    };

    auto t1 = std::thread(worker);
    auto t2 = std::thread(worker);

    // Wait until BOTH threads have finished calling try_start()
    while (ready.load(std::memory_order_acquire) < 2) {
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }

    CHECK(guard.try_stop());

    t1.join();
    t2.join();

    CHECK(winners.load() == 1);
    CHECK_FALSE(guard.is_running());
    CHECK(guard.try_start());
}

} // namespace netfilter::driver::test

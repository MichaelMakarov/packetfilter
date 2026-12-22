#pragma once

namespace netfilter {

enum class TestType : unsigned {
    nothing = 0,
    UDP,
    TCP,
    TLS,
};

struct Config {
    TestType type = TestType::nothing;

    Config() = default;

    Config(int argc, char *argv[]);
};

} // namespace netfilter
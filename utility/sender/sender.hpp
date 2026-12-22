#pragma once

#include "config.hpp"

namespace netfilter {

class Sender {
  public:
    static void run(Config const &config);
};

} // namespace netfilter
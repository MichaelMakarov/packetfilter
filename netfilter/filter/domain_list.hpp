#pragma once

#include <string>
#include <unordered_set>

namespace netfilter {

class DomainList {
  private:
    std::unordered_set<std::string> set_;

  public:
    void add(std::string &&name) {
        set_.insert(std::move(name));
    }

    bool contains(std::string const &name) const {
        return set_.find(name) != set_.end();
    }
};

} // namespace netfilter
#pragma once

#include <cstdint>
#include <memory>
#include <type_traits>

namespace netfilter::core {

class CancelationToken {
    class FlagInterface {
      public:
        virtual ~FlagInterface() = default;

        virtual bool value() const = 0;
    };

    template <typename F>
    class FunctionalFlag : public FlagInterface {
        F func_;

      public:
        FunctionalFlag(F func)
            : func_(func) {
        }

        bool value() const override {
            return func_();
        }
    };

    uintptr_t buffer_[sizeof(FunctionalFlag<bool (*)()>) / sizeof(uintptr_t)];

  public:
    template <typename F>
        requires std::is_invocable_r_v<bool, F>
    CancelationToken(F func) {
        std::construct_at(reinterpret_cast<FunctionalFlag<F> *>(buffer_), func);
    }

    ~CancelationToken() {
        std::destroy_at(reinterpret_cast<FlagInterface *>(buffer_));
    }

    explicit operator bool() const {
        return reinterpret_cast<FlagInterface const *>(buffer_)->value();
    }
};

} // namespace netfilter::core
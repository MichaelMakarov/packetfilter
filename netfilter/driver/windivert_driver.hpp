#pragma once

#include "driver_config.hpp"
#include "run_guard.hpp"

#include "netfilter/memory/memory_allocator.hpp"
#include "netfilter/memory/memory_block.hpp"
#include "netfilter/processor/packet_processor.hpp"
#include "netfilter/processor/processor_config.hpp"
#include "netfilter/strategy/sender_interface.hpp"

#include <functional>
#include <memory>

namespace netfilter::driver {

class WinDivertDriver final : public strategy::SenderInterface {
    using UPtr = std::unique_ptr<void, std::function<void(void *)>>;

    memory::MemoryAllocator    allocator_;
    processor::PacketProcessor processor_;
    UPtr                       handle_;
    void                      *addr_p_ = nullptr;
    RunGuard                   run_guard_;

  public:
    WinDivertDriver(DriverConfig const &driver_config, processor::ProcessorConfig processor_config);
    ~WinDivertDriver() override;

    WinDivertDriver(WinDivertDriver const &) = delete;
    WinDivertDriver(WinDivertDriver &&)      = delete;

    WinDivertDriver &operator=(WinDivertDriver const &) = delete;
    WinDivertDriver &operator=(WinDivertDriver &&)      = delete;

    void run();

    void stop() noexcept;

    void send(memory::MemoryBlock &&block) override;
};

} // namespace netfilter::driver

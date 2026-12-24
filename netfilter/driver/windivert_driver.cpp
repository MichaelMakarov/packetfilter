#include "windivert_driver.hpp"
#include "scoped_guard.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#include <windivert.h>

#include <atomic>
#include <cstddef>
#include <sstream>
#include <string>
#include <system_error>
#include <utility>

namespace netfilter::driver {
namespace {

std::string build_filter_string(std::span<uint16_t const> tcp_ports) {
    if (tcp_ports.empty()) {
        return "tcp";
    }

    auto oss   = std::ostringstream();
    bool first = true;

    oss << "tcp and (";
    for (uint16_t port : tcp_ports) {
        if (!first) {
            oss << " or ";
        }
        oss << "tcp.DstPort == " << port << " or tcp.SrcPort == " << port;
        first = false;
    }
    oss << ")";

    return oss.str();
}

} // namespace

WinDivertDriver::WinDivertDriver(DriverConfig const &driver_config, processor::ProcessorConfig processor_config)
    : allocator_{driver_config.buffer_size}
    , processor_{std::move(processor_config), allocator_, *this} {
    std::string filter = build_filter_string(driver_config.tcp_ports);

    HANDLE handle_p = WinDivertOpen(filter.c_str(), WINDIVERT_LAYER_NETWORK, 0, 0);
    if (handle_p == INVALID_HANDLE_VALUE) {
        DWORD err = GetLastError();
        throw std::system_error(static_cast<int>(err), std::system_category(), "WinDivertOpen failed");
    }

    handle_ = UPtr(handle_p, &WinDivertClose);
}

WinDivertDriver::~WinDivertDriver() {
    stop();
}

void WinDivertDriver::run() {
    if (!run_guard_.try_start()) {
        return;
    }
    auto scoped_guard = ScopedGuard(run_guard_);

    auto addr       = WINDIVERT_ADDRESS{};
    addr_p_         = &addr;
    auto reset_addr = UPtr(addr_p_, [this](void *) { addr_p_ = nullptr; });

    while (run_guard_.is_running()) {
        auto block = allocator_.allocate();

        UINT recv_len = 0;
        BOOL ok       = WinDivertRecv(static_cast<HANDLE>(handle_.get()), block.head(), static_cast<UINT>(block.size()), &recv_len, &addr);

        if (!ok || recv_len == 0) {
            continue;
        }

        block.resize(static_cast<size_t>(recv_len));

        bool is_outbound = (addr.Outbound != 0);
        processor_.process(std::move(block), is_outbound);
    }
}

void WinDivertDriver::stop() noexcept {
    if (!run_guard_.try_stop()) {
        return;
    }
    WinDivertShutdown(static_cast<HANDLE>(handle_.get()), WINDIVERT_SHUTDOWN_BOTH);
}

void WinDivertDriver::send(memory::MemoryBlock &&block) {
    if (!block || addr_p_ == nullptr) [[unlikely]] {
        return;
    }

    auto  owned  = std::move(block);
    auto *addr_p = static_cast<WINDIVERT_ADDRESS *>(addr_p_);

    UINT send_len = 0;
    WinDivertSend(static_cast<HANDLE>(handle_.get()), owned.head(), static_cast<UINT>(owned.size()), &send_len, addr_p);
}

} // namespace netfilter::driver

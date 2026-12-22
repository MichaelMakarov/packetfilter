#pragma once

#include <cstdint>
#include <memory>
#include <span>

namespace netfilter {

class Socket {
    uint64_t sd_;

  public:
    Socket();

    Socket(Socket const &) = delete;
    Socket(Socket &&) noexcept;

    ~Socket();

    Socket &operator=(Socket const &) = delete;
    Socket &operator=(Socket &&) noexcept;

    void send(std::span<uint8_t const> buffer);
};

} // namespace netfilter
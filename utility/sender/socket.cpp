#include "socket.hpp"

#include <format>
#include <stdexcept>

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <WinSock2.h>
#include <Windows.h>
#include <iphlpapi.h>
#include <minwindef.h>
#include <ws2ipdef.h>

#pragma comment(lib, "Ws2_32.lib")

namespace netfilter {
namespace {

class WinSock {
    WSADATA data_;

  public:
    WinSock() {
        int res = WSAStartup(MAKEWORD(2, 2), &data_);
        if (res != 0) {
            throw std::runtime_error(std::format("WSAStartup failed with error {}", res));
        }
    }

    ~WinSock() {
        WSACleanup();
    }
};

} // namespace

Socket::Socket() {
    sd_ = socket(AF_UNSPEC, SOCK_RAW, IPPROTO_RAW);
    if (sd_ == INVALID_SOCKET) {
        throw std::runtime_error(std::format("Failed to create a raw socke error={}", WSAGetLastError()));
    }
    int option = true;
    if (setsockopt(sd_, IPPROTO_IP, IP_HDRINCL, reinterpret_cast<char const *>(&option), sizeof(option))) {
        throw std::runtime_error(std::format("Failed to set IP_HDRINCL option error={}", WSAGetLastError()));
    }
}

Socket::Socket(Socket &&other) noexcept {
    std::swap(sd_, other.sd_);
}

Socket::~Socket() {
    closesocket(sd_);
}

Socket &Socket::operator=(Socket &&other) noexcept {
    std::swap(sd_, other.sd_);
    return *this;
}

void Socket::send(std::span<uint8_t const> buffer) {
    int result = sendto(sd_, reinterpret_cast<char const *>(buffer.data()), static_cast<int>(buffer.size()), 0, nullptr, 0);
    if (result == SOCKET_ERROR) {
        throw std::runtime_error(std::format("Failed to send a message of size={}", buffer.size()));
    }
}

} // namespace netfilter
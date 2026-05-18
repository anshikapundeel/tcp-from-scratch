#include "tfs/tap.hpp"

#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <linux/if.h>
#include <linux/if_tun.h>
#include <stdexcept>
#include <sys/ioctl.h>
#include <system_error>
#include <unistd.h>

namespace tfs {

TapDevice::TapDevice(const std::string& name) {
    fd_ = ::open("/dev/net/tun", O_RDWR | O_CLOEXEC);
    if (fd_ < 0) {
        throw std::system_error(errno, std::generic_category(),
                                "open /dev/net/tun (need CAP_NET_ADMIN)");
    }

    struct ifreq ifr{};
    ifr.ifr_flags = IFF_TAP | IFF_NO_PI;
    if (!name.empty()) {
        std::strncpy(ifr.ifr_name, name.c_str(), IFNAMSIZ - 1);
    }
    if (::ioctl(fd_, TUNSETIFF, &ifr) < 0) {
        int saved = errno;
        ::close(fd_);
        fd_ = -1;
        throw std::system_error(saved, std::generic_category(),
                                "TUNSETIFF");
    }
    name_ = ifr.ifr_name;
}

TapDevice::~TapDevice() {
    if (fd_ >= 0) ::close(fd_);
}

std::size_t TapDevice::read_frame(uint8_t* buf, std::size_t cap) {
    ssize_t n = ::read(fd_, buf, cap);
    if (n < 0) {
        throw std::system_error(errno, std::generic_category(),
                                "read tap");
    }
    return static_cast<std::size_t>(n);
}

std::size_t TapDevice::write_frame(const uint8_t* buf, std::size_t len) {
    ssize_t n = ::write(fd_, buf, len);
    if (n < 0) {
        throw std::system_error(errno, std::generic_category(),
                                "write tap");
    }
    return static_cast<std::size_t>(n);
}

}  // namespace tfs

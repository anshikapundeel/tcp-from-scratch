// tap.hpp — Linux TAP device wrapper.
//
// What is a TAP device?
// ---------------------
// A TAP device is a virtual network interface that delivers raw Ethernet
// frames to a userspace program (us) instead of to a physical NIC. When
// the kernel routes a packet to the TAP device, it shows up as bytes we
// can read(). When we write() bytes to it, the kernel sees an incoming
// frame on the interface. From the kernel's perspective, a TAP device is
// indistinguishable from a real Ethernet card.
//
// We use this to plug our userspace TCP stack into the host's networking
// without touching real hardware:
//
//   ┌──────────────┐                    ┌──────────────────┐
//   │ host kernel  │ ◄─── L2 frames ───►│  our process     │
//   │   (ping,     │                    │  (tcp-from-      │
//   │    nc)       │      via TAP       │   scratch)       │
//   └──────────────┘                    └──────────────────┘
//
// Setup
// -----
// Creating a TAP device requires CAP_NET_ADMIN. The usual `sudo` works.
// Once created, the device shows up as e.g. `tap0` in `ip link`. The host
// kernel needs an IP and a route to talk to it:
//
//   sudo ./tcp-echo                  # creates tap0
//   sudo ip addr add 10.0.0.1/24 dev tap0
//   sudo ip link set tap0 up
//
// Now `ping 10.0.0.2` and `nc 10.0.0.2 7777` from the host route through
// tap0 and into our process.
//
// Frame layout from a TAP device
// ------------------------------
// We open with IFF_TAP | IFF_NO_PI. IFF_NO_PI removes the 4-byte "packet
// info" prefix that Linux otherwise adds before each frame — without it
// we'd have to skip those four bytes on every read and prepend them on
// every write, with the only useful field being a copy of the EtherType
// we can already parse from the frame itself. IFF_NO_PI keeps the bytes
// we read exactly equal to the L2 frame, which is what we want.

#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

namespace tfs {

class TapDevice {
public:
    // Open or create a TAP device with the given name (e.g. "tap0"). If
    // `name` is empty, the kernel picks a name and writes it back to
    // out_name_assigned. Throws std::system_error on failure.
    explicit TapDevice(const std::string& name = "tap0");
    ~TapDevice();

    TapDevice(const TapDevice&)            = delete;
    TapDevice& operator=(const TapDevice&) = delete;

    // Blocking read of one Ethernet frame. Returns the byte count, or 0
    // on EOF (rare for TAP). Throws on error.
    std::size_t read_frame(uint8_t* buf, std::size_t cap);

    // Write one Ethernet frame.
    std::size_t write_frame(const uint8_t* buf, std::size_t len);

    [[nodiscard]] const std::string& name() const noexcept { return name_; }
    [[nodiscard]] int                fd()   const noexcept { return fd_; }

private:
    int         fd_   = -1;
    std::string name_;
};

}  // namespace tfs

// ethernet.hpp — Ethernet II frame (DIX, the one everyone uses).
//
// Frame layout:
//
//   0                   1                   2                   3
//   0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
//  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//  |                                                               |
//  +                  Destination MAC (6 bytes)                    +
//  |                                                               |
//  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//  |                                                               |
//  +                  Source MAC (6 bytes)                         +
//  |                                                               |
//  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//  |          EtherType            |                               |
//  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+   payload (46..1500 bytes)   ...
//
// Minimum frame size is 64 bytes on the wire (so collisions can be detected
// on legacy 10/100 Ethernet); the kernel pads short frames for us, so we
// don't worry about it here.
//
// We don't model VLAN tags (802.1Q) or the FCS — TAP interfaces hand us
// frames without the CRC and we hand them back the same way.

#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>

namespace tfs {

using MacAddr = std::array<uint8_t, 6>;

inline constexpr MacAddr MAC_BROADCAST = {0xff,0xff,0xff,0xff,0xff,0xff};

// EtherType values are big-endian on the wire but we deal in host order in
// memory. The set of values we care about is small.
enum class EtherType : uint16_t {
    IPv4 = 0x0800,
    ARP  = 0x0806,
    IPv6 = 0x86DD,  // we don't handle this; surface it so we can drop politely
};

struct EthernetHeader {
    MacAddr   dst;
    MacAddr   src;
    EtherType ethertype;
};

inline constexpr std::size_t ETHERNET_HEADER_LEN = 14;

// Parse the first 14 bytes of `buf` into an EthernetHeader.
// Returns std::nullopt if `len` < 14.
[[nodiscard]] std::optional<EthernetHeader>
parse_ethernet(const uint8_t* buf, std::size_t len) noexcept;

// Serialize an EthernetHeader into the first 14 bytes of `buf`.
// Returns false if `cap` < 14.
[[nodiscard]] bool
write_ethernet(uint8_t* buf, std::size_t cap, const EthernetHeader& h) noexcept;

// Human-readable MAC for logs / tests, like "aa:bb:cc:dd:ee:ff".
[[nodiscard]] std::string mac_to_string(const MacAddr& m);

}  // namespace tfs

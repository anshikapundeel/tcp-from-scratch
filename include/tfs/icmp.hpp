// icmp.hpp — just enough ICMP to answer `ping`.
//
// We handle:
//   - Type 8 (Echo Request, what `ping` sends)
//   - Type 0 (Echo Reply, what we send back)
//
// Every other ICMP message type (Destination Unreachable, Time Exceeded,
// Redirect, ...) is out of scope. Our stack drops them.
//
// Format for echo:
//   0                   1                   2                   3
//   0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
//  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//  |     Type      |     Code      |          Checksum             |
//  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//  |          Identifier           |        Sequence Number        |
//  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//  |                    Data (variable length)                     |
//  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//
// The checksum covers the whole ICMP message (header + data). Echo Reply
// uses the same identifier/sequence/data as the matching Echo Request —
// you literally clone the bytes and toggle the Type field from 8 to 0.

#pragma once

#include <cstddef>
#include <cstdint>

namespace tfs {

enum class IcmpType : uint8_t {
    EchoReply   = 0,
    EchoRequest = 8,
};

inline constexpr std::size_t ICMP_HEADER_LEN = 8;

// Build an Echo Reply *in place* from an incoming Echo Request buffer.
// `buf` is the ICMP message: header + payload, length `len`.
// On return, buf contains a valid Echo Reply with checksum recomputed,
// ready to be wrapped in IPv4 + Ethernet headers.
//
// Returns false if the buffer is too short or the message isn't actually
// an Echo Request (we don't process anything else).
[[nodiscard]] bool
make_echo_reply_in_place(uint8_t* buf, std::size_t len) noexcept;

}  // namespace tfs

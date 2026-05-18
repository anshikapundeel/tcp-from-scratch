// ipv4.hpp — IPv4 header parse/build (no options handled).
//
// Layout (RFC 791):
//
//   0                   1                   2                   3
//   0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
//  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//  |Version|  IHL  |Type of Service|          Total Length         |
//  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//  |         Identification        |Flags|      Fragment Offset    |
//  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//  |  Time to Live |    Protocol   |         Header Checksum       |
//  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//  |                       Source Address                          |
//  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//  |                    Destination Address                        |
//  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//  |                    Options (variable length)                  |
//  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//
// We only handle IHL == 5 (no options). The header checksum covers the
// header only (TCP/UDP have their own checksums covering the payload + a
// pseudo-header derived from this one).

#pragma once

#include "tfs/net.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>

namespace tfs {

enum class IPProto : uint8_t {
    ICMP = 1,
    TCP  = 6,
    UDP  = 17,
};

struct IPv4Header {
    uint8_t  version_ihl;     // high nibble: version(4); low nibble: ihl (5 => 20 bytes)
    uint8_t  tos;
    uint16_t total_length;
    uint16_t identification;
    uint16_t flags_fragment;
    uint8_t  ttl;
    IPProto  protocol;
    uint16_t checksum;
    IPv4Addr src;
    IPv4Addr dst;
};

inline constexpr std::size_t IPV4_HEADER_LEN = 20;

[[nodiscard]] std::optional<IPv4Header>
parse_ipv4(const uint8_t* buf, std::size_t len) noexcept;

[[nodiscard]] bool
write_ipv4(uint8_t* buf, std::size_t cap, const IPv4Header& h) noexcept;

// Compute and fill h.checksum, then call write_ipv4. Convenience.
[[nodiscard]] bool
write_ipv4_with_checksum(uint8_t* buf, std::size_t cap, IPv4Header& h) noexcept;

}  // namespace tfs

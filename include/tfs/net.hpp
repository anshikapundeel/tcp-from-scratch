// net.hpp — shared primitives every protocol layer needs.
//
// Everything in here is byte-level: byte-order conversions, the 1's-complement
// checksum used by IPv4/ICMP/TCP/UDP, and small helpers to read/write integers
// out of a network buffer without UB-inviting reinterpret_cast.
//
// Why a hand-rolled checksum and not htons/ntohs from <arpa/inet.h>?
//   - The 1's-complement checksum has a specific structure: sum 16-bit
//     big-endian words with end-around carry, then take the one's complement
//     of the result. It's used identically in IPv4 headers, ICMP, TCP, and
//     UDP — only the byte range it covers changes. Implementing it once here
//     lets every layer share the same code and the same tests.
//   - byte-order conversions DO come from <arpa/inet.h>; no reason to
//     reinvent those.

#pragma once

#include <arpa/inet.h>
#include <cstddef>
#include <cstdint>
#include <cstring>

namespace tfs {

// Read a 16-bit big-endian integer from a byte buffer. memcpy avoids the
// strict-aliasing trap that reinterpret_cast<uint16_t*> would invite.
inline uint16_t read_be16(const uint8_t* p) noexcept {
    uint16_t v;
    std::memcpy(&v, p, 2);
    return ntohs(v);
}

inline uint32_t read_be32(const uint8_t* p) noexcept {
    uint32_t v;
    std::memcpy(&v, p, 4);
    return ntohl(v);
}

inline void write_be16(uint8_t* p, uint16_t v) noexcept {
    uint16_t n = htons(v);
    std::memcpy(p, &n, 2);
}

inline void write_be32(uint8_t* p, uint32_t v) noexcept {
    uint32_t n = htonl(v);
    std::memcpy(p, &n, 4);
}

// Internet 1's-complement checksum. Standard reference is RFC 1071.
//
// Algorithm:
//   1. Treat the buffer as a sequence of 16-bit big-endian words.
//   2. If the length is odd, pad the last byte with a zero on the right.
//   3. Sum all the words into a 32-bit accumulator (lets carry-out land in
//      the upper 16 bits).
//   4. Fold the upper 16 bits back into the lower 16 bits, twice (a single
//      fold can leave one more bit of carry).
//   5. Return the bitwise-NOT of the lower 16 bits.
//
// For verification, recompute over the same buffer *with the checksum field
// included* and you should get 0x0000 — that's the standard verification
// trick.
inline uint16_t inet_checksum(const uint8_t* data, std::size_t len) noexcept {
    uint32_t sum = 0;
    while (len > 1) {
        sum += read_be16(data);
        data += 2;
        len  -= 2;
    }
    if (len == 1) {
        sum += static_cast<uint32_t>(*data) << 8;
    }
    // Fold any carry-outs from the 32-bit sum back into the low 16 bits.
    sum = (sum & 0xFFFFu) + (sum >> 16);
    sum = (sum & 0xFFFFu) + (sum >> 16);
    return static_cast<uint16_t>(~sum);
}

// IPv4 address as a packed 32-bit big-endian value stored in host byte order.
// We keep it in host byte order in memory because all our comparisons,
// formatting, and arithmetic are easier that way. We only flip to
// network byte order at packet boundaries.
struct IPv4Addr {
    uint32_t value;  // host byte order

    static IPv4Addr from_dotted(const char* s);  // 192.168.0.1 -> IPv4Addr
    [[nodiscard]] uint8_t octet(unsigned i) const noexcept {
        return (value >> ((3 - i) * 8)) & 0xFF;
    }
    bool operator==(IPv4Addr o) const noexcept { return value == o.value; }
    bool operator!=(IPv4Addr o) const noexcept { return value != o.value; }
};

}  // namespace tfs

// Verify the Internet checksum against the worked example from RFC 1071
// (sections 1 and 2), plus a synthetic round-trip test.

#include "tfs/net.hpp"

#include <gtest/gtest.h>

using namespace tfs;

TEST(Checksum, RFC1071Example) {
    // RFC 1071 § 3 gives the worked example: the 16-bit words
    //   0001 f203 f4f5 f6f7
    // sum to 0xddf2, and the one's complement is 0x220d.
    //
    // The bytes are big-endian on the wire:
    //   00 01 f2 03 f4 f5 f6 f7
    const uint8_t data[] = {0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7};
    EXPECT_EQ(inet_checksum(data, sizeof(data)), 0x220du);
}

TEST(Checksum, AllZeroIsAllOnes) {
    const uint8_t data[20] = {0};
    EXPECT_EQ(inet_checksum(data, sizeof(data)), 0xFFFFu);
}

TEST(Checksum, OddLengthIsHandled) {
    // Two known cases of odd-length buffers; the implementation pads with
    // a zero on the right (low byte).
    const uint8_t data[] = {0x01};
    // Padded to 0x0100 → sum 0x0100 → ~0x0100 = 0xFEFF
    EXPECT_EQ(inet_checksum(data, 1), 0xFEFFu);
}

TEST(Checksum, VerificationRoundTrip) {
    // Standard "include the checksum to verify" trick: build a buffer with
    // a placeholder checksum word, compute, write it back, then recompute
    // over the whole thing — should come out zero.
    uint8_t buf[20] = {
        0x45, 0x00, 0x00, 0x14,  // version+ihl, tos, total_length(20)
        0x00, 0x00, 0x40, 0x00,  // id, flags+frag
        0x40, 0x06, 0x00, 0x00,  // ttl=64, proto=tcp, checksum(0 for now)
        0x0a, 0x00, 0x00, 0x02,  // src
        0x0a, 0x00, 0x00, 0x01,  // dst
    };
    uint16_t cs = inet_checksum(buf, sizeof(buf));
    buf[10] = (cs >> 8) & 0xFF;
    buf[11] = cs        & 0xFF;
    EXPECT_EQ(inet_checksum(buf, sizeof(buf)), 0x0000u);
}

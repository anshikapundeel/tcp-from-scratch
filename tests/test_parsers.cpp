#include "tfs/ethernet.hpp"
#include "tfs/icmp.hpp"
#include "tfs/ipv4.hpp"
#include "tfs/net.hpp"

#include <gtest/gtest.h>
#include <cstring>

using namespace tfs;

TEST(IPv4Addr, FromDotted) {
    auto a = IPv4Addr::from_dotted("10.0.0.2");
    EXPECT_EQ(a.octet(0), 10);
    EXPECT_EQ(a.octet(1), 0);
    EXPECT_EQ(a.octet(2), 0);
    EXPECT_EQ(a.octet(3), 2);
    EXPECT_EQ(a.value, 0x0a000002u);
}

TEST(IPv4Addr, FromDottedRejectsGarbage) {
    EXPECT_THROW(IPv4Addr::from_dotted("not.an.ip"), std::invalid_argument);
    EXPECT_THROW(IPv4Addr::from_dotted("256.0.0.1"), std::invalid_argument);
    EXPECT_THROW(IPv4Addr::from_dotted("1.2.3"),     std::invalid_argument);
}

TEST(Ethernet, ParseAndWriteRoundTrip) {
    EthernetHeader in{};
    in.dst       = {0x52,0x54,0x00,0x12,0x34,0x56};
    in.src       = {0xAA,0xBB,0xCC,0xDD,0xEE,0xFF};
    in.ethertype = EtherType::IPv4;

    uint8_t buf[ETHERNET_HEADER_LEN];
    EXPECT_TRUE(write_ethernet(buf, sizeof(buf), in));
    auto out = parse_ethernet(buf, sizeof(buf));
    ASSERT_TRUE(out.has_value());
    EXPECT_EQ(out->dst, in.dst);
    EXPECT_EQ(out->src, in.src);
    EXPECT_EQ(out->ethertype, in.ethertype);
}

TEST(Ethernet, ShortBufferRejected) {
    uint8_t buf[10] = {0};
    EXPECT_FALSE(parse_ethernet(buf, sizeof(buf)).has_value());
}

TEST(IPv4, ParseAndWriteRoundTrip) {
    IPv4Header in{};
    in.version_ihl    = (4 << 4) | 5;
    in.tos            = 0;
    in.total_length   = 40;
    in.identification = 0xAB12;
    in.flags_fragment = 0x4000;
    in.ttl            = 64;
    in.protocol       = IPProto::TCP;
    in.checksum       = 0;
    in.src            = IPv4Addr::from_dotted("10.0.0.1");
    in.dst            = IPv4Addr::from_dotted("10.0.0.2");

    uint8_t buf[IPV4_HEADER_LEN];
    EXPECT_TRUE(write_ipv4_with_checksum(buf, sizeof(buf), in));

    auto out = parse_ipv4(buf, sizeof(buf));
    ASSERT_TRUE(out.has_value());
    EXPECT_EQ(out->total_length, in.total_length);
    EXPECT_EQ(out->src,          in.src);
    EXPECT_EQ(out->dst,          in.dst);
    EXPECT_EQ(out->protocol,     in.protocol);
    // Verification: re-checksum including the field should produce 0.
    EXPECT_EQ(inet_checksum(buf, sizeof(buf)), 0u);
}

TEST(IPv4, RejectsNonV4OrOptions) {
    uint8_t buf[IPV4_HEADER_LEN] = {0};
    buf[0] = (5 << 4) | 5;  // version 5: invalid
    EXPECT_FALSE(parse_ipv4(buf, sizeof(buf)).has_value());
    buf[0] = (4 << 4) | 6;  // version 4 but IHL=6 (options): we reject
    EXPECT_FALSE(parse_ipv4(buf, sizeof(buf)).has_value());
}

TEST(Icmp, EchoRequestToReply) {
    // Construct a minimal Echo Request: type=8, code=0, checksum=?, id=1,
    // seq=2, no payload.
    uint8_t req[8] = {
        0x08, 0x00, 0x00, 0x00,
        0x00, 0x01, 0x00, 0x02,
    };
    // Compute and write checksum.
    uint16_t cs = inet_checksum(req, sizeof(req));
    write_be16(req + 2, cs);

    EXPECT_TRUE(make_echo_reply_in_place(req, sizeof(req)));
    EXPECT_EQ(req[0], 0x00);  // type became Echo Reply
    EXPECT_EQ(req[1], 0x00);  // code stays 0

    // Verification: re-checksum should produce zero on a valid message.
    EXPECT_EQ(inet_checksum(req, sizeof(req)), 0x0000u);

    // Identifier and sequence preserved.
    EXPECT_EQ(read_be16(req + 4), 1u);
    EXPECT_EQ(read_be16(req + 6), 2u);
}

TEST(Icmp, RejectsNonRequest) {
    uint8_t buf[8] = {0x03, 0x01, 0x00, 0x00, 0,0,0,0};  // destination unreachable
    EXPECT_FALSE(make_echo_reply_in_place(buf, sizeof(buf)));
}

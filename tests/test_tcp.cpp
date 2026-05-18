// test_tcp.cpp — drive the TCP state machine through a complete handshake,
// data exchange, and teardown using hand-crafted segments. No TAP, no
// kernel — just the state machine.

#include "tfs/net.hpp"
#include "tfs/tcp.hpp"

#include <gtest/gtest.h>
#include <cstring>
#include <vector>

using namespace tfs;

namespace {
// Build a TCP segment (header + optional payload) with a correct checksum
// given the IPv4 endpoints. Used by tests to feed inputs into tcp_step.
std::vector<uint8_t> build_segment(IPv4Addr src_ip, IPv4Addr dst_ip,
                                   uint16_t src_port, uint16_t dst_port,
                                   uint32_t seq, uint32_t ack,
                                   uint8_t  flags,
                                   const uint8_t* payload = nullptr,
                                   std::size_t payload_len = 0) {
    std::vector<uint8_t> seg(TCP_HEADER_LEN + payload_len, 0);
    TcpHeader h{};
    h.src_port           = src_port;
    h.dst_port           = dst_port;
    h.seq                = seq;
    h.ack                = ack;
    h.data_offset_words  = 5;
    h.flags              = flags;
    h.window             = 65535;
    h.checksum           = 0;
    h.urgent_pointer     = 0;
    (void)write_tcp_no_checksum(seg.data(), seg.size(), h);
    if (payload_len > 0) {
        std::memcpy(seg.data() + TCP_HEADER_LEN, payload, payload_len);
    }
    uint16_t cs = tcp_checksum(seg.data(), seg.size(), src_ip, dst_ip);
    write_be16(seg.data() + 16, cs);
    return seg;
}
}  // namespace

class TcpHandshakeTest : public ::testing::Test {
protected:
    TcpConnection conn{};
    IPv4Addr client_ip = IPv4Addr::from_dotted("10.0.0.1");
    IPv4Addr server_ip = IPv4Addr::from_dotted("10.0.0.2");
    uint16_t server_port = 7777;
    uint16_t client_port = 50000;

    void SetUp() override {
        conn.local_port = server_port;
        conn.local_ip   = server_ip;
    }
};

TEST_F(TcpHandshakeTest, SynBringsToSynReceived) {
    auto seg = build_segment(client_ip, server_ip,
                             client_port, server_port,
                             /*seq=*/100, /*ack=*/0,
                             tcp_flag::SYN);
    auto out = tcp_step(conn, seg.data(), seg.size(), client_ip, server_ip);
    EXPECT_EQ(conn.state, TcpState::SYN_RECEIVED);
    ASSERT_FALSE(out.tcp_bytes.empty());

    // Inspect the response: should be SYN+ACK, ack = our seq + 1.
    auto reply = parse_tcp(out.tcp_bytes.data(), out.tcp_bytes.size());
    ASSERT_TRUE(reply.has_value());
    EXPECT_EQ(reply->flags & (tcp_flag::SYN | tcp_flag::ACK),
              tcp_flag::SYN | tcp_flag::ACK);
    EXPECT_EQ(reply->ack, 101u);
    EXPECT_EQ(reply->src_port, server_port);
    EXPECT_EQ(reply->dst_port, client_port);
}

TEST_F(TcpHandshakeTest, FullHandshakeReachesEstablished) {
    // SYN
    auto syn = build_segment(client_ip, server_ip,
                             client_port, server_port,
                             100, 0, tcp_flag::SYN);
    auto out1 = tcp_step(conn, syn.data(), syn.size(), client_ip, server_ip);
    auto synack = parse_tcp(out1.tcp_bytes.data(), out1.tcp_bytes.size());
    ASSERT_TRUE(synack.has_value());

    // ACK of SYN/ACK
    auto ack = build_segment(client_ip, server_ip,
                             client_port, server_port,
                             /*seq=*/101,
                             /*ack=*/synack->seq + 1,
                             tcp_flag::ACK);
    auto out2 = tcp_step(conn, ack.data(), ack.size(), client_ip, server_ip);
    EXPECT_EQ(conn.state, TcpState::ESTABLISHED);
    EXPECT_EQ(out2.event, TcpEvent::ConnectionAccepted);
}

TEST_F(TcpHandshakeTest, EchoesData) {
    // Walk to ESTABLISHED.
    auto syn = build_segment(client_ip, server_ip, client_port, server_port,
                             100, 0, tcp_flag::SYN);
    auto r1 = tcp_step(conn, syn.data(), syn.size(), client_ip, server_ip);
    auto sa = parse_tcp(r1.tcp_bytes.data(), r1.tcp_bytes.size());
    auto ack = build_segment(client_ip, server_ip, client_port, server_port,
                             101, sa->seq + 1, tcp_flag::ACK);
    tcp_step(conn, ack.data(), ack.size(), client_ip, server_ip);

    // Send "hi".
    const uint8_t payload[] = {'h','i'};
    auto data = build_segment(client_ip, server_ip, client_port, server_port,
                              /*seq=*/101,
                              /*ack=*/sa->seq + 1,
                              tcp_flag::ACK | tcp_flag::PSH,
                              payload, sizeof(payload));
    auto rd = tcp_step(conn, data.data(), data.size(), client_ip, server_ip);
    EXPECT_EQ(rd.event, TcpEvent::DataReceived);
    ASSERT_EQ(conn.recv_buffer.size(), 2u);
    EXPECT_EQ(conn.recv_buffer[0], 'h');
    EXPECT_EQ(conn.recv_buffer[1], 'i');

    // The reply should contain our payload echoed back.
    ASSERT_GE(rd.tcp_bytes.size(), TCP_HEADER_LEN + 2);
    EXPECT_EQ(rd.tcp_bytes[TCP_HEADER_LEN + 0], 'h');
    EXPECT_EQ(rd.tcp_bytes[TCP_HEADER_LEN + 1], 'i');
}

TEST_F(TcpHandshakeTest, BadChecksumIsDropped) {
    auto seg = build_segment(client_ip, server_ip, client_port, server_port,
                             100, 0, tcp_flag::SYN);
    // Corrupt the checksum field.
    seg[16] ^= 0xFF;
    auto out = tcp_step(conn, seg.data(), seg.size(), client_ip, server_ip);
    EXPECT_EQ(out.event, TcpEvent::Dropped);
    EXPECT_EQ(conn.state, TcpState::LISTEN);
}

TEST_F(TcpHandshakeTest, WrongPortIsDropped) {
    auto seg = build_segment(client_ip, server_ip, client_port,
                             /*dst_port=*/9999,
                             100, 0, tcp_flag::SYN);
    auto out = tcp_step(conn, seg.data(), seg.size(), client_ip, server_ip);
    EXPECT_EQ(out.event, TcpEvent::Dropped);
}

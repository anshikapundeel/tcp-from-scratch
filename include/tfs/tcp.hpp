// tcp.hpp — minimum-viable TCP.
//
// What we handle
// --------------
//   - Three-way handshake: SYN -> SYN/ACK -> ACK
//   - Data transfer (echo back what we receive)
//   - Connection close from either side: FIN -> ACK -> FIN -> ACK
//
// What we don't handle
// --------------------
//   - Retransmits, sliding window beyond a fixed-size receive buffer,
//     congestion control, Nagle, SACK, window scaling, fast retransmit,
//     timestamps, MSS option negotiation (we use a fixed MSS), urgent data
//   - Multiple simultaneous connections
//   - Anything resembling reasonable timer behavior
//
// State machine (RFC 793 figure 6, abbreviated):
//
//   LISTEN ─── recv SYN, send SYN/ACK ──> SYN_RECEIVED
//   SYN_RECEIVED ── recv ACK ────────────> ESTABLISHED
//   ESTABLISHED ── recv FIN, send ACK ──> CLOSE_WAIT
//   CLOSE_WAIT  ── (we send FIN)        ─> LAST_ACK
//   LAST_ACK    ── recv ACK              ─> CLOSED
//
// We are the passive side (server). The client-side states (SYN_SENT,
// FIN_WAIT_1/2, TIME_WAIT, CLOSING) are not implemented.
//
// Header layout (RFC 793):
//
//   0                   1                   2                   3
//   0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
//  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//  |          Source Port          |       Destination Port        |
//  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//  |                        Sequence Number                        |
//  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//  |                    Acknowledgment Number                      |
//  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//  |  Data |           |U|A|P|R|S|F|                               |
//  | Offset| Reserved  |R|C|S|S|Y|I|            Window             |
//  |       |           |G|K|H|T|N|N|                               |
//  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//  |           Checksum            |         Urgent Pointer        |
//  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//  |                    Options (variable, padded to 4 bytes)      |
//  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

#pragma once

#include "tfs/net.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <vector>

namespace tfs {

inline constexpr std::size_t TCP_HEADER_LEN = 20;  // no options

namespace tcp_flag {
    inline constexpr uint8_t FIN = 0x01;
    inline constexpr uint8_t SYN = 0x02;
    inline constexpr uint8_t RST = 0x04;
    inline constexpr uint8_t PSH = 0x08;
    inline constexpr uint8_t ACK = 0x10;
    inline constexpr uint8_t URG = 0x20;
}

struct TcpHeader {
    uint16_t src_port;
    uint16_t dst_port;
    uint32_t seq;
    uint32_t ack;
    uint8_t  data_offset_words;  // typically 5 (20 bytes); larger means options present
    uint8_t  flags;
    uint16_t window;
    uint16_t checksum;
    uint16_t urgent_pointer;
};

[[nodiscard]] std::optional<TcpHeader>
parse_tcp(const uint8_t* buf, std::size_t len) noexcept;

// Serialize header WITHOUT computing the checksum. The caller has to fill
// the checksum field afterward, because TCP checksum requires the pseudo-
// header (source IP, dest IP, protocol, length) that this function does
// not know about.
[[nodiscard]] bool
write_tcp_no_checksum(uint8_t* buf, std::size_t cap, const TcpHeader& h) noexcept;

// Compute the TCP checksum.
//
// `tcp_segment` points at the full TCP segment (header + payload), length
// `tcp_len`. The checksum field at offset 16 is expected to be zero before
// calling. `src`/`dst` are the IPv4 endpoints; we synthesize the standard
// IPv4 TCP pseudo-header internally.
[[nodiscard]] uint16_t
tcp_checksum(const uint8_t* tcp_segment, std::size_t tcp_len,
             IPv4Addr src, IPv4Addr dst) noexcept;

// Possible high-level events the TCP state machine produces on input.
enum class TcpEvent {
    None,                 // packet consumed, no externally visible event
    ConnectionAccepted,   // SYN -> SYN/ACK -> ACK completed
    DataReceived,         // payload bytes arrived; available in connection.recv_buffer
    ConnectionClosed,     // CLOSED state reached
    Dropped,              // packet rejected (bad checksum, wrong port, etc.)
};

enum class TcpState {
    LISTEN,
    SYN_RECEIVED,
    ESTABLISHED,
    CLOSE_WAIT,
    LAST_ACK,
    CLOSED,
};

// One TCP connection. Single-connection-per-listener; no multiplexing.
struct TcpConnection {
    TcpState     state             = TcpState::LISTEN;
    uint16_t     local_port        = 0;
    IPv4Addr     local_ip          {};
    uint16_t     remote_port       = 0;
    IPv4Addr     remote_ip         {};

    // Per RFC 793 nomenclature:
    //   snd_nxt: next sequence number we will send
    //   snd_una: oldest unacknowledged sequence number we sent
    //   rcv_nxt: next byte we expect from the peer
    uint32_t     snd_nxt           = 0;
    uint32_t     snd_una           = 0;
    uint32_t     rcv_nxt           = 0;

    // Receive buffer. Bytes arrive here for the application to pick up.
    std::vector<uint8_t> recv_buffer;
};

// Per-packet output: bytes to transmit, plus the event for the caller.
struct TcpOutput {
    TcpEvent          event   = TcpEvent::None;
    std::vector<uint8_t> tcp_bytes;  // full TCP segment to wrap in IPv4
};

// Drive the connection state machine with one inbound TCP segment.
//
// `tcp_segment` is the full TCP segment (header + payload), length `tcp_len`.
// The TCP checksum is verified internally; failure produces Dropped.
//
// On output:
//   - `out.tcp_bytes` is the response segment to wrap and send. May be empty
//     if there's nothing to reply with.
//   - `out.event` describes what state transition (if any) occurred.
TcpOutput tcp_step(TcpConnection& c,
                   const uint8_t* tcp_segment,
                   std::size_t    tcp_len,
                   IPv4Addr       src_ip,
                   IPv4Addr       dst_ip);

}  // namespace tfs

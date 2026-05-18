// tcp-echo — the end-to-end demo binary.
//
// What it does:
//   1. Opens a TAP device (default tap0).
//   2. Reads Ethernet frames in a loop.
//   3. Parses Ethernet → IPv4. Drops anything that isn't.
//   4. ARP: when the host kernel asks "who has 10.0.0.2?", reply with our
//      MAC so subsequent traffic gets routed to us. We do this in main
//      because ARP is small enough that breaking it into its own module
//      would be more code than the protocol.
//   5. ICMP echo: answer ping.
//   6. TCP on port 7777: accept a connection, echo bytes back, close.
//
// One connection at a time. No multiplexing, no concurrency. The point
// is to make the packet path easy to read.
//
// Run:
//   sudo ./tcp-echo
//   # (in another terminal)
//   sudo ip addr add 10.0.0.1/24 dev tap0
//   sudo ip link set tap0 up
//   ping 10.0.0.2
//   echo hello | nc 10.0.0.2 7777

#include "tfs/ethernet.hpp"
#include "tfs/icmp.hpp"
#include "tfs/ipv4.hpp"
#include "tfs/net.hpp"
#include "tfs/tap.hpp"
#include "tfs/tcp.hpp"

#include <atomic>
#include <csignal>
#include <cstdio>
#include <cstring>
#include <iostream>
#include <vector>

using namespace tfs;

// Our identity on the wire.
static const MacAddr  MY_MAC{ {0x52, 0x54, 0x00, 0x12, 0x34, 0x56} };
static const IPv4Addr MY_IP   = IPv4Addr::from_dotted("10.0.0.2");
static const uint16_t MY_PORT = 7777;

namespace {
std::atomic<bool> stop_flag{false};
void on_signal(int) { stop_flag.store(true); }
}  // namespace

// Build and send an IPv4 packet on `tap`, given a payload that's already
// the L4 segment (TCP, ICMP, etc.) and the L4 protocol number.
static void send_ipv4(TapDevice& tap,
                      const MacAddr& dst_mac,
                      IPv4Addr dst_ip,
                      IPProto  proto,
                      const uint8_t* payload, std::size_t payload_len) {
    std::vector<uint8_t> frame(ETHERNET_HEADER_LEN + IPV4_HEADER_LEN + payload_len);

    EthernetHeader eh{};
    eh.dst       = dst_mac;
    eh.src       = MY_MAC;
    eh.ethertype = EtherType::IPv4;
    write_ethernet(frame.data(), frame.size(), eh);

    IPv4Header ih{};
    ih.version_ihl    = (4 << 4) | 5;
    ih.tos            = 0;
    ih.total_length   = static_cast<uint16_t>(IPV4_HEADER_LEN + payload_len);
    ih.identification = 0x4242;
    ih.flags_fragment = 0x4000;  // DF set
    ih.ttl            = 64;
    ih.protocol       = proto;
    ih.checksum       = 0;
    ih.src            = MY_IP;
    ih.dst            = dst_ip;
    write_ipv4_with_checksum(frame.data() + ETHERNET_HEADER_LEN,
                             IPV4_HEADER_LEN, ih);

    std::memcpy(frame.data() + ETHERNET_HEADER_LEN + IPV4_HEADER_LEN,
                payload, payload_len);

    tap.write_frame(frame.data(), frame.size());
}

// Handle ARP request "who has MY_IP?" by replying with our MAC.
// ARP is small enough (28 bytes payload) that we hand-roll it inline.
static void handle_arp(TapDevice& tap,
                       const uint8_t* arp, std::size_t len,
                       const MacAddr& sender_mac) {
    if (len < 28) return;
    uint16_t htype = read_be16(arp + 0);   // hardware type (1 = ethernet)
    uint16_t ptype = read_be16(arp + 2);   // protocol type (0x0800 = IPv4)
    uint16_t op    = read_be16(arp + 6);   // 1 = request, 2 = reply
    if (htype != 1 || ptype != 0x0800 || op != 1) return;

    IPv4Addr tpa{read_be32(arp + 24)};     // target protocol address
    if (tpa != MY_IP) return;

    // Sender HW/proto address (from request) and target HW/proto address.
    MacAddr  sha; std::memcpy(sha.data(), arp + 8, 6);
    IPv4Addr spa{read_be32(arp + 14)};

    // Build the reply: operation = 2, swap sender/target.
    std::vector<uint8_t> reply(28, 0);
    write_be16(reply.data() + 0,  1);
    write_be16(reply.data() + 2,  0x0800);
    reply[4] = 6;  // HW addr len
    reply[5] = 4;  // proto addr len
    write_be16(reply.data() + 6,  2);
    std::memcpy(reply.data() + 8, MY_MAC.data(), 6);   // our HW
    write_be32(reply.data() + 14, MY_IP.value);        // our proto
    std::memcpy(reply.data() + 18, sha.data(), 6);     // target HW = the asker
    write_be32(reply.data() + 24, spa.value);          // target proto = the asker

    // Wrap in Ethernet (EtherType = 0x0806 = ARP) and send.
    std::vector<uint8_t> frame(ETHERNET_HEADER_LEN + reply.size());
    EthernetHeader eh{};
    eh.dst       = sender_mac;
    eh.src       = MY_MAC;
    eh.ethertype = EtherType::ARP;
    write_ethernet(frame.data(), frame.size(), eh);
    std::memcpy(frame.data() + ETHERNET_HEADER_LEN, reply.data(), reply.size());
    tap.write_frame(frame.data(), frame.size());
}

int main() {
    std::signal(SIGINT,  on_signal);
    std::signal(SIGTERM, on_signal);

    TapDevice tap;
    std::cerr << "[tcp-echo] opened " << tap.name() << "\n";
    std::cerr << "[tcp-echo] our IP is 10.0.0.2, our MAC is "
              << mac_to_string(MY_MAC) << "\n";
    std::cerr << "[tcp-echo] from another shell:\n"
              << "  sudo ip addr add 10.0.0.1/24 dev " << tap.name() << "\n"
              << "  sudo ip link set " << tap.name() << " up\n"
              << "  ping 10.0.0.2\n"
              << "  echo hello | nc 10.0.0.2 " << MY_PORT << "\n";

    TcpConnection conn{};
    conn.local_port = MY_PORT;
    conn.local_ip   = MY_IP;

    std::vector<uint8_t> buf(2048);

    while (!stop_flag.load()) {
        std::size_t n = tap.read_frame(buf.data(), buf.size());
        if (n < ETHERNET_HEADER_LEN) continue;

        auto eh_opt = parse_ethernet(buf.data(), n);
        if (!eh_opt) continue;
        const auto& eh = *eh_opt;

        // ARP: respond to "who has 10.0.0.2?"
        if (eh.ethertype == EtherType::ARP) {
            handle_arp(tap, buf.data() + ETHERNET_HEADER_LEN,
                       n - ETHERNET_HEADER_LEN, eh.src);
            continue;
        }
        if (eh.ethertype != EtherType::IPv4) continue;

        auto ip_opt = parse_ipv4(buf.data() + ETHERNET_HEADER_LEN,
                                 n - ETHERNET_HEADER_LEN);
        if (!ip_opt) continue;
        const auto& ip = *ip_opt;
        if (ip.dst != MY_IP) continue;

        const uint8_t* l4_start =
            buf.data() + ETHERNET_HEADER_LEN + IPV4_HEADER_LEN;
        std::size_t l4_len = ip.total_length - IPV4_HEADER_LEN;
        if (l4_len > n - ETHERNET_HEADER_LEN - IPV4_HEADER_LEN) continue;

        switch (ip.protocol) {

        case IPProto::ICMP: {
            std::vector<uint8_t> echo(l4_start, l4_start + l4_len);
            if (make_echo_reply_in_place(echo.data(), echo.size())) {
                send_ipv4(tap, eh.src, ip.src, IPProto::ICMP,
                          echo.data(), echo.size());
            }
            break;
        }

        case IPProto::TCP: {
            auto step = tcp_step(conn, l4_start, l4_len, ip.src, ip.dst);
            if (!step.tcp_bytes.empty()) {
                send_ipv4(tap, eh.src, ip.src, IPProto::TCP,
                          step.tcp_bytes.data(), step.tcp_bytes.size());
            }
            if (step.event == TcpEvent::ConnectionClosed) {
                conn = TcpConnection{};
                conn.local_port = MY_PORT;
                conn.local_ip   = MY_IP;
                std::cerr << "[tcp-echo] connection closed; back to LISTEN\n";
            }
            break;
        }

        default:
            break;  // not interested
        }
    }
    std::cerr << "\n[tcp-echo] shutting down\n";
    return 0;
}

# How TCP works, by way of building one

This document walks through the design of `tcp-from-scratch` and explains
what's actually happening at the protocol level. The audience is engineers
who have written networking code (sockets, HTTP, gRPC) but haven't seen
what the kernel does between `send()` and the wire.

## What a TCP server actually has to do

If you ignore retransmits, congestion control, and 50 other things, TCP
is a small state machine. The minimum a server must implement to be
talking real TCP to a real client:

1. **Receive frames** from a network interface.
2. **Strip Ethernet headers** to get IPv4 packets.
3. **Strip IPv4 headers** to get TCP segments.
4. **Verify checksums** (Ethernet, IPv4 header, TCP) — the kernel did
   not check these for us; we got raw bytes.
5. **Drive a state machine** through LISTEN → SYN_RECEIVED → ESTABLISHED
   → (data flows) → CLOSE.
6. **Construct response segments** with the right sequence numbers and a
   checksum that includes the TCP "pseudo-header" — this last bit is
   where everyone makes mistakes.
7. **Wrap** TCP → IPv4 → Ethernet on the way out and write the bytes
   back to the interface.

That's the whole thing. Production stacks do enormously more, but this
is the spine.

## The TAP device — how we plug into the kernel

A *TAP device* is the kernel's way of letting a userspace program
pretend to be a network card. When you create a TAP device, you get a
file descriptor and a virtual interface name (`tap0`). Bytes you read
from the fd are Ethernet frames the kernel routed to that interface;
bytes you write to the fd appear to the kernel as frames received on
that interface.

```
  ┌──────────────┐                    ┌──────────────────┐
  │ host kernel  │ ◄─── L2 frames ───►│  our process     │
  │   (ping,     │                    │  (tcp-from-      │
  │    nc)       │      via TAP       │   scratch)       │
  └──────────────┘                    └──────────────────┘
```

The host kernel doesn't know our process exists. From its perspective,
`tap0` is just a network interface, and there's "something" on the other
end of it answering ARP, ICMP, and TCP. That something is our 700 lines
of C++.

Creating a TAP device requires `CAP_NET_ADMIN`, which is why everything
runs under `sudo`. Once created, we configure it from the host side:

```sh
sudo ip addr add 10.0.0.1/24 dev tap0
sudo ip link set tap0 up
```

The host gets `10.0.0.1`; we claim `10.0.0.2` from inside the process.
The kernel's routing table now sends anything addressed to `10.0.0.2`
out via `tap0`, which means into our `read()` loop.

## Layer 2: Ethernet

The first 14 bytes of every TAP read are an Ethernet II header:

```
  ┌─────────────────────────┬─────────────────────────┬───────────┐
  │  Destination MAC (6B)   │     Source MAC (6B)     │EtherType  │
  └─────────────────────────┴─────────────────────────┴───────────┘
```

The EtherType tells us what's inside: 0x0800 (IPv4), 0x0806 (ARP),
0x86DD (IPv6). We handle the first two and drop the third.

**ARP** is the protocol that maps IP addresses to MAC addresses. When
the host kernel wants to send a packet to `10.0.0.2`, the first thing
it does is broadcast "who has 10.0.0.2? Tell 10.0.0.1." If we don't
answer, no packet ever reaches us — the kernel doesn't know where to
send it.

So our first job before doing anything TCP is to answer ARP. The reply
is small enough that we hand-roll it in `cmd/tcp-echo/main.cpp` rather
than spinning up a whole arp.cpp.

## Layer 3: IPv4

After the 14-byte Ethernet header comes a 20-byte IPv4 header:

```
  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
 +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 |Version|  IHL  |Type of Service|          Total Length         |
 +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 |         Identification        |Flags|      Fragment Offset    |
 +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 |  Time to Live |    Protocol   |         Header Checksum       |
 +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 |                       Source Address                          |
 +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 |                    Destination Address                        |
 +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

Key fields we use:

- **Protocol** tells us the L4 payload type: 1 (ICMP), 6 (TCP), 17 (UDP).
  We handle 1 and 6.
- **Total Length** is the IPv4 packet length including the header. We
  use it to slice off the L4 segment.
- **Header Checksum** covers only the header (not the payload). Our
  layer-by-layer split is convenient here.

We deliberately don't support **fragmentation** or **IP options**: we
drop packets with IHL != 5 or fragments. Modern paths-to-modern-paths
don't fragment in practice; if we ever needed it, the next 30 lines
of code would be reassembly.

## Layer 4: ICMP echo (ping)

Before TCP, the easiest L4 to implement is the one `ping` uses. An ICMP
echo message is 8 bytes of header plus arbitrary payload:

```
  ┌───────┬───────┬─────────────────────┐
  │ Type  │ Code  │     Checksum        │
  ├───────┴───────┼─────────────────────┤
  │  Identifier   │  Sequence Number    │
  ├───────────────┴─────────────────────┤
  │           Data (variable)           │
  └─────────────────────────────────────┘
```

To reply, you literally clone the bytes, change the Type from 8 (request)
to 0 (reply), zero the checksum field, and recompute the checksum over
the whole message. That's it. `src/icmp.cpp` does this in 12 lines.

Once that works, `ping 10.0.0.2` produces responses. The first time you
see it work it feels miraculous — and it should, because every byte you
just made flow through three protocol layers you wrote yourself.

## Layer 4: TCP

TCP is where it gets interesting. Headers:

```
  0                   1                   2                   3
  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
 +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 |          Source Port          |       Destination Port        |
 +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 |                        Sequence Number                        |
 +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 |                    Acknowledgment Number                      |
 +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 |  Data |           |U|A|P|R|S|F|                               |
 | Offset| Reserved  |R|C|S|S|Y|I|            Window             |
 |       |           |G|K|H|T|N|N|                               |
 +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 |           Checksum            |         Urgent Pointer        |
 +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

### The three-way handshake

A client wanting to talk to our server starts by sending a SYN. We
reply with SYN+ACK. They reply with ACK. Now we're ESTABLISHED.

```
  client                          server
    │                                │
    │─── SYN  seq=X  ───────────────►│
    │                                │
    │◄────── SYN+ACK seq=Y ack=X+1 ──│
    │                                │
    │─── ACK  seq=X+1  ack=Y+1 ─────►│
    │                                │
    │═══════ ESTABLISHED ════════════│
```

There are three numbers worth understanding here:

- **Initial sequence number (ISS)** — the starting `seq` each side
  picks. RFC 793 says clients should randomize it; we pick a constant
  (1000) for predictability in tests. Real stacks pick something
  derived from a per-connection secret (RFC 6528) to defend against
  off-path attackers guessing it.
- **SYN consumes one sequence number.** Even though SYN carries no
  data, the peer's ACK number after seeing your SYN is `your_seq + 1`,
  not `your_seq`. Same for FIN.
- **`snd_nxt` and `rcv_nxt`** are the two integer state variables that
  define "where we are" in each direction. `snd_nxt` is what we'll
  send next; `rcv_nxt` is what we expect to receive next.

### The TCP checksum and the pseudo-header

This is where everyone gets bit. The TCP checksum is not computed over
just the TCP header and payload. It's computed over a 12-byte
"pseudo-header" derived from the IPv4 header, followed by the TCP
segment:

```
 ┌─────────────────────────────────┐
 │           Source IP             │
 ├─────────────────────────────────┤
 │        Destination IP           │
 ├──────────┬──────────┬───────────┤
 │  Zero    │ Protocol │ TCP Len   │
 └──────────┴──────────┴───────────┘
 │          TCP Header             │
 │            ...                  │
 │          TCP Payload            │
 │            ...                  │
```

The pseudo-header is *not* transmitted. It exists only as input to the
checksum computation. Its purpose: to bind the TCP checksum to the IP
endpoints, so that a packet misrouted to the wrong destination IP
fails the checksum (rather than being silently accepted as garbage).

`tcp_checksum()` in `src/tcp.cpp` builds the pseudo-header explicitly
and runs the standard Internet 1's-complement checksum over
[pseudo-header || segment]. This is the same checksum function used by
IPv4 headers and by ICMP; only the input range changes.

### The state machine

Simplified for our subset (we're always the passive/server side):

```
                       passive open
                            │
                            ▼
                  ┌─────────────────┐
                  │     LISTEN      │
                  └────────┬────────┘
                           │ recv SYN
                           │ send SYN+ACK
                           ▼
                  ┌─────────────────┐
                  │  SYN_RECEIVED   │
                  └────────┬────────┘
                           │ recv ACK
                           ▼
                  ┌─────────────────┐
                  │   ESTABLISHED   │◄────── data flows
                  └────────┬────────┘
                           │ recv FIN
                           │ send ACK
                           ▼
                  ┌─────────────────┐
                  │   LAST_ACK      │
                  └────────┬────────┘
                           │ recv ACK
                           ▼
                  ┌─────────────────┐
                  │     CLOSED      │
                  └─────────────────┘
```

A real implementation has more states (FIN_WAIT_1, FIN_WAIT_2,
TIME_WAIT, CLOSE_WAIT, CLOSING) for active-close and simultaneous-close
cases. We don't initiate closes from the server side here, so we get
away with the simplified set.

## What we deliberately don't do

Listed so you don't go searching for them:

- **Retransmission.** When we send a segment, we don't track whether it
  was acknowledged. If it gets lost, the connection breaks. Real TCP
  retransmits after a timeout proportional to RTT.
- **Congestion control.** We don't slow down when the network is
  congested. Real TCP runs Reno / CUBIC / BBR.
- **Sliding window flow control.** We advertise a fixed window. Real
  TCP shrinks the window as the receiver buffers fill and grows it as
  the application drains them.
- **Sequence number wrap.** Our sequence numbers can wrap around past
  2^32. Real TCP uses serial-number arithmetic (RFC 1982) for
  comparisons.
- **MSS negotiation.** We use a fixed MSS implicitly via our buffer
  sizes. Real TCP exchanges MSS in the SYN options.

These are all interesting problems in their own right and are the next
several chapters of `Stevens TCP/IP Illustrated Vol. 1`.

## Where to go next

If you want to build on this:

- **Add UDP.** ~30 lines. The protocol is much simpler than TCP. A good
  warmup before tackling anything below.
- **Add retransmission with a timer.** This is the one that most
  expands your appreciation for what real TCP stacks do.
- **Read RFC 793 directly.** It's 85 pages of pseudocode and prose. It
  reads completely differently after you've implemented a subset.
- **Look at picotcp, lwIP, or smoltcp.** Small, real, embedded-grade
  TCP stacks. After this repo, the source is readable.
- **Look at Linux's net/ipv4/tcp_input.c.** *Now* the kernel
  implementation makes sense. The state machine is the same one we
  built; everything else is the operational stuff above that we
  skipped.

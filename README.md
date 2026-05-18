# tcp-from-scratch

A userspace TCP/IPv4 stack in **~1,200 lines of C++17**, plus a TAP-device
backend that plugs it into the Linux host kernel. Build it, run it, ping
it, `nc` to it. Watch your code answer real network traffic.

```
  ┌──────────────┐                      ┌──────────────────┐
  │ host kernel  │ ◄──── L2 frames ────►│  tcp-from-scratch│
  │   (ping,     │                      │                  │
  │    nc)       │       via TAP        │  Ethernet → IP   │
  │              │                      │   → TCP state    │
  └──────────────┘                      │     machine      │
                                        └──────────────────┘
```

The point isn't a production TCP stack — those exist
([smoltcp](https://github.com/smoltcp-rs/smoltcp),
[picotcp](https://github.com/tass-belgium/picotcp),
[lwIP](https://savannah.nongnu.org/projects/lwip/)). The point is the
walkthrough: every byte from L2 frame to TCP payload, in code small
enough to read in an afternoon. The narrative artifact is
[`docs/how-tcp-works.md`](docs/how-tcp-works.md).

## What works

| Layer | Implemented |
|---|---|
| Ethernet II | parse + build, broadcast + unicast |
| ARP | reply to "who has my IP?" queries |
| IPv4 (no options, no fragmentation) | parse + build + checksum |
| ICMP | answer Echo Request (`ping`) |
| TCP | three-way handshake, data echo, close |

State machine implemented: `LISTEN → SYN_RECEIVED → ESTABLISHED → LAST_ACK → CLOSED`.

What doesn't: retransmits, congestion control, real flow control,
sequence-wrap arithmetic, MSS negotiation, IPv6, UDP, multi-connection.
[`docs/how-tcp-works.md`](docs/how-tcp-works.md#what-we-deliberately-dont-do)
explains why each was scoped out.

## Build and test

Requires Linux, gcc 9+ or clang 10+, CMake 3.16+, `linux-libc-dev`.
GoogleTest is fetched automatically.

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
./build/tfs_tests                    # 17 unit tests
```

The tests cover RFC 1071 checksum vectors, parser round-trips, and the
full TCP state machine — no TAP device or `sudo` needed.

## Run it for real

The runtime needs a TAP device, which needs `CAP_NET_ADMIN`. The whole
thing runs in two terminals:

```sh
# Terminal 1:
sudo ./build/tcp-echo

# Terminal 2: bring the TAP up on the host side
sudo ip addr add 10.0.0.1/24 dev tap0
sudo ip link set tap0 up

# Now talk to your stack:
ping 10.0.0.2                        # ICMP path
echo hello | nc 10.0.0.2 7777        # TCP path; echoes back
```

`ping` should produce regular replies. `nc` should echo whatever you type
and then close cleanly.

## Annotated three-way handshake

The clearest way to see what the stack does is to read one handshake on
the wire. Capture with `sudo tcpdump -i tap0 -X -nn 'tcp'` while you run
`nc 10.0.0.2 7777` from the host.

**First packet: host → us, SYN.**

```
0000   52 54 00 12 34 56 02 00 00 00 00 01 08 00          ← Ethernet
                                              45 00       ← IPv4 starts
0010   00 3c 00 00 40 00 40 06 26 ba 0a 00 00 01
       0a 00 00 02                                        ← src=10.0.0.1, dst=10.0.0.2
0020   c3 50 1e 61 a4 e7 fb 5e 00 00 00 00                ← TCP starts
       a0 02 fa f0 fe 30 00 00                            ← flags=SYN(02), win=0xfaf0
       02 04 05 b4 04 02 08 0a ...                        ← TCP options (MSS, SACK, ts)
```

Reading what matters:
- **Ethertype `08 00`** — IPv4.
- **Protocol `06`** in the IPv4 header — TCP.
- **Flags byte `02`** in the TCP header — SYN only. No ACK yet.
- **Sequence number `a4 e7 fb 5e`** — the client's ISN (random per RFC 6528).

The stack receives this in `cmd/tcp-echo/main.cpp`, walks Ethernet →
IPv4 → TCP, and hands the TCP segment to `tcp_step()`. State goes from
LISTEN to SYN_RECEIVED. We pick our own ISN (1000 in our test build)
and emit:

**Second packet: us → host, SYN+ACK.**

```
0000   02 00 00 00 00 01 52 54 00 12 34 56 08 00          ← swapped MACs
       45 00 00 28 42 42 40 00 40 06 e4 ec
       0a 00 00 02 0a 00 00 01                            ← src=10.0.0.2, dst=10.0.0.1
       1e 61 c3 50 00 00 03 e8 a4 e7 fb 5f                ← seq=1000, ack=client_seq+1
       50 12 10 00 8f 32 00 00                            ← flags=SYN|ACK (0x12), win=4096
```

Note `ack = client_seq + 1` (the SYN consumes one sequence number, so we
acknowledge it by saying "next byte expected is at position seq+1").

**Third packet: host → us, ACK.**

```
       1e 61 c3 50 ... 50 10 ...                          ← flags=ACK only (0x10)
       ack = our_seq + 1                                  ← 1001
```

State transitions to ESTABLISHED. `nc` can now write bytes.

## Project layout

```
include/tfs/
  net.hpp           shared: byte order, checksum, IPv4Addr
  ethernet.hpp      L2 parse/build
  ipv4.hpp          L3 parse/build
  icmp.hpp          ICMP echo only
  tcp.hpp           TCP header + minimal state machine
  tap.hpp           Linux TAP device wrapper
src/                matching .cpp files
cmd/tcp-echo/       end-to-end demo binary
tests/              GoogleTest: checksum vectors, parsers, TCP handshake
docs/how-tcp-works.md   ~15-minute read; the takeaway artifact
```

## Why this exists

Every networking developer eventually has to debug TCP behavior they
don't fully understand. The kernel's TCP implementation is many tens of
thousands of lines; reading it cold is hard. Reading it after you've
written the simplest possible version yourself is achievable.

This repo is that simplest possible version. The protocol parts are
~600 lines of clean C++; the rest is checksum machinery, the TAP I/O
wrapper, and tests.

## Roadmap

- [x] Ethernet II frame parse/build
- [x] ARP reply
- [x] IPv4 header parse/build, checksum
- [x] ICMP Echo Request/Reply
- [x] TCP header parse/build with pseudo-header checksum
- [x] TCP state machine: LISTEN → SYN_RECEIVED → ESTABLISHED → LAST_ACK
- [x] Echo server (data flows back to the sender)
- [x] TAP device wrapper
- [x] 17 unit tests (RFC 1071 checksum + parsers + state machine)
- [x] CI matrix (gcc + clang × Debug + Release)
- [x] ASAN + UBSAN build
- [ ] UDP
- [ ] Retransmission with RTO timer
- [ ] Multiple simultaneous connections (connection table keyed by 4-tuple)
- [ ] Sliding window flow control
- [ ] An end-to-end test that spins up the TAP, runs `nc`, asserts output

## License

MIT.

## Further reading

- *TCP/IP Illustrated, Volume 1: The Protocols* (W. Richard Stevens).
- RFC 793 (TCP), RFC 791 (IPv4), RFC 1071 (Internet checksum).
- [smoltcp](https://github.com/smoltcp-rs/smoltcp) — small embedded TCP
  stack in Rust; readable.
- [Beej's networking guide](https://beej.us/guide/bgnet/) — for the
  socket-API side rather than the protocol side.

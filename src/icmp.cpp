#include "tfs/icmp.hpp"
#include "tfs/net.hpp"

namespace tfs {

bool make_echo_reply_in_place(uint8_t* buf, std::size_t len) noexcept {
    if (len < ICMP_HEADER_LEN) return false;
    if (buf[0] != static_cast<uint8_t>(IcmpType::EchoRequest)) return false;
    if (buf[1] != 0) return false;  // code must be 0 for echo request

    // Toggle Echo Request (8) -> Echo Reply (0). Code stays 0.
    buf[0] = static_cast<uint8_t>(IcmpType::EchoReply);

    // Identifier, sequence, payload all stay the same. Zero out and
    // recompute the checksum.
    buf[2] = 0;
    buf[3] = 0;
    uint16_t cs = inet_checksum(buf, len);
    write_be16(buf + 2, cs);
    return true;
}

}  // namespace tfs

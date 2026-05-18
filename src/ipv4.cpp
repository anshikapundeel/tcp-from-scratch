#include "tfs/ipv4.hpp"

#include <cstring>

namespace tfs {

std::optional<IPv4Header>
parse_ipv4(const uint8_t* buf, std::size_t len) noexcept {
    if (len < IPV4_HEADER_LEN) return std::nullopt;

    IPv4Header h{};
    h.version_ihl    = buf[0];
    h.tos            = buf[1];
    h.total_length   = read_be16(buf + 2);
    h.identification = read_be16(buf + 4);
    h.flags_fragment = read_be16(buf + 6);
    h.ttl            = buf[8];
    h.protocol       = static_cast<IPProto>(buf[9]);
    h.checksum       = read_be16(buf + 10);
    h.src            = IPv4Addr{read_be32(buf + 12)};
    h.dst            = IPv4Addr{read_be32(buf + 16)};

    // Sanity: only IPv4, only IHL == 5 (no options). Drop everything else.
    if ((h.version_ihl >> 4) != 4) return std::nullopt;
    if ((h.version_ihl & 0xF) != 5) return std::nullopt;

    return h;
}

bool
write_ipv4(uint8_t* buf, std::size_t cap, const IPv4Header& h) noexcept {
    if (cap < IPV4_HEADER_LEN) return false;
    buf[0] = h.version_ihl;
    buf[1] = h.tos;
    write_be16(buf + 2, h.total_length);
    write_be16(buf + 4, h.identification);
    write_be16(buf + 6, h.flags_fragment);
    buf[8] = h.ttl;
    buf[9] = static_cast<uint8_t>(h.protocol);
    write_be16(buf + 10, h.checksum);
    write_be32(buf + 12, h.src.value);
    write_be32(buf + 16, h.dst.value);
    return true;
}

bool
write_ipv4_with_checksum(uint8_t* buf, std::size_t cap, IPv4Header& h) noexcept {
    if (cap < IPV4_HEADER_LEN) return false;
    h.checksum = 0;
    if (!write_ipv4(buf, cap, h)) return false;
    uint16_t cs = inet_checksum(buf, IPV4_HEADER_LEN);
    h.checksum = cs;
    write_be16(buf + 10, cs);
    return true;
}

}  // namespace tfs

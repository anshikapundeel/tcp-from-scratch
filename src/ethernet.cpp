#include "tfs/ethernet.hpp"
#include "tfs/net.hpp"

#include <cstdio>
#include <cstring>

namespace tfs {

std::optional<EthernetHeader>
parse_ethernet(const uint8_t* buf, std::size_t len) noexcept {
    if (len < ETHERNET_HEADER_LEN) return std::nullopt;
    EthernetHeader h{};
    std::memcpy(h.dst.data(), buf,     6);
    std::memcpy(h.src.data(), buf + 6, 6);
    h.ethertype = static_cast<EtherType>(read_be16(buf + 12));
    return h;
}

bool
write_ethernet(uint8_t* buf, std::size_t cap, const EthernetHeader& h) noexcept {
    if (cap < ETHERNET_HEADER_LEN) return false;
    std::memcpy(buf,     h.dst.data(), 6);
    std::memcpy(buf + 6, h.src.data(), 6);
    write_be16(buf + 12, static_cast<uint16_t>(h.ethertype));
    return true;
}

std::string mac_to_string(const MacAddr& m) {
    char buf[18];
    std::snprintf(buf, sizeof(buf), "%02x:%02x:%02x:%02x:%02x:%02x",
                  m[0], m[1], m[2], m[3], m[4], m[5]);
    return buf;
}

}  // namespace tfs

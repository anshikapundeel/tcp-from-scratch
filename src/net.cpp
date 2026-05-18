#include "tfs/net.hpp"

#include <cstdio>
#include <stdexcept>
#include <string>

namespace tfs {

IPv4Addr IPv4Addr::from_dotted(const char* s) {
    unsigned a, b, c, d;
    char extra;
    if (std::sscanf(s, "%u.%u.%u.%u%c", &a, &b, &c, &d, &extra) != 4) {
        throw std::invalid_argument(std::string("bad IPv4: ") + s);
    }
    if (a > 255 || b > 255 || c > 255 || d > 255) {
        throw std::invalid_argument(std::string("bad IPv4: ") + s);
    }
    return IPv4Addr{(a << 24) | (b << 16) | (c << 8) | d};
}

}  // namespace tfs

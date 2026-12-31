#pragma once

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#endif

namespace osf {

#if defined(_WIN32)
using osf_socklen_t = int;
#else
using osf_socklen_t = socklen_t;
#endif

struct UdpEndpoint {
    sockaddr_storage storage{};
    osf_socklen_t len = 0;

    bool is_valid() const {
        return (storage.ss_family == AF_INET && len >= static_cast<osf_socklen_t>(sizeof(sockaddr_in))) ||
               (storage.ss_family == AF_INET6 && len >= static_cast<osf_socklen_t>(sizeof(sockaddr_in6)));
    }

    bool is_v4() const {
        return storage.ss_family == AF_INET && len >= static_cast<osf_socklen_t>(sizeof(sockaddr_in));
    }

    bool is_v6() const {
        return storage.ss_family == AF_INET6 && len >= static_cast<osf_socklen_t>(sizeof(sockaddr_in6));
    }

    const sockaddr* as_sockaddr() const {
        return reinterpret_cast<const sockaddr*>(&storage);
    }

    const sockaddr_in* as_v4() const {
        return reinterpret_cast<const sockaddr_in*>(&storage);
    }

    const sockaddr_in6* as_v6() const {
        return reinterpret_cast<const sockaddr_in6*>(&storage);
    }

    uint16_t port() const {
        if (is_v4()) return ntohs(as_v4()->sin_port);
        if (is_v6()) return ntohs(as_v6()->sin6_port);
        return 0;
    }

    bool equals(const UdpEndpoint& o) const {
        if (is_v4() && o.is_v4()) {
            return as_v4()->sin_port == o.as_v4()->sin_port &&
                   as_v4()->sin_addr.s_addr == o.as_v4()->sin_addr.s_addr;
        }
        if (is_v6() && o.is_v6()) {
            return as_v6()->sin6_port == o.as_v6()->sin6_port &&
                   std::memcmp(&as_v6()->sin6_addr, &o.as_v6()->sin6_addr, sizeof(in6_addr)) == 0;
        }
        return false;
    }

    std::string format() const {
        if (is_v4()) {
            char ip[INET_ADDRSTRLEN] = {};
            if (!inet_ntop(AF_INET, &as_v4()->sin_addr, ip, sizeof(ip))) return {};
            return std::string(ip) + ":" + std::to_string(port());
        }
        if (is_v6()) {
            char ip[INET6_ADDRSTRLEN] = {};
            if (!inet_ntop(AF_INET6, &as_v6()->sin6_addr, ip, sizeof(ip))) return {};
            return "[" + std::string(ip) + "]:" + std::to_string(port());
        }
        return {};
    }

    static UdpEndpoint from_v4(const sockaddr_in& a) {
        UdpEndpoint ep;
        std::memset(&ep.storage, 0, sizeof(ep.storage));
        std::memcpy(&ep.storage, &a, sizeof(sockaddr_in));
        ep.len = static_cast<osf_socklen_t>(sizeof(sockaddr_in));
        return ep;
    }

    static UdpEndpoint from_v6(const sockaddr_in6& a) {
        UdpEndpoint ep;
        std::memset(&ep.storage, 0, sizeof(ep.storage));
        std::memcpy(&ep.storage, &a, sizeof(sockaddr_in6));
        ep.len = static_cast<osf_socklen_t>(sizeof(sockaddr_in6));
        return ep;
    }

    static bool from_sockaddr(const sockaddr_storage& ss, osf_socklen_t ss_len, UdpEndpoint& out) {
        if (ss.ss_family == AF_INET && ss_len >= static_cast<osf_socklen_t>(sizeof(sockaddr_in))) {
            out = from_v4(*reinterpret_cast<const sockaddr_in*>(&ss));
            return true;
        }
        if (ss.ss_family == AF_INET6 && ss_len >= static_cast<osf_socklen_t>(sizeof(sockaddr_in6))) {
            out = from_v6(*reinterpret_cast<const sockaddr_in6*>(&ss));
            return true;
        }
        return false;
    }
};

inline bool parse_strict_port(const std::string& s, uint16_t& out_port) {
    if (s.empty() || s.size() > 5) return false;
    uint32_t val = 0;
    for (unsigned char c : s) {
        if (c < '0' || c > '9') return false;
        val = val * 10u + static_cast<uint32_t>(c - '0');
    }
    if (val == 0 || val > 65535) return false;
    out_port = static_cast<uint16_t>(val);
    return true;
}

inline bool parse_ip_port(const std::string& s, UdpEndpoint& out) {
    if (s.empty()) return false;
    uint16_t port = 0;
    if (s[0] == '[') {
        size_t rb = s.find(']');
        if (rb == std::string::npos || rb + 2 >= s.size() || s[rb + 1] != ':') return false;
        std::string ip = s.substr(1, rb - 1);
        if (!parse_strict_port(s.substr(rb + 2), port)) return false;
        sockaddr_in6 sa{};
        sa.sin6_family = AF_INET6;
        sa.sin6_port = htons(port);
        if (inet_pton(AF_INET6, ip.c_str(), &sa.sin6_addr) != 1) return false;
        out = UdpEndpoint::from_v6(sa);
        return true;
    }
    size_t colon = s.rfind(':');
    if (colon == std::string::npos || s.find(':') != colon) return false;
    std::string ip = s.substr(0, colon);
    if (!parse_strict_port(s.substr(colon + 1), port)) return false;
    sockaddr_in sa{};
    sa.sin_family = AF_INET;
    sa.sin_port = htons(port);
    if (inet_pton(AF_INET, ip.c_str(), &sa.sin_addr) != 1) return false;
    out = UdpEndpoint::from_v4(sa);
    return true;
}

inline bool is_global_unicast_ipv6_addr(const in6_addr& a) {
    const auto* b = reinterpret_cast<const uint8_t*>(&a);
    return (b[0] & 0xE0) == 0x20;
}

inline bool is_valid_ipv6_p2p_addr(const in6_addr& a) {
    const auto* b = reinterpret_cast<const uint8_t*>(&a);
    // Allow strictly Global Unicast (2000::/3) or Unique Local (fc00::/7).
    // Automatically excludes ::, ::1, ::/96, ::ffff:0:0/96, 64:ff9b::/96,
    // 64:ff9b:1::/48, 0100::/64, fe80::/10, and ff00::/8.
    const bool is_global = (b[0] & 0xE0) == 0x20;
    const bool is_ula = (b[0] & 0xFE) == 0xFC;
    if (!is_global && !is_ula) return false;
    // Reject 6to4 (2002::/16)
    if (b[0] == 0x20 && b[1] == 0x02) return false;
    if (b[0] == 0x20 && b[1] == 0x01) {
        // Reject Teredo (2001:0000::/32)
        if (b[2] == 0x00 && b[3] == 0x00) return false;
        // Reject Documentation (2001:0db8::/32)
        if (b[2] == 0x0D && b[3] == 0xB8) return false;
        // Reject Benchmarking (2001:0002:0000::/48)
        if (b[2] == 0x00 && b[3] == 0x02 && b[4] == 0x00 && b[5] == 0x00) return false;
    }
    return true;
}

inline bool is_valid_peer_candidate_ep(const UdpEndpoint& ep) {
    if (!ep.is_valid() || ep.port() == 0) return false;
    if (ep.is_v4()) {
        uint32_t ip = ntohl(ep.as_v4()->sin_addr.s_addr);
        uint8_t a = static_cast<uint8_t>((ip >> 24) & 0xFF);
        uint8_t b = static_cast<uint8_t>((ip >> 16) & 0xFF);
        if (a == 0 || a == 127 || a >= 224) return false;
        if (a == 169 && b == 254) return false;
        return true;
    }
    return is_valid_ipv6_p2p_addr(ep.as_v6()->sin6_addr);
}

inline bool decode_stun_attr_addr(
    const uint8_t* val,
    size_t alen,
    const uint8_t* xor_tx_id,
    UdpEndpoint& out
) {
    if (alen < 4) return false;
    uint8_t family = val[1];
    uint16_t raw_port = static_cast<uint16_t>((val[2] << 8) | val[3]);
    uint16_t port = xor_tx_id ? static_cast<uint16_t>(raw_port ^ 0x2112) : raw_port;
    if (port == 0) return false;

    if (family == 0x01 && alen >= 8) {
        uint8_t ip[4] = {val[4], val[5], val[6], val[7]};
        if (xor_tx_id) {
            ip[0] ^= 0x21;
            ip[1] ^= 0x12;
            ip[2] ^= 0xA4;
            ip[3] ^= 0x42;
        }
        sockaddr_in sa{};
        sa.sin_family = AF_INET;
        std::memcpy(&sa.sin_addr.s_addr, ip, 4);
        sa.sin_port = htons(port);
        out = UdpEndpoint::from_v4(sa);
        return true;
    }
    if (family == 0x02 && alen >= 20) {
        uint8_t ip[16];
        std::memcpy(ip, val + 4, 16);
        if (xor_tx_id) {
            static const uint8_t kCookie[4] = {0x21, 0x12, 0xA4, 0x42};
            for (int i = 0; i < 4; ++i) ip[i] ^= kCookie[i];
            for (int i = 0; i < 12; ++i) ip[4 + i] ^= xor_tx_id[i];
        }
        sockaddr_in6 sa{};
        sa.sin6_family = AF_INET6;
        std::memcpy(&sa.sin6_addr, ip, 16);
        sa.sin6_port = htons(port);
        out = UdpEndpoint::from_v6(sa);
        return true;
    }
    return false;
}

/// Parses an RFC 5389 STUN Binding Response supporting XOR-MAPPED-ADDRESS (0x0020)
/// and fallback MAPPED-ADDRESS (0x0001) for both IPv4 (0x01) and IPv6 (0x02).
inline bool parse_stun_mapped_addr(
    const uint8_t* data,
    size_t len,
    const uint8_t tx_id[12],
    UdpEndpoint& out
) {
    if (len < 20 || data[0] != 0x01 || data[1] != 0x01) return false;
    if (data[4] != 0x21 || data[5] != 0x12 || data[6] != 0xA4 || data[7] != 0x42) return false;
    if (std::memcmp(data + 8, tx_id, 12) != 0) return false;
    const uint16_t msg_len = static_cast<uint16_t>((data[2] << 8) | data[3]);
    if (20 + static_cast<size_t>(msg_len) > len) return false;

    const size_t end = 20 + static_cast<size_t>(msg_len);
    size_t pos = 20;
    bool have_fallback = false;
    UdpEndpoint fallback{};
    while (pos + 4 <= end) {
        uint16_t atype = static_cast<uint16_t>((data[pos] << 8) | data[pos + 1]);
        uint16_t alen = static_cast<uint16_t>((data[pos + 2] << 8) | data[pos + 3]);
        pos += 4;
        if (pos + alen > end) return false;
        if (atype == 0x0020) {
            if (decode_stun_attr_addr(data + pos, alen, tx_id, out)) return true;
        } else if (atype == 0x0001) {
            if (decode_stun_attr_addr(data + pos, alen, nullptr, fallback)) {
                have_fallback = true;
            }
        }
        pos += (alen + 3) & ~size_t(3);
    }
    if (have_fallback) {
        out = fallback;
        return true;
    }
    return false;
}

} // namespace osf

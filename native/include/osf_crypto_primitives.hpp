#pragma once

// Portable cryptographic primitives & security helpers for OpenSpaceFix's C++17 WAN bridge.
// Uses mbedTLS (SHA-256, SHA-512, HKDF, HMAC, ChaCha20-Poly1305, ECDH) and self-contained
// strict RFC 8032 Ed25519 + RFC 9106 Argon2id (p=1, m=19456 KiB, t=2, v=0x13) so both
// x64 and Win32 builds interoperate 1:1 with Rust (`ed25519-dalek` + `argon2`).

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#if defined(OSF_HAS_MBEDTLS)
  #include <mbedtls/chachapoly.h>
  #include <mbedtls/ctr_drbg.h>
  #include <mbedtls/ecdh.h>
  #include <mbedtls/ecp.h>
  #include <mbedtls/hkdf.h>
  #include <mbedtls/md.h>
  #include <mbedtls/platform_util.h>
  #include <mbedtls/sha256.h>
  #include <mbedtls/sha512.h>
#endif

namespace osf_crypto {

inline std::string trim_ascii(const std::string& s) {
    size_t a = 0;
    while (a < s.size() && std::isspace(static_cast<unsigned char>(s[a]))) ++a;
    size_t b = s.size();
    while (b > a && std::isspace(static_cast<unsigned char>(s[b - 1]))) --b;
    return s.substr(a, b - a);
}

inline std::string to_lower_ascii(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

inline std::string to_upper_ascii(std::string s) {
    for (char& c : s) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    return s;
}

inline std::string hex_enc(const uint8_t* data, size_t len) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.resize(len * 2);
    for (size_t i = 0; i < len; ++i) {
        out[i * 2] = kHex[(data[i] >> 4) & 0x0F];
        out[i * 2 + 1] = kHex[data[i] & 0x0F];
    }
    return out;
}

inline int hex_nib(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

inline bool hex_dec(const std::string& hex, std::vector<uint8_t>& out) {
    if (hex.size() % 2 != 0) return false;
    out.clear();
    out.reserve(hex.size() / 2);
    for (size_t i = 0; i < hex.size(); i += 2) {
        int hi = hex_nib(hex[i]);
        int lo = hex_nib(hex[i + 1]);
        if (hi < 0 || lo < 0) return false;
        out.push_back(static_cast<uint8_t>((hi << 4) | lo));
    }
    return true;
}

inline bool parse_hex_fixed(const std::string& raw, uint8_t* out, size_t expected_len) {
    std::string clean = trim_ascii(raw);
    if (clean.size() > 5 &&
        (clean.compare(0, 5, "osf1:") == 0 || clean.compare(0, 5, "OSF1:") == 0)) {
        clean = trim_ascii(clean.substr(5));
    } else if (clean.size() > 7 && clean.compare(0, 7, "sha256:") == 0) {
        clean = trim_ascii(clean.substr(7));
    }
    std::vector<uint8_t> bytes;
    if (!hex_dec(clean, bytes) || bytes.size() != expected_len) return false;
    std::memcpy(out, bytes.data(), expected_len);
    return true;
}

inline bool ct_eq(const uint8_t* a, const uint8_t* b, size_t len) {
    volatile uint8_t d = 0;
    for (size_t i = 0; i < len; ++i) {
        d = static_cast<uint8_t>(d | static_cast<uint8_t>(a[i] ^ b[i]));
    }
    return d == 0;
}

inline uint32_t load_le32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

inline void store_le32(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v & 0xFF);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFF);
    p[2] = static_cast<uint8_t>((v >> 16) & 0xFF);
    p[3] = static_cast<uint8_t>((v >> 24) & 0xFF);
}

inline uint64_t load_le64(const uint8_t* p) {
    return static_cast<uint64_t>(load_le32(p)) |
           (static_cast<uint64_t>(load_le32(p + 4)) << 32);
}

inline void store_le64(uint8_t* p, uint64_t v) {
    store_le32(p, static_cast<uint32_t>(v & 0xFFFFFFFFULL));
    store_le32(p + 4, static_cast<uint32_t>(v >> 32));
}

inline uint64_t rotr64(uint64_t x, unsigned n) {
    return (x >> n) | (x << (64 - n));
}

// ============================================================================
// Endpoint TLS / Loopback Policy (mirrors crates/osf-core/src/mqtt_crypto.rs)
// ============================================================================

struct EndpointInfo {
    std::string host;
    std::string port = "8883";
    bool use_tls = true;
    bool has_pin = false;
    bool allow_insecure = false;
    std::array<uint8_t, 32> pin_sha256{};
};

inline bool is_ipv4_loopback_str(const std::string& host) {
    int parts[4] = {};
    int idx = 0;
    size_t start = 0;
    if (host.empty()) return false;
    while (idx < 4) {
        size_t dot = host.find('.', start);
        std::string seg = (dot == std::string::npos) ? host.substr(start) : host.substr(start, dot - start);
        if (seg.empty() || seg.size() > 3) return false;
        int val = 0;
        for (char c : seg) {
            if (c < '0' || c > '9') return false;
            val = val * 10 + (c - '0');
        }
        if (val > 255) return false;
        parts[idx++] = val;
        if (dot == std::string::npos) break;
        start = dot + 1;
    }
    if (idx != 4 || host.find('.', start) != std::string::npos) {
        // Check exact 3 dots
        int dots = 0;
        for (char c : host) if (c == '.') ++dots;
        if (dots != 3) return false;
    }
    return parts[0] == 127;
}

inline bool is_loopback_host_cpp(const std::string& raw_host) {
    std::string h = to_lower_ascii(trim_ascii(raw_host));
    if (!h.empty() && h.back() == '.') h.pop_back();
    if (h == "localhost" || h == "::1" || h == "0:0:0:0:0:0:0:1") return true;
    if (h.rfind("::ffff:", 0) == 0) {
        return is_ipv4_loopback_str(h.substr(7));
    }
    return is_ipv4_loopback_str(h);
}

inline bool parse_endpoint_checked_cpp(const std::string& raw,
                                       const std::string& default_port,
                                       bool is_relay_signaling,
                                       bool default_tls_non_relay,
                                       bool allow_insecure_opt_in,
                                       EndpointInfo& out,
                                       std::string& out_err) {
    out = EndpointInfo{};
    out_err.clear();
    std::string s = trim_ascii(raw);
    if (s.empty()) {
        out_err = "empty endpoint";
        return false;
    }

    bool has_scheme = false;
    out.use_tls = default_tls_non_relay;
    size_t scheme_sep = s.find("://");
    if (scheme_sep != std::string::npos) {
        has_scheme = true;
        std::string scheme = to_lower_ascii(s.substr(0, scheme_sep));
        s = s.substr(scheme_sep + 3);
        if (scheme == "tls" || scheme == "mqtts" || scheme == "ssl" || scheme == "tcps" ||
            scheme == "wss" || scheme == "https") {
            out.use_tls = true;
        } else if (scheme == "tcp" || scheme == "mqtt" || scheme == "ws" || scheme == "http") {
            out.use_tls = false;
        } else {
            out_err = "unsupported endpoint scheme '" + scheme + "'";
            return false;
        }
    }

    std::string query;
    size_t qpos = s.find('?');
    if (qpos != std::string::npos) {
        query = s.substr(qpos + 1);
        s = s.substr(0, qpos);
    }
    size_t slash = s.find('/');
    if (slash != std::string::npos) s = s.substr(0, slash);
    s = trim_ascii(s);
    if (s.empty()) {
        out_err = "missing host in endpoint";
        return false;
    }

    if (s.front() == '[') {
        size_t close = s.find(']');
        if (close == std::string::npos) {
            out_err = "unterminated IPv6 host";
            return false;
        }
        out.host = s.substr(1, close - 1);
        std::string tail = s.substr(close + 1);
        out.port = (!tail.empty() && tail.front() == ':') ? tail.substr(1) : default_port;
    } else {
        size_t colon = s.rfind(':');
        if (colon != std::string::npos) {
            out.host = s.substr(0, colon);
            out.port = s.substr(colon + 1);
        } else {
            out.host = s;
            out.port = default_port;
        }
    }
    if (out.host.empty() || out.port.empty()) {
        out_err = "empty host or port";
        return false;
    }

    // Bare non-loopback osf-relay endpoints default to TLS; bare loopback stays plaintext TCP.
    if (is_relay_signaling && !has_scheme) {
        out.use_tls = !is_loopback_host_cpp(out.host);
    }

    bool query_insecure = false;
    if (!query.empty()) {
        size_t start = 0;
        while (start <= query.size()) {
            size_t amp = query.find('&', start);
            std::string part = (amp == std::string::npos)
                               ? query.substr(start)
                               : query.substr(start, amp - start);
            size_t eq = part.find('=');
            if (eq != std::string::npos) {
                std::string k = to_lower_ascii(trim_ascii(part.substr(0, eq)));
                std::string v = trim_ascii(part.substr(eq + 1));
                if (k == "pin") {
                    if (!parse_hex_fixed(v, out.pin_sha256.data(), 32)) {
                        out_err = "invalid TLS pin hex";
                        return false;
                    }
                    out.has_pin = true;
                } else if (k == "insecure") {
                    std::string vlow = to_lower_ascii(v);
                    if (vlow == "1" || vlow == "true" || vlow == "yes") {
                        query_insecure = true;
                    }
                }
            }
            if (amp == std::string::npos) break;
            start = amp + 1;
        }
    }

    out.allow_insecure = query_insecure || allow_insecure_opt_in;
    if (out.has_pin && !out.use_tls) {
        out_err = "certificate pinning (?pin=) requires a TLS scheme (tls:// or mqtts://)";
        return false;
    }
    if (!out.use_tls && !is_loopback_host_cpp(out.host) && !out.allow_insecure) {
        out_err = "plaintext signaling to non-loopback host '" + out.host +
                  "' is blocked; use tls:// / mqtts:// or append ?insecure=1";
        return false;
    }
    return true;
}

#if defined(OSF_HAS_MBEDTLS)

// ============================================================================
// Portable Blake2b & RFC 9106 Argon2id (v=0x13, m=19456 KiB, t=2, p=1)
// ============================================================================

namespace detail {

struct Blake2bCtx {
    uint64_t h[8];
    uint64_t t[2];
    uint64_t f[2];
    uint8_t buf[128];
    size_t buflen;
    size_t outlen;
};

inline void blake2b_compress(Blake2bCtx& S, bool last) {
    static constexpr uint8_t kSigma[12][16] = {
        {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
        {14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3},
        {11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4},
        {7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8},
        {9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13},
        {2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9},
        {12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11},
        {13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10},
        {6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5},
        {10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0},
        {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
        {14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3},
    };
    static constexpr uint64_t kIV[8] = {
        0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL,
        0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL,
        0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL,
        0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL,
    };
    uint64_t m[16];
    uint64_t v[16];
    for (int i = 0; i < 16; ++i) m[i] = load_le64(S.buf + i * 8);
    for (int i = 0; i < 8; ++i) { v[i] = S.h[i]; v[i + 8] = kIV[i]; }
    v[12] ^= S.t[0];
    v[13] ^= S.t[1];
    if (last) v[14] = ~v[14];

    auto G = [&](int r, int i, uint64_t& a, uint64_t& b, uint64_t& c, uint64_t& d) {
        a = a + b + m[kSigma[r][2 * i + 0]];
        d = rotr64(d ^ a, 32);
        c = c + d;
        b = rotr64(b ^ c, 24);
        a = a + b + m[kSigma[r][2 * i + 1]];
        d = rotr64(d ^ a, 16);
        c = c + d;
        b = rotr64(b ^ c, 63);
    };

    for (int r = 0; r < 12; ++r) {
        G(r, 0, v[0], v[4], v[8], v[12]);
        G(r, 1, v[1], v[5], v[9], v[13]);
        G(r, 2, v[2], v[6], v[10], v[14]);
        G(r, 3, v[3], v[7], v[11], v[15]);
        G(r, 4, v[0], v[5], v[10], v[15]);
        G(r, 5, v[1], v[6], v[11], v[12]);
        G(r, 6, v[2], v[7], v[8], v[13]);
        G(r, 7, v[3], v[4], v[9], v[14]);
    }
    for (int i = 0; i < 8; ++i) S.h[i] ^= v[i] ^ v[i + 8];
}

inline void blake2b_init(Blake2bCtx& S, size_t outlen) {
    static constexpr uint64_t kIV[8] = {
        0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL,
        0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL,
        0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL,
        0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL,
    };
    std::memset(&S, 0, sizeof(S));
    for (int i = 0; i < 8; ++i) S.h[i] = kIV[i];
    S.h[0] ^= 0x01010000ULL ^ static_cast<uint64_t>(outlen);
    S.outlen = outlen;
}

inline void blake2b_update(Blake2bCtx& S, const uint8_t* in, size_t inlen) {
    while (inlen > 0) {
        if (S.buflen == 128) {
            S.t[0] += 128;
            if (S.t[0] < 128) S.t[1]++;
            blake2b_compress(S, false);
            S.buflen = 0;
        }
        size_t take = (std::min)(size_t(128) - S.buflen, inlen);
        std::memcpy(S.buf + S.buflen, in, take);
        S.buflen += take;
        in += take;
        inlen -= take;
    }
}

inline void blake2b_final(Blake2bCtx& S, uint8_t* out) {
    S.t[0] += S.buflen;
    if (S.t[0] < S.buflen) S.t[1]++;
    if (S.buflen < 128) std::memset(S.buf + S.buflen, 0, 128 - S.buflen);
    blake2b_compress(S, true);
    uint8_t digest[64];
    for (int i = 0; i < 8; ++i) store_le64(digest + i * 8, S.h[i]);
    std::memcpy(out, digest, S.outlen);
    mbedtls_platform_zeroize(digest, sizeof(digest));
}

inline void blake2b_long(uint8_t* out, size_t outlen, const uint8_t* in, size_t inlen) {
    uint8_t len_le[4];
    store_le32(len_le, static_cast<uint32_t>(outlen));
    if (outlen <= 64) {
        Blake2bCtx ctx;
        blake2b_init(ctx, outlen);
        blake2b_update(ctx, len_le, 4);
        blake2b_update(ctx, in, inlen);
        blake2b_final(ctx, out);
        return;
    }
    uint8_t v[64];
    Blake2bCtx ctx;
    blake2b_init(ctx, 64);
    blake2b_update(ctx, len_le, 4);
    blake2b_update(ctx, in, inlen);
    blake2b_final(ctx, v);
    std::memcpy(out, v, 32);
    out += 32;
    size_t rem = outlen - 32;
    while (rem > 64) {
        blake2b_init(ctx, 64);
        blake2b_update(ctx, v, 64);
        blake2b_final(ctx, v);
        std::memcpy(out, v, 32);
        out += 32;
        rem -= 32;
    }
    blake2b_init(ctx, rem);
    blake2b_update(ctx, v, 64);
    blake2b_final(ctx, out);
    mbedtls_platform_zeroize(v, sizeof(v));
}

struct ArgonBlock {
    uint64_t v[128];
};

inline uint64_t fBlaMka(uint64_t x, uint64_t y) {
    uint64_t m = 0xFFFFFFFFULL;
    uint64_t xy = (x & m) * (y & m);
    return x + y + 2ULL * xy;
}

inline void argon_G(uint64_t& a, uint64_t& b, uint64_t& c, uint64_t& d) {
    a = fBlaMka(a, b);
    d = rotr64(d ^ a, 32);
    c = fBlaMka(c, d);
    b = rotr64(b ^ c, 24);
    a = fBlaMka(a, b);
    d = rotr64(d ^ a, 16);
    c = fBlaMka(c, d);
    b = rotr64(b ^ c, 63);
}

inline void argon_P(uint64_t& s0, uint64_t& s1, uint64_t& s2, uint64_t& s3,
                    uint64_t& s4, uint64_t& s5, uint64_t& s6, uint64_t& s7,
                    uint64_t& s8, uint64_t& s9, uint64_t& s10, uint64_t& s11,
                    uint64_t& s12, uint64_t& s13, uint64_t& s14, uint64_t& s15) {
    argon_G(s0, s4, s8, s12);
    argon_G(s1, s5, s9, s13);
    argon_G(s2, s6, s10, s14);
    argon_G(s3, s7, s11, s15);
    argon_G(s0, s5, s10, s15);
    argon_G(s1, s6, s11, s12);
    argon_G(s2, s7, s8, s13);
    argon_G(s3, s4, s9, s14);
}

inline void argon_compress(const ArgonBlock& prev, const ArgonBlock& ref,
                           ArgonBlock& out, bool xor_with_old) {
    ArgonBlock R, Q;
    for (int i = 0; i < 128; ++i) {
        R.v[i] = prev.v[i] ^ ref.v[i];
        Q.v[i] = R.v[i];
    }
    // Rows
    for (int i = 0; i < 8; ++i) {
        int b = i * 16;
        argon_P(Q.v[b + 0], Q.v[b + 1], Q.v[b + 2], Q.v[b + 3],
                Q.v[b + 4], Q.v[b + 5], Q.v[b + 6], Q.v[b + 7],
                Q.v[b + 8], Q.v[b + 9], Q.v[b + 10], Q.v[b + 11],
                Q.v[b + 12], Q.v[b + 13], Q.v[b + 14], Q.v[b + 15]);
    }
    // Columns
    for (int i = 0; i < 8; ++i) {
        int c = i * 2;
        argon_P(Q.v[c + 0], Q.v[c + 1], Q.v[c + 16], Q.v[c + 17],
                Q.v[c + 32], Q.v[c + 33], Q.v[c + 48], Q.v[c + 49],
                Q.v[c + 64], Q.v[c + 65], Q.v[c + 80], Q.v[c + 81],
                Q.v[c + 96], Q.v[c + 97], Q.v[c + 112], Q.v[c + 113]);
    }
    for (int i = 0; i < 128; ++i) {
        uint64_t next = R.v[i] ^ Q.v[i];
        out.v[i] = xor_with_old ? (out.v[i] ^ next) : next;
    }
    mbedtls_platform_zeroize(&R, sizeof(R));
    mbedtls_platform_zeroize(&Q, sizeof(Q));
}

inline void load_block_from_bytes(ArgonBlock& blk, const uint8_t bytes[1024]) {
    for (int i = 0; i < 128; ++i) blk.v[i] = load_le64(bytes + i * 8);
}

inline void store_block_to_bytes(uint8_t bytes[1024], const ArgonBlock& blk) {
    for (int i = 0; i < 128; ++i) store_le64(bytes + i * 8, blk.v[i]);
}

inline uint32_t argon_index_alpha(uint32_t pass, uint32_t slice, uint32_t idx,
                                  uint32_t seg_len, uint32_t lane_len, uint32_t j1) {
    uint32_t ref_area_size = 0;
    if (pass == 0) {
        if (slice == 0) ref_area_size = idx - 1;
        else ref_area_size = slice * seg_len + idx - 1;
    } else {
        ref_area_size = lane_len - seg_len + idx - 1;
    }
    uint64_t rel = j1;
    rel = (rel * rel) >> 32;
    rel = ref_area_size - 1 - ((static_cast<uint64_t>(ref_area_size) * rel) >> 32);
    uint32_t start_pos = 0;
    if (pass != 0 && slice != 3) start_pos = (slice + 1) * seg_len;
    return static_cast<uint32_t>((start_pos + rel) % lane_len);
}

inline bool argon2id_p1_raw(const uint8_t* pwd, size_t pwd_len,
                            const uint8_t* salt, size_t salt_len,
                            uint32_t m_kib, uint32_t t_cost,
                            uint8_t* out, size_t out_len) {
    constexpr uint32_t kSyncPoints = 4;
    constexpr uint32_t kLanes = 1;
    constexpr uint32_t kVersion = 0x13;
    constexpr uint32_t kTypeArgon2id = 2;

    if (m_kib < 8 || t_cost == 0 || out_len == 0) return false;
    uint32_t mem_blocks = (m_kib / kSyncPoints) * kSyncPoints;
    uint32_t seg_len = mem_blocks / kSyncPoints;
    uint32_t lane_len = mem_blocks;

    auto u32_update = [](Blake2bCtx& c, uint32_t v) {
        uint8_t b[4];
        store_le32(b, v);
        blake2b_update(c, b, 4);
    };

    Blake2bCtx ctx;
    blake2b_init(ctx, 64);
    u32_update(ctx, kLanes);
    u32_update(ctx, static_cast<uint32_t>(out_len));
    u32_update(ctx, m_kib);
    u32_update(ctx, t_cost);
    u32_update(ctx, kVersion);
    u32_update(ctx, kTypeArgon2id);
    u32_update(ctx, static_cast<uint32_t>(pwd_len));
    if (pwd_len > 0) blake2b_update(ctx, pwd, pwd_len);
    u32_update(ctx, static_cast<uint32_t>(salt_len));
    if (salt_len > 0) blake2b_update(ctx, salt, salt_len);
    u32_update(ctx, 0); // secret len
    u32_update(ctx, 0); // ad len

    uint8_t h0[72] = {};
    blake2b_final(ctx, h0);

    std::vector<ArgonBlock> mem(lane_len);
    uint8_t blk_bytes[1024] = {};

    store_le32(h0 + 64, 0);
    store_le32(h0 + 68, 0);
    blake2b_long(blk_bytes, 1024, h0, 72);
    load_block_from_bytes(mem[0], blk_bytes);

    store_le32(h0 + 64, 1);
    store_le32(h0 + 68, 0);
    blake2b_long(blk_bytes, 1024, h0, 72);
    load_block_from_bytes(mem[1], blk_bytes);
    mbedtls_platform_zeroize(h0, sizeof(h0));

    ArgonBlock zero_blk{}, input_blk{}, addr_blk{};

    for (uint32_t pass = 0; pass < t_cost; ++pass) {
        for (uint32_t slice = 0; slice < kSyncPoints; ++slice) {
            bool data_independent = (pass == 0 && slice < 2);
            uint32_t start_idx = (pass == 0 && slice == 0) ? 2 : 0;

            if (data_independent) {
                std::memset(&input_blk, 0, sizeof(input_blk));
                input_blk.v[0] = pass;
                input_blk.v[1] = 0; // lane
                input_blk.v[2] = slice;
                input_blk.v[3] = mem_blocks;
                input_blk.v[4] = t_cost;
                input_blk.v[5] = kTypeArgon2id;
                input_blk.v[6] = 0;
            }

            for (uint32_t idx = start_idx; idx < seg_len; ++idx) {
                uint32_t cur_offset = slice * seg_len + idx;
                uint32_t prev_offset = (cur_offset == 0) ? (lane_len - 1) : (cur_offset - 1);

                uint32_t j1 = 0;
                if (data_independent) {
                    uint32_t addr_idx = idx % 128;
                    if (addr_idx == 0 || (pass == 0 && slice == 0 && idx == 2)) {
                        input_blk.v[6]++;
                        ArgonBlock tmp{};
                        argon_compress(zero_blk, input_blk, tmp, false);
                        argon_compress(zero_blk, tmp, addr_blk, false);
                        mbedtls_platform_zeroize(&tmp, sizeof(tmp));
                    }
                    j1 = static_cast<uint32_t>(addr_blk.v[addr_idx] & 0xFFFFFFFFULL);
                } else {
                    j1 = static_cast<uint32_t>(mem[prev_offset].v[0] & 0xFFFFFFFFULL);
                }

                uint32_t ref_idx = argon_index_alpha(pass, slice, idx, seg_len, lane_len, j1);
                argon_compress(mem[prev_offset], mem[ref_idx], mem[cur_offset], pass > 0);
            }
        }
    }

    store_block_to_bytes(blk_bytes, mem[lane_len - 1]);
    blake2b_long(out, out_len, blk_bytes, 1024);

    mbedtls_platform_zeroize(blk_bytes, sizeof(blk_bytes));
    mbedtls_platform_zeroize(&input_blk, sizeof(input_blk));
    mbedtls_platform_zeroize(&addr_blk, sizeof(addr_blk));
    mbedtls_platform_zeroize(mem.data(), mem.size() * sizeof(ArgonBlock));
    return true;
}

} // namespace detail

inline bool sha256_raw(const uint8_t* data, size_t len, uint8_t out[32]) {
    return mbedtls_sha256(data, len, out, 0) == 0;
}

inline bool sha512_raw(const uint8_t* data, size_t len, uint8_t out[64]) {
    return mbedtls_sha512(data, len, out, 0) == 0;
}

inline bool hkdf_sha256_raw(const uint8_t* salt, size_t salt_len,
                            const uint8_t* ikm, size_t ikm_len,
                            const uint8_t* info, size_t info_len,
                            uint8_t* out, size_t out_len) {
    const mbedtls_md_info_t* md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    if (!md) return false;
    return mbedtls_hkdf(md, salt, salt_len, ikm, ikm_len, info, info_len, out, out_len) == 0;
}

inline bool hmac_sha256_trunc16(const uint8_t* key, size_t key_len,
                                const uint8_t* p1, size_t p1_len,
                                const uint8_t* p2, size_t p2_len,
                                const uint8_t* p3, size_t p3_len,
                                uint8_t out[16]) {
    const mbedtls_md_info_t* md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    if (!md) return false;
    mbedtls_md_context_t ctx;
    mbedtls_md_init(&ctx);
    uint8_t full[32] = {};
    bool ok = mbedtls_md_setup(&ctx, md, 1) == 0 &&
              mbedtls_md_hmac_starts(&ctx, key, key_len) == 0 &&
              (p1_len == 0 || mbedtls_md_hmac_update(&ctx, p1, p1_len) == 0) &&
              (p2_len == 0 || mbedtls_md_hmac_update(&ctx, p2, p2_len) == 0) &&
              (p3_len == 0 || mbedtls_md_hmac_update(&ctx, p3, p3_len) == 0) &&
              mbedtls_md_hmac_finish(&ctx, full) == 0;
    mbedtls_md_free(&ctx);
    if (ok) std::memcpy(out, full, 16);
    mbedtls_platform_zeroize(full, sizeof(full));
    return ok;
}

inline bool chachapoly_seal_raw(const uint8_t key[32],
                                const uint8_t nonce[12],
                                const uint8_t* aad, size_t aad_len,
                                const uint8_t* plain, size_t plain_len,
                                std::vector<uint8_t>& out_ct_and_tag) {
    out_ct_and_tag.resize(plain_len + 16);
    mbedtls_chachapoly_context ctx;
    mbedtls_chachapoly_init(&ctx);
    int rc = mbedtls_chachapoly_setkey(&ctx, key);
    if (rc == 0) {
        rc = mbedtls_chachapoly_encrypt_and_tag(
            &ctx, plain_len, nonce, aad, aad_len, plain,
            out_ct_and_tag.data(), out_ct_and_tag.data() + plain_len);
    }
    mbedtls_chachapoly_free(&ctx);
    if (rc != 0) {
        out_ct_and_tag.clear();
        return false;
    }
    return true;
}

inline bool chachapoly_open_raw(const uint8_t key[32],
                                const uint8_t nonce[12],
                                const uint8_t* aad, size_t aad_len,
                                const uint8_t* ct_and_tag, size_t ct_and_tag_len,
                                std::vector<uint8_t>& out_plain) {
    if (ct_and_tag_len < 16) return false;
    size_t plain_len = ct_and_tag_len - 16;
    out_plain.resize(plain_len);
    mbedtls_chachapoly_context ctx;
    mbedtls_chachapoly_init(&ctx);
    int rc = mbedtls_chachapoly_setkey(&ctx, key);
    if (rc == 0) {
        rc = mbedtls_chachapoly_auth_decrypt(
            &ctx, plain_len, nonce, aad, aad_len,
            ct_and_tag + plain_len, ct_and_tag, out_plain.data());
    }
    mbedtls_chachapoly_free(&ctx);
    if (rc != 0) {
        if (!out_plain.empty()) mbedtls_platform_zeroize(out_plain.data(), out_plain.size());
        out_plain.clear();
        return false;
    }
    return true;
}

/// 1:1 mirror of `osf_core::mqtt_crypto::derive_room_key_from_passphrase`.
inline bool derive_room_key_argon2id_cpp(const std::string& room_code,
                                         const std::string& passphrase,
                                         std::array<uint8_t, 32>& out) {
    std::string code = to_upper_ascii(trim_ascii(room_code));
    std::string pass = trim_ascii(passphrase);
    if (code.size() < 6 || code.size() > 32 || pass.empty()) return false;
    std::string salt_in = "osf-v2-room-key-salt:" + code;
    uint8_t salt_full[32] = {};
    if (!sha256_raw(reinterpret_cast<const uint8_t*>(salt_in.data()), salt_in.size(), salt_full)) {
        return false;
    }
    bool ok = detail::argon2id_p1_raw(
        reinterpret_cast<const uint8_t*>(pass.data()), pass.size(),
        salt_full, 16, 19456, 2, out.data(), 32);
    mbedtls_platform_zeroize(&pass[0], pass.size());
    mbedtls_platform_zeroize(salt_full, sizeof(salt_full));
    return ok;
}

// ============================================================================
// Portable Strict Ed25519 (RFC 8032, matches ed25519-dalek verify_strict)
// ============================================================================

namespace ed25519_detail {

using gf = int64_t[16];

inline void fe_zero(gf o) {
    for (int i = 0; i < 16; ++i) o[i] = 0;
}
inline void fe_one(gf o) {
    fe_zero(o);
    o[0] = 1;
}
inline void fe_copy(gf o, const gf a) {
    for (int i = 0; i < 16; ++i) o[i] = a[i];
}
inline void fe_cswap(gf p, gf q, int b) {
    int64_t mask = -static_cast<int64_t>(b & 1);
    for (int i = 0; i < 16; ++i) {
        int64_t t = mask & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
    }
}
inline void fe_car(gf o) {
    for (int i = 0; i < 16; ++i) {
        o[i] += (1LL << 16);
        int64_t c = o[i] >> 16;
        o[(i + 1) * (i < 15)] += c - 1 + 37 * (c - 1) * (i == 15);
        o[i] -= c << 16;
    }
}
inline void fe_add(gf o, const gf a, const gf b) {
    for (int i = 0; i < 16; ++i) o[i] = a[i] + b[i];
}
inline void fe_sub(gf o, const gf a, const gf b) {
    for (int i = 0; i < 16; ++i) o[i] = a[i] - b[i];
}
inline void fe_neg(gf o, const gf a) {
    for (int i = 0; i < 16; ++i) o[i] = -a[i];
}
inline void fe_mul(gf o, const gf a, const gf b) {
    int64_t t[31] = {};
    for (int i = 0; i < 16; ++i) {
        for (int j = 0; j < 16; ++j) t[i + j] += a[i] * b[j];
    }
    for (int i = 0; i < 15; ++i) t[i] += 38 * t[i + 16];
    for (int i = 0; i < 16; ++i) o[i] = t[i];
    fe_car(o);
    fe_car(o);
}
inline void fe_sq(gf o, const gf a) {
    fe_mul(o, a, a);
}
inline void fe_pack(uint8_t o[32], const gf n) {
    gf t;
    fe_copy(t, n);
    fe_car(t);
    fe_car(t);
    fe_car(t);
    for (int j = 0; j < 2; ++j) {
        gf m;
        m[0] = t[0] - 0xffed;
        for (int i = 1; i < 15; ++i) {
            m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        int b = static_cast<int>((m[15] >> 16) & 1);
        m[14] &= 0xffff;
        fe_cswap(t, m, 1 - b);
    }
    for (int i = 0; i < 16; ++i) {
        o[2 * i] = static_cast<uint8_t>(t[i] & 0xff);
        o[2 * i + 1] = static_cast<uint8_t>(t[i] >> 8);
    }
}
inline bool fe_unpack_strict(gf o, const uint8_t n[32]) {
    // Reject non-canonical y >= 2^255 - 19
    if ((n[31] & 0x7f) == 0x7f) {
        bool all_ff = true;
        for (int i = 1; i < 31; ++i) {
            if (n[i] != 0xff) { all_ff = false; break; }
        }
        if (all_ff && n[0] >= 0xed) return false;
    }
    for (int i = 0; i < 16; ++i) {
        o[i] = static_cast<int64_t>(n[2 * i]) | (static_cast<int64_t>(n[2 * i + 1]) << 8);
    }
    o[15] &= 0x7fff;
    return true;
}
inline bool fe_is_zero(const gf a) {
    uint8_t b[32];
    fe_pack(b, a);
    uint8_t z[32] = {};
    return ct_eq(b, z, 32);
}
inline int fe_par(const gf a) {
    uint8_t d[32];
    fe_pack(d, a);
    return d[0] & 1;
}
inline void fe_inv(gf o, const gf i) {
    gf c;
    fe_copy(c, i);
    for (int a = 253; a >= 0; --a) {
        fe_sq(c, c);
        if (a != 2 && a != 4) fe_mul(c, c, i);
    }
    fe_copy(o, c);
}
inline void fe_pow2523(gf o, const gf i) {
    gf c;
    fe_copy(c, i);
    for (int a = 250; a >= 0; --a) {
        fe_sq(c, c);
        if (a != 1) fe_mul(c, c, i);
    }
    fe_copy(o, c);
}

inline const gf& const_D() {
    static const gf D = {0x78a3, 0x1359, 0x4dca, 0x75eb, 0xd8ab, 0x4141, 0x0a4d, 0x0070,
                         0xe898, 0x7779, 0x4079, 0x8cc7, 0xfe73, 0x2b6f, 0x6cee, 0x5203};
    return D;
}
inline const gf& const_D2() {
    static const gf D2 = {0xf159, 0x26b2, 0x9b94, 0xebd6, 0xb156, 0x8283, 0x149a, 0x00e0,
                          0xd130, 0xeef3, 0x80f2, 0x198e, 0xfce7, 0x56df, 0xd9dc, 0x2406};
    return D2;
}
inline const gf& const_I() {
    static const gf I = {0xa0b0, 0x4a0e, 0x1b27, 0xc4ee, 0xe478, 0xad2f, 0x1806, 0x2f43,
                         0xd7a7, 0x3dfb, 0x0099, 0x2b4d, 0xdf0b, 0x4fc1, 0x2480, 0x2b83};
    return I;
}
inline const gf& const_BX() {
    static const gf X = {0xd51a, 0x8f25, 0x2d60, 0xc956, 0xa7b2, 0x9525, 0xc760, 0x692c,
                         0xdc5c, 0xfdd6, 0xe231, 0xc0a4, 0x53fe, 0xcd6e, 0x36d3, 0x2169};
    return X;
}
inline const gf& const_BY() {
    static const gf Y = {0x6658, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666,
                         0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666};
    return Y;
}

struct GeP3 {
    gf x, y, z, t;
};

inline void ge_zero(GeP3& p) {
    fe_zero(p.x);
    fe_one(p.y);
    fe_one(p.z);
    fe_zero(p.t);
}
inline void ge_base(GeP3& p) {
    fe_copy(p.x, const_BX());
    fe_copy(p.y, const_BY());
    fe_one(p.z);
    fe_mul(p.t, p.x, p.y);
}
inline void ge_cswap(GeP3& p, GeP3& q, int b) {
    fe_cswap(p.x, q.x, b);
    fe_cswap(p.y, q.y, b);
    fe_cswap(p.z, q.z, b);
    fe_cswap(p.t, q.t, b);
}
inline void ge_add(GeP3& p, const GeP3& q) {
    gf a, b, c, d, t, e, f, g, h;
    fe_sub(a, p.y, p.x);
    fe_sub(t, q.y, q.x);
    fe_mul(a, a, t);
    fe_add(b, p.x, p.y);
    fe_add(t, q.x, q.y);
    fe_mul(b, b, t);
    fe_mul(c, p.t, q.t);
    fe_mul(c, c, const_D2());
    fe_mul(d, p.z, q.z);
    fe_add(d, d, d);
    fe_sub(e, b, a);
    fe_sub(f, d, c);
    fe_add(g, d, c);
    fe_add(h, b, a);
    fe_mul(p.x, e, f);
    fe_mul(p.y, h, g);
    fe_mul(p.z, g, f);
    fe_mul(p.t, e, h);
}
inline void ge_pack(uint8_t s[32], const GeP3& p) {
    gf tx, ty, zi;
    fe_inv(zi, p.z);
    fe_mul(tx, p.x, zi);
    fe_mul(ty, p.y, zi);
    fe_pack(s, ty);
    s[31] ^= static_cast<uint8_t>(fe_par(tx) << 7);
}
inline bool ge_unpack_strict(GeP3& r, const uint8_t s[32]) {
    gf t, chk, num, den, den2, den4, den6;
    if (!fe_unpack_strict(r.y, s)) return false;
    fe_one(r.z);
    fe_sq(num, r.y);
    fe_mul(den, num, const_D());
    gf one;
    fe_one(one);
    fe_sub(num, num, one);
    fe_add(den, den, one);
    fe_sq(den2, den);
    fe_sq(den4, den2);
    fe_mul(den6, den4, den2);
    fe_mul(t, den6, num);
    fe_mul(t, t, den);
    fe_pow2523(t, t);
    fe_mul(t, t, num);
    fe_mul(t, t, den2);
    fe_mul(r.x, t, den);

    fe_sq(chk, r.x);
    fe_mul(chk, chk, den);
    gf diff;
    fe_sub(diff, chk, num);
    if (!fe_is_zero(diff)) {
        fe_mul(r.x, r.x, const_I());
    }
    fe_sq(chk, r.x);
    fe_mul(chk, chk, den);
    fe_sub(diff, chk, num);
    if (!fe_is_zero(diff)) return false;

    int sign = (s[31] >> 7) & 1;
    if (fe_is_zero(r.x) && sign == 1) return false;
    if (fe_par(r.x) != sign) fe_neg(r.x, r.x);
    fe_mul(r.t, r.x, r.y);
    return true;
}
inline bool ge_is_identity(const GeP3& p) {
    gf dy;
    fe_sub(dy, p.y, p.z);
    return fe_is_zero(p.x) && fe_is_zero(dy);
}
inline bool ge_is_small_order(const GeP3& p) {
    GeP3 q = p;
    ge_add(q, q);
    ge_add(q, q);
    ge_add(q, q);
    return ge_is_identity(q);
}
inline bool ge_eq(const GeP3& a, const GeP3& b) {
    gf x1z2, x2z1, y1z2, y2z1, dx, dy;
    fe_mul(x1z2, a.x, b.z);
    fe_mul(x2z1, b.x, a.z);
    fe_mul(y1z2, a.y, b.z);
    fe_mul(y2z1, b.y, a.z);
    fe_sub(dx, x1z2, x2z1);
    fe_sub(dy, y1z2, y2z1);
    return fe_is_zero(dx) && fe_is_zero(dy);
}
inline void ge_scalarmult(GeP3& p, const GeP3& q, const uint8_t s[32]) {
    ge_zero(p);
    GeP3 t = q;
    for (int i = 255; i >= 0; --i) {
        int b = (s[i >> 3] >> (i & 7)) & 1;
        ge_cswap(p, t, b);
        ge_add(t, p);
        ge_add(p, p);
        ge_cswap(p, t, b);
    }
}
inline void ge_scalarmult_base(GeP3& p, const uint8_t s[32]) {
    GeP3 b;
    ge_base(b);
    ge_scalarmult(p, b, s);
}

inline const int64_t* const_L() {
    static const int64_t L[32] = {
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58,
        0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10
    };
    return L;
}

inline bool sc_is_canonical(const uint8_t s[32]) {
    const int64_t* L = const_L();
    for (int i = 31; i >= 0; --i) {
        if (s[i] < L[i]) return true;
        if (s[i] > L[i]) return false;
    }
    return false;
}

inline void sc_mod_L(uint8_t r[32], int64_t x[64]) {
    const int64_t* L = const_L();
    // Exact TweetNaCl modL with explicit canonicalization to [0, L)
    for (int i = 63; i >= 32; --i) {
        int64_t carry = 0;
        for (int j = i - 32; j < i - 12; ++j) {
            x[j] += carry - 16 * x[i] * L[j - (i - 32)];
            carry = (x[j] + 128) >> 8;
            x[j] -= carry * 256;
        }
        x[i - 12] += carry;
        x[i] = 0;
    }
    int64_t carry = 0;
    for (int j = 0; j < 32; ++j) {
        x[j] += carry - (x[31] >> 4) * L[j];
        carry = x[j] >> 8;
        x[j] &= 255;
    }
    for (int j = 0; j < 32; ++j) {
        x[j] -= carry * L[j];
    }
    // Propagate carries so x[0..31] are bytes in [0, 255]
    for (int i = 0; i < 32; ++i) {
        x[i + 1] += x[i] >> 8;
        x[i] &= 255;
    }
    // Final branchless canonicalization: ensure 0 <= x < L
    int64_t sub[32];
    for (int iter = 0; iter < 4; ++iter) {
        int64_t borrow = 0;
        for (int i = 0; i < 32; ++i) {
            int64_t d = x[i] - L[i] - borrow;
            uint64_t b = static_cast<uint64_t>(d) >> 63;
            sub[i] = d + static_cast<int64_t>(b << 8);
            borrow = static_cast<int64_t>(b);
        }
        uint64_t mask = static_cast<uint64_t>(borrow) - 1ULL; // ~0 if borrow==0, 0 if borrow==1
        for (int i = 0; i < 32; ++i) {
            x[i] = static_cast<int64_t>(
                (static_cast<uint64_t>(sub[i]) & mask) | (static_cast<uint64_t>(x[i]) & ~mask));
        }
    }
    for (int i = 0; i < 32; ++i) r[i] = static_cast<uint8_t>(x[i] & 255);
    mbedtls_platform_zeroize(sub, sizeof(sub));
    mbedtls_platform_zeroize(x, 64 * sizeof(int64_t));
}

inline void sc_reduce(uint8_t s[64]) {
    int64_t x[64];
    for (int i = 0; i < 64; ++i) x[i] = s[i];
    for (int i = 0; i < 64; ++i) s[i] = 0;
    sc_mod_L(s, x);
}

inline void sc_muladd(uint8_t out[32], const uint8_t a[32], const uint8_t b[32], const uint8_t c[32]) {
    int64_t x[64] = {};
    for (int i = 0; i < 32; ++i) x[i] = c[i];
    for (int i = 0; i < 32; ++i) {
        for (int j = 0; j < 32; ++j) {
            x[i + j] += static_cast<int64_t>(a[i]) * static_cast<int64_t>(b[j]);
        }
    }
    sc_mod_L(out, x);
}

} // namespace ed25519_detail

inline bool ed25519_public_from_seed(const uint8_t seed[32], uint8_t pk[32]) {
    uint8_t h[64] = {};
    if (!sha512_raw(seed, 32, h)) return false;
    h[0] &= 248;
    h[31] &= 127;
    h[31] |= 64;
    ed25519_detail::GeP3 p;
    ed25519_detail::ge_scalarmult_base(p, h);
    ed25519_detail::ge_pack(pk, p);
    mbedtls_platform_zeroize(h, sizeof(h));
    return true;
}

inline bool ed25519_sign(const uint8_t seed[32], const uint8_t pk[32],
                         const uint8_t* msg, size_t msg_len,
                         uint8_t sig[64]) {
    uint8_t d[64] = {};
    if (!sha512_raw(seed, 32, d)) return false;
    d[0] &= 248;
    d[31] &= 127;
    d[31] |= 64;

    std::vector<uint8_t> buf;
    buf.reserve(64 + msg_len);
    buf.insert(buf.end(), d + 32, d + 64);
    buf.insert(buf.end(), msg, msg + msg_len);
    uint8_t r[64] = {};
    if (!sha512_raw(buf.data(), buf.size(), r)) {
        mbedtls_platform_zeroize(d, sizeof(d));
        return false;
    }
    ed25519_detail::sc_reduce(r);

    ed25519_detail::GeP3 R;
    ed25519_detail::ge_scalarmult_base(R, r);
    ed25519_detail::ge_pack(sig, R);

    buf.clear();
    buf.insert(buf.end(), sig, sig + 32);
    buf.insert(buf.end(), pk, pk + 32);
    buf.insert(buf.end(), msg, msg + msg_len);
    uint8_t h[64] = {};
    if (!sha512_raw(buf.data(), buf.size(), h)) {
        mbedtls_platform_zeroize(d, sizeof(d));
        mbedtls_platform_zeroize(r, sizeof(r));
        return false;
    }
    ed25519_detail::sc_reduce(h);
    ed25519_detail::sc_muladd(sig + 32, h, d, r);

    mbedtls_platform_zeroize(d, sizeof(d));
    mbedtls_platform_zeroize(r, sizeof(r));
    mbedtls_platform_zeroize(h, sizeof(h));
    if (!buf.empty()) mbedtls_platform_zeroize(buf.data(), buf.size());
    return true;
}

inline bool ed25519_verify_strict(const uint8_t pk[32],
                                  const uint8_t* msg, size_t msg_len,
                                  const uint8_t sig[64]) {
    if (!ed25519_detail::sc_is_canonical(sig + 32)) return false;

    ed25519_detail::GeP3 A, R;
    if (!ed25519_detail::ge_unpack_strict(A, pk)) return false;
    if (ed25519_detail::ge_is_small_order(A)) return false;
    if (!ed25519_detail::ge_unpack_strict(R, sig)) return false;
    if (ed25519_detail::ge_is_small_order(R)) return false;

    std::vector<uint8_t> buf;
    buf.reserve(64 + msg_len);
    buf.insert(buf.end(), sig, sig + 32);
    buf.insert(buf.end(), pk, pk + 32);
    buf.insert(buf.end(), msg, msg + msg_len);
    uint8_t h[64] = {};
    if (!sha512_raw(buf.data(), buf.size(), h)) return false;
    ed25519_detail::sc_reduce(h);

    ed25519_detail::GeP3 lhs, kA, rhs;
    ed25519_detail::ge_scalarmult_base(lhs, sig + 32);
    ed25519_detail::ge_scalarmult(kA, A, h);
    rhs = R;
    ed25519_detail::ge_add(rhs, kA);
    return ed25519_detail::ge_eq(lhs, rhs);
}

// ============================================================================
// Domain-Separated Transcripts & Relay v3 / OSFPv2 Framing (1:1 with Rust)
// ============================================================================

inline bool encode_relay_v3_packet_cpp(const std::string& room_code,
                                       const std::string& peer_id,
                                       const std::array<uint8_t, 16>& udp_token,
                                       uint64_t counter,
                                       const uint8_t* payload,
                                       size_t payload_len,
                                       std::vector<uint8_t>& out) {
    if (counter == 0) return false;
    std::string code = to_upper_ascii(trim_ascii(room_code));
    if (code.size() < 6 || code.size() > 32 || peer_id.size() != 8) return false;
    size_t hdr_len = 2 + code.size() + 8 + 8;
    out.clear();
    out.reserve(hdr_len + 16 + payload_len);
    out.push_back(0x03);
    out.push_back(static_cast<uint8_t>(code.size()));
    out.insert(out.end(), code.begin(), code.end());
    out.insert(out.end(), peer_id.begin(), peer_id.end());
    uint8_t ctr_le[8];
    store_le64(ctr_le, counter);
    out.insert(out.end(), ctr_le, ctr_le + 8);
    static const uint8_t kPrefix[] = "osf-relay-udp-v3:";
    uint8_t tag[16] = {};
    if (!hmac_sha256_trunc16(udp_token.data(), udp_token.size(),
                             kPrefix, sizeof(kPrefix) - 1,
                             out.data(), hdr_len,
                             payload, payload_len, tag)) {
        out.clear();
        return false;
    }
    out.insert(out.end(), tag, tag + 16);
    if (payload_len > 0) out.insert(out.end(), payload, payload + payload_len);
    return true;
}

inline bool mqtt_domain_transcript(const char* domain,
                                   const std::string& room_code,
                                   const std::string& peer_id,
                                   const uint8_t identity_pk[32],
                                   const uint8_t nonce[16],
                                   uint8_t out_digest[32]) {
    std::string code = to_upper_ascii(trim_ascii(room_code));
    std::vector<uint8_t> buf;
    std::string dom(domain);
    buf.insert(buf.end(), dom.begin(), dom.end());
    buf.push_back(0);
    buf.insert(buf.end(), code.begin(), code.end());
    buf.push_back(0);
    buf.insert(buf.end(), peer_id.begin(), peer_id.end());
    buf.push_back(0);
    buf.insert(buf.end(), identity_pk, identity_pk + 32);
    buf.insert(buf.end(), nonce, nonce + 16);
    return sha256_raw(buf.data(), buf.size(), out_digest);
}

inline bool sign_bridge_hello_cpp(const std::string& room_code,
                                  const std::string& peer_id,
                                  const uint8_t seed[32],
                                  const uint8_t pk[32],
                                  const uint8_t hello_nonce[16],
                                  uint8_t sig[64]) {
    uint8_t digest[32] = {};
    return mqtt_domain_transcript("osf-bridge-hello-v2", room_code, peer_id, pk, hello_nonce, digest) &&
           ed25519_sign(seed, pk, digest, 32, sig);
}

inline bool verify_bridge_hello_cpp(const std::string& room_code,
                                    const std::string& peer_id,
                                    const uint8_t pk[32],
                                    const uint8_t hello_nonce[16],
                                    const uint8_t sig[64]) {
    uint8_t digest[32] = {};
    return mqtt_domain_transcript("osf-bridge-hello-v2", room_code, peer_id, pk, hello_nonce, digest) &&
           ed25519_verify_strict(pk, digest, 32, sig);
}

struct BridgePresenceFields {
    std::string msg_type;
    uint64_t steam_id = 0;
    uint32_t app_id = 0;
    uint8_t direct = 0;
    uint64_t ts_unix = 0;
    std::string name;
    std::string status;
    std::string connect;
    std::vector<uint64_t> ids;
};

inline bool mqtt_presence_v3_transcript(const std::string& room_code,
                                        const std::string& peer_id,
                                        const uint8_t identity_pk[32],
                                        const uint8_t hello_nonce[16],
                                        const BridgePresenceFields& fields,
                                        uint8_t out_digest[32]) {
    std::string code = to_upper_ascii(trim_ascii(room_code));
    std::vector<uint8_t> buf;
    static const char kDom[] = "osf-bridge-hello-v3";
    buf.insert(buf.end(), kDom, kDom + sizeof(kDom)); // includes '\0'
    buf.insert(buf.end(), code.begin(), code.end());
    buf.push_back(0);
    buf.insert(buf.end(), peer_id.begin(), peer_id.end());
    buf.push_back(0);
    buf.insert(buf.end(), identity_pk, identity_pk + 32);
    buf.insert(buf.end(), hello_nonce, hello_nonce + 16);
    buf.insert(buf.end(), fields.msg_type.begin(), fields.msg_type.end());
    buf.push_back(0);

    uint8_t tmp8[8];
    uint8_t tmp4[4];
    store_le64(tmp8, fields.steam_id);
    buf.insert(buf.end(), tmp8, tmp8 + 8);
    store_le32(tmp4, fields.app_id);
    buf.insert(buf.end(), tmp4, tmp4 + 4);
    buf.push_back(fields.direct);
    store_le64(tmp8, fields.ts_unix);
    buf.insert(buf.end(), tmp8, tmp8 + 8);

    auto push_len_str = [&](const std::string& s) {
        store_le32(tmp4, static_cast<uint32_t>(s.size()));
        buf.insert(buf.end(), tmp4, tmp4 + 4);
        buf.insert(buf.end(), s.begin(), s.end());
    };
    push_len_str(fields.name);
    push_len_str(fields.status);
    push_len_str(fields.connect);

    store_le32(tmp4, static_cast<uint32_t>(fields.ids.size()));
    buf.insert(buf.end(), tmp4, tmp4 + 4);
    for (uint64_t id : fields.ids) {
        store_le64(tmp8, id);
        buf.insert(buf.end(), tmp8, tmp8 + 8);
    }
    return sha256_raw(buf.data(), buf.size(), out_digest);
}

inline bool sign_bridge_presence_v3_cpp(const std::string& room_code,
                                        const std::string& peer_id,
                                        const uint8_t seed[32],
                                        const uint8_t pk[32],
                                        const uint8_t hello_nonce[16],
                                        const BridgePresenceFields& fields,
                                        uint8_t sig[64]) {
    uint8_t digest[32] = {};
    return mqtt_presence_v3_transcript(room_code, peer_id, pk, hello_nonce, fields, digest) &&
           ed25519_sign(seed, pk, digest, 32, sig);
}

inline bool verify_bridge_presence_v3_cpp(const std::string& room_code,
                                          const std::string& peer_id,
                                          const uint8_t pk[32],
                                          const uint8_t hello_nonce[16],
                                          const BridgePresenceFields& fields,
                                          const uint8_t sig[64]) {
    uint8_t digest[32] = {};
    return mqtt_presence_v3_transcript(room_code, peer_id, pk, hello_nonce, fields, digest) &&
           ed25519_verify_strict(pk, digest, 32, sig);
}

inline bool sign_mqtt_bye_cpp(const std::string& room_code,
                              const std::string& peer_id,
                              const uint8_t seed[32],
                              const uint8_t pk[32],
                              const uint8_t bye_nonce[16],
                              uint8_t sig[64]) {
    uint8_t digest[32] = {};
    return mqtt_domain_transcript("osf-mqtt-bye-v2", room_code, peer_id, pk, bye_nonce, digest) &&
           ed25519_sign(seed, pk, digest, 32, sig);
}

inline bool verify_mqtt_bye_cpp(const std::string& room_code,
                                const std::string& peer_id,
                                const uint8_t pk[32],
                                const uint8_t bye_nonce[16],
                                const uint8_t sig[64]) {
    uint8_t digest[32] = {};
    return mqtt_domain_transcript("osf-mqtt-bye-v2", room_code, peer_id, pk, bye_nonce, digest) &&
           ed25519_verify_strict(pk, digest, 32, sig);
}

inline bool relay_co_hosts_digest_cpp(const std::vector<std::string>& co_hosts,
                                      uint8_t out_digest[32]) {
    std::vector<std::string> canonical;
    for (const auto& raw : co_hosts) {
        std::string trimmed = trim_ascii(raw);
        for (char& c : trimmed) {
            c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        }
        if (!trimmed.empty() &&
            std::find(canonical.begin(), canonical.end(), trimmed) == canonical.end()) {
            canonical.push_back(std::move(trimmed));
        }
    }
    std::vector<uint8_t> buf;
    static const char kDom[] = "osf-relay-cohosts-v1";
    buf.insert(buf.end(), kDom, kDom + sizeof(kDom)); // includes '\0'
    uint8_t tmp4[4];
    store_le32(tmp4, static_cast<uint32_t>(canonical.size()));
    buf.insert(buf.end(), tmp4, tmp4 + 4);
    for (const auto& entry : canonical) {
        store_le32(tmp4, static_cast<uint32_t>(entry.size()));
        buf.insert(buf.end(), tmp4, tmp4 + 4);
        buf.insert(buf.end(), entry.begin(), entry.end());
    }
    return sha256_raw(buf.data(), buf.size(), out_digest);
}

inline bool sign_relay_owner_auth_cpp(const std::string& action,
                                      const std::string& room_code,
                                      const std::string& peer_id,
                                      const uint8_t conn_nonce[16],
                                      const uint8_t seed[32],
                                      const uint8_t pk[32],
                                      const std::vector<std::string>& co_hosts,
                                      uint8_t sig[64]) {
    uint8_t co_digest[32] = {};
    if (!relay_co_hosts_digest_cpp(co_hosts, co_digest)) return false;
    std::string code = to_upper_ascii(trim_ascii(room_code));
    std::vector<uint8_t> buf;
    static const char kDom[] = "osf-relay-owner-auth-v2";
    buf.insert(buf.end(), kDom, kDom + sizeof(kDom)); // includes '\0'
    buf.insert(buf.end(), action.begin(), action.end());
    buf.push_back(0);
    buf.insert(buf.end(), code.begin(), code.end());
    buf.push_back(0);
    buf.insert(buf.end(), peer_id.begin(), peer_id.end());
    buf.push_back(0);
    buf.insert(buf.end(), conn_nonce, conn_nonce + 16);
    buf.insert(buf.end(), pk, pk + 32);
    buf.insert(buf.end(), co_digest, co_digest + 32);
    uint8_t digest[32] = {};
    return sha256_raw(buf.data(), buf.size(), digest) &&
           ed25519_sign(seed, pk, digest, 32, sig);
}

// ============================================================================
// 3-Step Authenticated Bridge X25519/Ed25519 Handshake
// ============================================================================

inline bool hs_init_digest(const std::string& room_code,
                           const std::string& from_peer,
                           const std::string& to_peer,
                           const uint8_t identity_pk[32],
                           const uint8_t init_eph_pk[32],
                           const uint8_t init_nonce[16],
                           const uint8_t target_hello_nonce[16],
                           uint8_t out_digest[32]) {
    std::string code = to_upper_ascii(trim_ascii(room_code));
    std::vector<uint8_t> buf;
    static const char kDom[] = "osf-bridge-hs-init-v2";
    buf.insert(buf.end(), kDom, kDom + sizeof(kDom)); // includes '\0'
    buf.insert(buf.end(), code.begin(), code.end());
    buf.push_back(0);
    buf.insert(buf.end(), from_peer.begin(), from_peer.end());
    buf.push_back(0);
    buf.insert(buf.end(), to_peer.begin(), to_peer.end());
    buf.insert(buf.end(), identity_pk, identity_pk + 32);
    buf.insert(buf.end(), init_eph_pk, init_eph_pk + 32);
    buf.insert(buf.end(), init_nonce, init_nonce + 16);
    buf.insert(buf.end(), target_hello_nonce, target_hello_nonce + 16);
    return sha256_raw(buf.data(), buf.size(), out_digest);
}

inline bool hs_transcript_hash(const std::string& room_code,
                               const std::string& init_peer,
                               const std::string& resp_peer,
                               const uint8_t init_id_pk[32],
                               const uint8_t resp_id_pk[32],
                               const uint8_t init_eph_pk[32],
                               const uint8_t resp_eph_pk[32],
                               const uint8_t init_nonce[16],
                               const uint8_t target_hello_nonce[16],
                               uint8_t out_th[32]) {
    std::string code = to_upper_ascii(trim_ascii(room_code));
    std::vector<uint8_t> buf;
    static const char kDom[] = "osf-bridge-hs-th-v2";
    buf.insert(buf.end(), kDom, kDom + sizeof(kDom)); // includes '\0'
    buf.insert(buf.end(), code.begin(), code.end());
    buf.push_back(0);
    buf.insert(buf.end(), init_peer.begin(), init_peer.end());
    buf.push_back(0);
    buf.insert(buf.end(), resp_peer.begin(), resp_peer.end());
    buf.insert(buf.end(), init_id_pk, init_id_pk + 32);
    buf.insert(buf.end(), resp_id_pk, resp_id_pk + 32);
    buf.insert(buf.end(), init_eph_pk, init_eph_pk + 32);
    buf.insert(buf.end(), resp_eph_pk, resp_eph_pk + 32);
    buf.insert(buf.end(), init_nonce, init_nonce + 16);
    buf.insert(buf.end(), target_hello_nonce, target_hello_nonce + 16);
    return sha256_raw(buf.data(), buf.size(), out_th);
}

inline bool hs_resp_digest(const uint8_t th[32], uint8_t out_digest[32]) {
    uint8_t buf[22 + 32];
    static const char kDom[] = "osf-bridge-hs-resp-v2";
    std::memcpy(buf, kDom, 22); // includes '\0'
    std::memcpy(buf + 22, th, 32);
    return sha256_raw(buf, sizeof(buf), out_digest);
}

struct BridgeHsSecrets {
    std::array<uint8_t, 32> i2r_key{};
    std::array<uint8_t, 32> r2i_key{};
    std::array<uint8_t, 32> punch_key{};
    std::array<uint8_t, 32> seal_resp_key{};
    std::array<uint8_t, 32> seal_fin_key{};

    ~BridgeHsSecrets() {
        mbedtls_platform_zeroize(i2r_key.data(), 32);
        mbedtls_platform_zeroize(r2i_key.data(), 32);
        mbedtls_platform_zeroize(punch_key.data(), 32);
        mbedtls_platform_zeroize(seal_resp_key.data(), 32);
        mbedtls_platform_zeroize(seal_fin_key.data(), 32);
    }
};

inline bool derive_hs_secrets(const uint8_t th[32],
                              const uint8_t x25519_shared[32],
                              bool has_room_key,
                              const std::array<uint8_t, 32>& room_key,
                              BridgeHsSecrets& out) {
    uint8_t all_zero[32] = {};
    if (ct_eq(x25519_shared, all_zero, 32)) return false;
    std::vector<uint8_t> ikm(x25519_shared, x25519_shared + 32);
    if (has_room_key) ikm.insert(ikm.end(), room_key.begin(), room_key.end());
    auto exp = [&](const char* info, uint8_t* dst) {
        return hkdf_sha256_raw(th, 32, ikm.data(), ikm.size(),
                               reinterpret_cast<const uint8_t*>(info), std::strlen(info),
                               dst, 32);
    };
    bool ok = exp("osf-bridge-v2:i2r", out.i2r_key.data()) &&
              exp("osf-bridge-v2:r2i", out.r2i_key.data()) &&
              exp("osf-bridge-v2:punch", out.punch_key.data()) &&
              exp("osf-bridge-v2:seal-resp", out.seal_resp_key.data()) &&
              exp("osf-bridge-v2:seal-fin", out.seal_fin_key.data());
    mbedtls_platform_zeroize(ikm.data(), ikm.size());
    return ok;
}

inline bool generate_x25519_keypair(mbedtls_ctr_drbg_context& drbg,
                                    std::array<uint8_t, 32>& out_sk,
                                    std::array<uint8_t, 32>& out_pk) {
    mbedtls_ecp_group grp;
    mbedtls_mpi d;
    mbedtls_ecp_point Q;
    mbedtls_ecp_group_init(&grp);
    mbedtls_mpi_init(&d);
    mbedtls_ecp_point_init(&Q);
    size_t olen = 0;
    bool ok = mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_CURVE25519) == 0 &&
              mbedtls_ecdh_gen_public(&grp, &d, &Q, mbedtls_ctr_drbg_random, &drbg) == 0 &&
              mbedtls_mpi_write_binary_le(&d, out_sk.data(), 32) == 0 &&
              mbedtls_ecp_point_write_binary(&grp, &Q, MBEDTLS_ECP_PF_UNCOMPRESSED,
                                             &olen, out_pk.data(), 32) == 0 &&
              olen == 32;
    mbedtls_ecp_point_free(&Q);
    mbedtls_mpi_free(&d);
    mbedtls_ecp_group_free(&grp);
    return ok;
}

inline bool compute_x25519_shared(mbedtls_ctr_drbg_context& drbg,
                                  const std::array<uint8_t, 32>& my_sk,
                                  const std::array<uint8_t, 32>& remote_pk,
                                  uint8_t out_shared[32]) {
    mbedtls_ecp_group grp;
    mbedtls_mpi d, z;
    mbedtls_ecp_point Qp;
    mbedtls_ecp_group_init(&grp);
    mbedtls_mpi_init(&d);
    mbedtls_mpi_init(&z);
    mbedtls_ecp_point_init(&Qp);
    bool ok = mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_CURVE25519) == 0 &&
              mbedtls_mpi_read_binary_le(&d, my_sk.data(), 32) == 0 &&
              mbedtls_ecp_point_read_binary(&grp, &Qp, remote_pk.data(), 32) == 0 &&
              mbedtls_ecdh_compute_shared(&grp, &z, &Qp, &d, mbedtls_ctr_drbg_random, &drbg) == 0 &&
              mbedtls_mpi_write_binary_le(&z, out_shared, 32) == 0;
    mbedtls_ecp_point_free(&Qp);
    mbedtls_mpi_free(&z);
    mbedtls_mpi_free(&d);
    mbedtls_ecp_group_free(&grp);
    if (!ok) return false;
    uint8_t zero[32] = {};
    return !ct_eq(out_shared, zero, 32);
}

// ============================================================================
// Authenticated OSFR Chunk & OSFA ACK Truncated HMAC-SHA256 Tags
// ============================================================================

inline bool compute_osfr_chunk_tag_cpp(const std::array<uint8_t, 32>& punch_key,
                                       const std::string& room_code,
                                       const std::string& sender_peer_id,
                                       const std::string& target_peer_id,
                                       uint32_t msg_id,
                                       uint16_t chunk_idx,
                                       uint16_t total_chunks,
                                       const uint8_t* chunk_data,
                                       size_t chunk_len,
                                       uint8_t out_tag[16]) {
    if (sender_peer_id.size() != 8 || target_peer_id.size() != 8) return false;
    std::string prefix = "osf-bridge-osfr-v2:" + to_upper_ascii(trim_ascii(room_code)) + ":" +
                         sender_peer_id + ":" + target_peer_id + ":";
    uint8_t hdr[8] = {
        static_cast<uint8_t>((msg_id >> 24) & 0xFF),
        static_cast<uint8_t>((msg_id >> 16) & 0xFF),
        static_cast<uint8_t>((msg_id >> 8) & 0xFF),
        static_cast<uint8_t>(msg_id & 0xFF),
        static_cast<uint8_t>((chunk_idx >> 8) & 0xFF),
        static_cast<uint8_t>(chunk_idx & 0xFF),
        static_cast<uint8_t>((total_chunks >> 8) & 0xFF),
        static_cast<uint8_t>(total_chunks & 0xFF),
    };
    return hmac_sha256_trunc16(punch_key.data(), 32,
                               reinterpret_cast<const uint8_t*>(prefix.data()), prefix.size(),
                               hdr, sizeof(hdr),
                               chunk_data, chunk_len, out_tag);
}

inline bool compute_osfa_ack_tag_cpp(const std::array<uint8_t, 32>& punch_key,
                                     const std::string& room_code,
                                     const std::string& sender_peer_id,
                                     const std::string& target_peer_id,
                                     uint32_t msg_id,
                                     uint16_t chunk_idx,
                                     uint8_t out_tag[16]) {
    if (sender_peer_id.size() != 8 || target_peer_id.size() != 8) return false;
    std::string prefix = "osf-bridge-osfa-v2:" + to_upper_ascii(trim_ascii(room_code)) + ":" +
                         sender_peer_id + ":" + target_peer_id + ":";
    uint8_t hdr[6] = {
        static_cast<uint8_t>((msg_id >> 24) & 0xFF),
        static_cast<uint8_t>((msg_id >> 16) & 0xFF),
        static_cast<uint8_t>((msg_id >> 8) & 0xFF),
        static_cast<uint8_t>(msg_id & 0xFF),
        static_cast<uint8_t>((chunk_idx >> 8) & 0xFF),
        static_cast<uint8_t>(chunk_idx & 0xFF),
    };
    return hmac_sha256_trunc16(punch_key.data(), 32,
                               reinterpret_cast<const uint8_t*>(prefix.data()), prefix.size(),
                               hdr, sizeof(hdr),
                               nullptr, 0, out_tag);
}

// ============================================================================
// Authenticated OSFPv2 45-byte UDP Hole-Punching Probes (Counter + Challenge)
// ============================================================================

constexpr size_t kOsfpV2Len = 45;

inline bool encode_auth_punch_cpp(const std::array<uint8_t, 32>& punch_key,
                                  const std::string& room_code,
                                  bool is_ack,
                                  const std::string& sender_peer_id,
                                  const std::string& target_peer_id,
                                  uint64_t counter,
                                  const uint8_t challenge[8],
                                  uint8_t out[kOsfpV2Len]) {
    if (counter == 0 || !challenge || sender_peer_id.size() != 8 || target_peer_id.size() != 8) {
        return false;
    }
    std::memcpy(out, "OSFP", 4);
    out[4] = is_ack ? 0x11 : 0x10;
    std::memcpy(out + 5, sender_peer_id.data(), 8);
    store_le64(out + 13, counter);
    std::memcpy(out + 21, challenge, 8);
    std::string prefix = "osf-bridge-osfp-v2:" + to_upper_ascii(trim_ascii(room_code)) + ":" +
                         target_peer_id + ":";
    return hmac_sha256_trunc16(punch_key.data(), 32,
                               reinterpret_cast<const uint8_t*>(prefix.data()), prefix.size(),
                               out, 29, nullptr, 0, out + 29);
}

inline bool verify_auth_punch_cpp(const std::array<uint8_t, 32>& punch_key,
                                  const std::string& room_code,
                                  const std::string& local_peer_id,
                                  const uint8_t* data, size_t len,
                                  bool& out_is_ack,
                                  std::string& out_sender,
                                  uint64_t& out_counter,
                                  uint8_t out_challenge[8]) {
    if (len != kOsfpV2Len || !out_challenge || std::memcmp(data, "OSFP", 4) != 0) return false;
    if (data[4] != 0x10 && data[4] != 0x11) return false;
    uint64_t ctr = 0;
    for (int i = 0; i < 8; ++i) ctr |= static_cast<uint64_t>(data[13 + i]) << (8 * i);
    if (ctr == 0) return false;
    std::string prefix = "osf-bridge-osfp-v2:" + to_upper_ascii(trim_ascii(room_code)) + ":" +
                         local_peer_id + ":";
    uint8_t expected[16] = {};
    if (!hmac_sha256_trunc16(punch_key.data(), 32,
                               reinterpret_cast<const uint8_t*>(prefix.data()), prefix.size(),
                               data, 29, nullptr, 0, expected)) {
        return false;
    }
    if (!ct_eq(expected, data + 29, 16)) return false;
    out_is_ack = (data[4] == 0x11);
    out_sender.assign(reinterpret_cast<const char*>(data + 5), 8);
    out_counter = ctr;
    std::memcpy(out_challenge, data + 21, 8);
    return true;
}

#endif // defined(OSF_HAS_MBEDTLS)

} // namespace osf_crypto

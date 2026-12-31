#include "gbe_network_bridge.hpp"
#include "osf_crypto_primitives.hpp"
#include "osf_udp_endpoint.hpp"

#if defined(_WIN32)
  #ifndef WIN32_LEAN_AND_MEAN
    #define WIN32_LEAN_AND_MEAN
  #endif
  #ifndef NOMINMAX
    #define NOMINMAX
  #endif
  #include <winsock2.h>
  #include <ws2tcpip.h>
  #include <windows.h>
  #include <wincrypt.h>
  #include <sddl.h>
  #pragma comment(lib, "ws2_32.lib")
  #pragma comment(lib, "crypt32.lib")
  #pragma comment(lib, "advapi32.lib")
  using osf_sock_t = SOCKET;
  constexpr osf_sock_t kInvalidSock = INVALID_SOCKET;
#else
  #include <arpa/inet.h>
  #include <dlfcn.h>
  #include <errno.h>
  #include <fcntl.h>
  #include <netdb.h>
  #include <sys/socket.h>
  #include <sys/stat.h>
  #include <unistd.h>
  using osf_sock_t = int;
  constexpr osf_sock_t kInvalidSock = -1;
#endif

#if defined(OSF_HAS_MBEDTLS)
  #include <mbedtls/chachapoly.h>
  #include <mbedtls/ctr_drbg.h>
  #include <mbedtls/ecdh.h>
  #include <mbedtls/ecp.h>
  #include <mbedtls/entropy.h>
  #include <mbedtls/hkdf.h>
  #include <mbedtls/md.h>
  #include <mbedtls/platform_util.h>
  #include <mbedtls/sha256.h>
  #include <mbedtls/ssl.h>
  #include <mbedtls/x509_crt.h>
  #include <psa/crypto.h>
#endif

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <fstream>
#include <iterator>
#include <map>
#include <mutex>
#include <random>
#include <set>
#include <sstream>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

#if defined(_WIN32) && defined(EMU_EXPERIMENTAL_BUILD)
// dll/base.cpp detours connect/sendto in EMU_EXPERIMENTAL_BUILD to block non-LAN IPs.
// Bypass those detours inside the OSF WAN bridge while keeping the game itself isolated.
extern int (WINAPI *Real_SendTo)(SOCKET s, const char* buf, int len, int flags, const sockaddr* to, int tolen);
extern int (WINAPI *Real_Connect)(SOCKET s, const sockaddr* addr, int namelen);
#endif

namespace {

#if defined(_WIN32) && defined(EMU_EXPERIMENTAL_BUILD)
inline int osf_tcp_connect(osf_sock_t s, const sockaddr* addr, int namelen) {
    return Real_Connect ? Real_Connect(s, addr, namelen) : ::connect(s, addr, namelen);
}
inline int osf_udp_sendto(osf_sock_t s, const char* buf, int len, int flags, const sockaddr* to, int tolen) {
    return Real_SendTo ? Real_SendTo(s, buf, len, flags, to, tolen) : ::sendto(s, buf, len, flags, to, tolen);
}
#else
inline int osf_tcp_connect(osf_sock_t s, const sockaddr* addr, socklen_t namelen) {
    return ::connect(s, addr, namelen);
}
inline int osf_udp_sendto(osf_sock_t s, const char* buf, int len, int flags, const sockaddr* to, socklen_t tolen) {
    return static_cast<int>(::sendto(s, buf, len, flags, to, tolen));
}
#endif

using Clock = std::chrono::steady_clock;

constexpr size_t kMaxReassemblyChunks = 512;
constexpr size_t kMaxReassemblyEntries = 128;
constexpr size_t kMaxReassemblyEntriesPerPeer = 8;
constexpr size_t kMaxOsfrChunkPayload = 1280;
constexpr size_t kMaxOsfrHeaderLen = 36; // 8B pid + 4B "OSFR" + 4B msg_id + 2B idx + 2B total + 16B MAC
constexpr size_t kMaxOsfaAckLen = 34;    // 8B pid + 4B "OSFA" + 4B msg_id + 2B idx + 16B MAC
constexpr size_t kMaxGlobalReassemblyBytes = 8 * 1024 * 1024;
constexpr size_t kMaxHoldbackEntries = 64;
constexpr size_t kMaxHoldbackBytes = 4 * 1024 * 1024;
constexpr uint32_t kMaxHoldbackWindowJump = 1024;
constexpr size_t kMaxPeerCandidates = 8;
constexpr size_t kMaxPeerSteamIds = 16;
constexpr size_t kMaxTrackedPeers = 128;
constexpr size_t kMaxMqttOutQueue = 256;
constexpr size_t kMaxTcpOutQueue = 256;
constexpr size_t kMaxMqttRemLen = 9 * 1024 * 1024;
constexpr size_t kMaxMqttInBuf = 10 * 1024 * 1024;
constexpr size_t kMaxTcpInBuf = 6 * 1024 * 1024;
constexpr size_t kMaxRecvPerTick = 512 * 1024;
constexpr size_t kMaxMqttNonceCache = 4096;
constexpr size_t kMaxRevokedPresenceNonces = 2048;
constexpr uint64_t kMaxPresenceTsSkewSecs = 300;
constexpr size_t kMaxInboundQueue = 1024;
constexpr size_t kMaxInboundBytes = 16 * 1024 * 1024;
constexpr size_t kMaxPeerEvents = 1024;
constexpr size_t kMaxJsonU64ArrayLen = 256;
constexpr size_t kMaxHsInitNonceCache = 2048;
constexpr size_t kMaxPendingStunProbes = 16;
constexpr size_t kMaxP2pSendQueue = 4096;
constexpr size_t kMaxWanMessageSize = 2 * 1024 * 1024;
constexpr auto kTlsHandshakeTimeout = std::chrono::seconds(10);
constexpr auto kTcpRelayPingInterval = std::chrono::seconds(30);

inline void secure_zeroize(void* p, size_t n) {
    if (!p || n == 0) return;
#if defined(OSF_HAS_MBEDTLS)
    mbedtls_platform_zeroize(p, n);
#else
    volatile uint8_t* vp = static_cast<volatile uint8_t*>(p);
    while (n--) *vp++ = 0;
#endif
}

inline void secure_zeroize_string(std::string& s) {
    if (!s.empty()) {
        secure_zeroize(&s[0], s.size());
        s.clear();
    }
}
constexpr uint8_t kRelayV3Version = 0x03;
constexpr size_t kRelayV3TagLen = 16;
constexpr uint8_t kBridgeE2eeVersion = 2;
constexpr size_t kBridgeE2eeHeaderLen = 4 + 1 + 8 + 8; // "OSFB" + ver + sender_pid + counter
constexpr size_t kBridgeE2eeTagLen = 16;

struct ParsedEndpoint {
    std::string host;
    std::string port = "8883";
    bool use_tls = true;
    bool has_pin = false;
    bool allow_insecure = false;
    std::array<uint8_t, 32> pin_sha256{};
};

struct BridgeConfig {
    uint32_t real_app_id = 0;
    uint32_t tunnel_app_id = 480;
    std::string mode = "auto";
    std::string room_code;
    std::string signaling_server = "mqtts://broker.emqx.io:8883";
    std::string relay_server = "auto";
    std::string room_key_hex;
    std::string room_passphrase;
    std::vector<std::array<uint8_t, 32>> allowed_pubkeys;
    std::vector<std::array<uint8_t, 32>> approved_pubkeys;
    bool has_owner_pubkey = false;
    std::array<uint8_t, 32> owner_pubkey{};
    bool require_peer_approval = false;
    bool allow_open_room = false;
    bool allow_insecure_signaling = false;
    std::string identity_file;
    bool allow_lan_fallback = false;
    bool enable_ipv6 = true;
    std::vector<std::string> stun_servers = {
        "stun.l.google.com:19302",
        "stun.cloudflare.com:3478",
    };
    std::string player_name;
    uint64_t steam_id = 0;
    bool auto_accept_invites = false;
    bool auto_send_invites = false;
    uint32_t auto_invite_delay_ms = 0;
    uint32_t auto_invite_retry_cooldown_ms = 0;
    uint32_t auto_invite_max_retries = 0;
    bool enable_overlay = true;
    bool found_ini = false;
    bool config_error = false;
    std::string config_error_msg;

    BridgeConfig() = default;
    BridgeConfig(const BridgeConfig&) = default;
    BridgeConfig& operator=(const BridgeConfig&) = default;
    BridgeConfig(BridgeConfig&& other) noexcept = default;
    BridgeConfig& operator=(BridgeConfig&& other) noexcept = default;
    ~BridgeConfig() {
        secure_zeroize_string(room_passphrase);
        secure_zeroize_string(room_key_hex);
    }
};

struct InboundMessage {
    uint64_t source_steam_id = 0;
    std::vector<uint8_t> bytes;
};

struct PeerEvent {
    uint64_t steam_id = 0;
    uint32_t app_id = 0;
    int32_t online = 0;
};

struct ReplayWindow {
    bool initialized = false;
    uint64_t highest = 0;
    uint64_t bits[32] = {}; // 2048-packet window

    bool accept_and_mark(uint64_t seq) {
        if (!initialized) {
            initialized = true;
            highest = seq;
            bits[0] = 1ULL;
            return true;
        }
        if (seq > highest) {
            uint64_t shift = seq - highest;
            if (shift >= 2048) {
                std::memset(bits, 0, sizeof(bits));
            } else {
                size_t word_shift = static_cast<size_t>(shift / 64);
                size_t bit_shift = static_cast<size_t>(shift % 64);
                for (int i = 31; i >= 0; --i) {
                    uint64_t val = 0;
                    if (i >= static_cast<int>(word_shift)) {
                        val = bits[i - word_shift] << bit_shift;
                        if (bit_shift != 0 && i >= static_cast<int>(word_shift) + 1) {
                            val |= bits[i - word_shift - 1] >> (64 - bit_shift);
                        }
                    }
                    bits[i] = val;
                }
            }
            highest = seq;
            bits[0] |= 1ULL;
            return true;
        }
        uint64_t delta = highest - seq;
        if (delta >= 2048) return false;
        size_t word = static_cast<size_t>(delta / 64);
        uint64_t mask = 1ULL << (delta % 64);
        if ((bits[word] & mask) != 0) return false;
        bits[word] |= mask;
        return true;
    }
};

struct PendingPathChallenge {
    std::array<uint8_t, 8> challenge{};
    osf::UdpEndpoint addr{};
    Clock::time_point sent_at{};
};

struct PendingStunProbe {
    osf::UdpEndpoint addr{};
    std::array<uint8_t, 12> tx_id{};
    Clock::time_point sent_at{};
};

struct WanPeer {
    std::string peer_id;
    std::string name;
    uint32_t app_id = 0;
    uint64_t primary_steam_id = 0;
    std::vector<uint64_t> steam_ids;
    std::vector<osf::UdpEndpoint> candidates;
    osf::UdpEndpoint direct_addr{};
    bool has_direct = false;
    Clock::time_point direct_last_seen{};
    Clock::time_point last_seen{};
    Clock::time_point last_hello_reply{};
    Clock::time_point last_reverse_probe{};
    Clock::time_point last_cand_punch_at{};
    Clock::time_point last_hs_init_rx{};
    Clock::time_point resp_started_at{};

    // Verified persistent Ed25519 identity
    bool has_identity = false;
    std::array<uint8_t, 32> remote_identity_pk{};
    std::array<uint8_t, 16> remote_hello_nonce{};
    uint64_t last_hello_ts = 0;

    // In-flight 3-step X25519/Ed25519 mutual handshake state
    bool has_pending_init = false;
    std::array<uint8_t, 32> init_eph_sk{};
    std::array<uint8_t, 32> init_eph_pk{};
    std::array<uint8_t, 16> init_nonce{};
    std::array<uint8_t, 16> init_target_hello_nonce{};

    bool has_pending_resp = false;
    std::array<uint8_t, 32> resp_th{};
    std::array<uint8_t, 32> resp_tx_key{};
    std::array<uint8_t, 32> resp_rx_key{};
    std::array<uint8_t, 32> resp_punch_key{};
    std::array<uint8_t, 32> resp_seal_fin_key{};
    Clock::time_point last_hs_attempt{};

    // Per-peer authenticated X25519 + ChaCha20-Poly1305 E2EE state
    bool has_e2ee = false;
    bool online_announced = false;
    std::array<uint8_t, 32> tx_key{};
    std::array<uint8_t, 32> rx_key{};
    std::array<uint8_t, 32> punch_key{};
    uint64_t tx_counter = 1;
    ReplayWindow rx_window{};
    uint64_t punch_tx_counter = 1;
    ReplayWindow punch_rx_window{};
    std::deque<PendingPathChallenge> pending_challenges;
    Clock::time_point unverified_ack_window_start{};
    uint32_t unverified_ack_window_count = 0;

    void zeroize_secrets() {
        secure_zeroize(init_eph_sk.data(), init_eph_sk.size());
        secure_zeroize(resp_tx_key.data(), resp_tx_key.size());
        secure_zeroize(resp_rx_key.data(), resp_rx_key.size());
        secure_zeroize(resp_punch_key.data(), resp_punch_key.size());
        secure_zeroize(resp_seal_fin_key.data(), resp_seal_fin_key.size());
        secure_zeroize(tx_key.data(), tx_key.size());
        secure_zeroize(rx_key.data(), rx_key.size());
        secure_zeroize(punch_key.data(), punch_key.size());
    }

    WanPeer() = default;
    WanPeer(const WanPeer&) = default;
    WanPeer& operator=(const WanPeer&) = default;
    WanPeer(WanPeer&& other) noexcept
        : peer_id(std::move(other.peer_id)),
          name(std::move(other.name)),
          app_id(other.app_id),
          primary_steam_id(other.primary_steam_id),
          steam_ids(std::move(other.steam_ids)),
          candidates(std::move(other.candidates)),
          direct_addr(other.direct_addr),
          has_direct(other.has_direct),
          direct_last_seen(other.direct_last_seen),
          last_seen(other.last_seen),
          last_hello_reply(other.last_hello_reply),
          last_reverse_probe(other.last_reverse_probe),
          last_hs_init_rx(other.last_hs_init_rx),
          resp_started_at(other.resp_started_at),
          has_identity(other.has_identity),
          remote_identity_pk(other.remote_identity_pk),
          remote_hello_nonce(other.remote_hello_nonce),
          last_hello_ts(other.last_hello_ts),
          has_pending_init(other.has_pending_init),
          init_eph_sk(other.init_eph_sk),
          init_eph_pk(other.init_eph_pk),
          init_nonce(other.init_nonce),
          init_target_hello_nonce(other.init_target_hello_nonce),
          has_pending_resp(other.has_pending_resp),
          resp_th(other.resp_th),
          resp_tx_key(other.resp_tx_key),
          resp_rx_key(other.resp_rx_key),
          resp_punch_key(other.resp_punch_key),
          resp_seal_fin_key(other.resp_seal_fin_key),
          last_hs_attempt(other.last_hs_attempt),
          has_e2ee(other.has_e2ee),
          online_announced(other.online_announced),
          tx_key(other.tx_key),
          rx_key(other.rx_key),
          punch_key(other.punch_key),
          tx_counter(other.tx_counter),
          rx_window(other.rx_window),
          punch_tx_counter(other.punch_tx_counter),
          punch_rx_window(other.punch_rx_window),
          pending_challenges(std::move(other.pending_challenges)),
          unverified_ack_window_start(other.unverified_ack_window_start),
          unverified_ack_window_count(other.unverified_ack_window_count) {
        other.zeroize_secrets();
        other.has_pending_init = false;
        other.has_pending_resp = false;
        other.has_e2ee = false;
    }
    WanPeer& operator=(WanPeer&& other) noexcept {
        if (this != &other) {
            zeroize_secrets();
            peer_id = std::move(other.peer_id);
            name = std::move(other.name);
            app_id = other.app_id;
            primary_steam_id = other.primary_steam_id;
            steam_ids = std::move(other.steam_ids);
            candidates = std::move(other.candidates);
            direct_addr = other.direct_addr;
            has_direct = other.has_direct;
            direct_last_seen = other.direct_last_seen;
            last_seen = other.last_seen;
            last_hello_reply = other.last_hello_reply;
            last_reverse_probe = other.last_reverse_probe;
            last_hs_init_rx = other.last_hs_init_rx;
            resp_started_at = other.resp_started_at;
            has_identity = other.has_identity;
            remote_identity_pk = other.remote_identity_pk;
            remote_hello_nonce = other.remote_hello_nonce;
            last_hello_ts = other.last_hello_ts;
            has_pending_init = other.has_pending_init;
            init_eph_sk = other.init_eph_sk;
            init_eph_pk = other.init_eph_pk;
            init_nonce = other.init_nonce;
            init_target_hello_nonce = other.init_target_hello_nonce;
            has_pending_resp = other.has_pending_resp;
            resp_th = other.resp_th;
            resp_tx_key = other.resp_tx_key;
            resp_rx_key = other.resp_rx_key;
            resp_punch_key = other.resp_punch_key;
            resp_seal_fin_key = other.resp_seal_fin_key;
            last_hs_attempt = other.last_hs_attempt;
            has_e2ee = other.has_e2ee;
            online_announced = other.online_announced;
            tx_key = other.tx_key;
            rx_key = other.rx_key;
            punch_key = other.punch_key;
            tx_counter = other.tx_counter;
            rx_window = other.rx_window;
            punch_tx_counter = other.punch_tx_counter;
            punch_rx_window = other.punch_rx_window;
            pending_challenges = std::move(other.pending_challenges);
            unverified_ack_window_start = other.unverified_ack_window_start;
            unverified_ack_window_count = other.unverified_ack_window_count;
            other.zeroize_secrets();
            other.has_pending_init = false;
            other.has_pending_resp = false;
            other.has_e2ee = false;
        }
        return *this;
    }
    ~WanPeer() { zeroize_secrets(); }
};

std::string trim_str(const std::string& s) {
    size_t a = 0;
    while (a < s.size() && std::isspace(static_cast<unsigned char>(s[a]))) ++a;
    size_t b = s.size();
    while (b > a && std::isspace(static_cast<unsigned char>(s[b - 1]))) --b;
    return s.substr(a, b - a);
}

bool is_valid_room_code(const std::string& code) {
    if (code.size() < 6 || code.size() > 32) return false;
    for (unsigned char c : code) {
        if (!std::isalnum(c)) return false;
    }
    return true;
}

bool is_valid_peer_id(const std::string& pid) {
    if (pid.size() != 8) return false;
    for (unsigned char c : pid) {
        if (!std::isalnum(c)) return false;
    }
    return true;
}

bool is_valid_reply_to(const std::string& r) {
    if (r.empty() || r.size() > 32) return false;
    for (unsigned char c : r) {
        if (!std::isalnum(c) && c != '-' && c != '_') return false;
    }
    return true;
}

bool is_valid_peer_candidate(const sockaddr_in& addr) {
    if (addr.sin_family != AF_INET) return false;
    if (ntohs(addr.sin_port) == 0) return false;
    uint32_t ip = ntohl(addr.sin_addr.s_addr);
    uint8_t a = static_cast<uint8_t>((ip >> 24) & 0xFF);
    uint8_t b = static_cast<uint8_t>((ip >> 16) & 0xFF);
    if (a == 0 || a == 127 || a >= 224) return false;
    if (a == 169 && b == 254) return false;
    return true;
}

uint64_t current_unix_secs_cpp() {
    auto now = std::chrono::system_clock::now().time_since_epoch();
    auto secs = std::chrono::duration_cast<std::chrono::seconds>(now).count();
    return secs > 0 ? static_cast<uint64_t>(secs) : 0;
}

bool is_ts_fresh_cpp(uint64_t ts_unix, uint64_t now_unix) {
    uint64_t diff = ts_unix > now_unix ? (ts_unix - now_unix) : (now_unix - ts_unix);
    return diff <= kMaxPresenceTsSkewSecs;
}

std::string to_lower_str(std::string s) {
    for (char& c : s) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return s;
}

std::string to_upper_str(std::string s) {
    for (char& c : s) {
        c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    }
    return s;
}

bool parse_bool_str(const std::string& raw, bool default_val) {
    std::string low = to_lower_str(trim_str(raw));
    if (low == "true" || low == "1" || low == "yes" || low == "on") return true;
    if (low == "false" || low == "0" || low == "no" || low == "off") return false;
    return default_val;
}

std::string hex_encode(const uint8_t* data, size_t len) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.resize(len * 2);
    for (size_t i = 0; i < len; ++i) {
        out[i * 2] = kHex[(data[i] >> 4) & 0x0F];
        out[i * 2 + 1] = kHex[data[i] & 0x0F];
    }
    return out;
}

int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

bool hex_decode(const std::string& hex, std::vector<uint8_t>& out) {
    if (hex.size() % 2 != 0) return false;
    out.clear();
    out.reserve(hex.size() / 2);
    for (size_t i = 0; i < hex.size(); i += 2) {
        int hi = hex_nibble(hex[i]);
        int lo = hex_nibble(hex[i + 1]);
        if (hi < 0 || lo < 0) return false;
        out.push_back(static_cast<uint8_t>((hi << 4) | lo));
    }
    return true;
}

bool parse_hex_32(const std::string& raw, std::array<uint8_t, 32>& out) {
    std::string clean = trim_str(raw);
    if (clean.compare(0, 7, "sha256:") == 0) clean = clean.substr(7);
    std::vector<uint8_t> bytes;
    if (!hex_decode(clean, bytes) || bytes.size() != 32) return false;
    std::memcpy(out.data(), bytes.data(), 32);
    return true;
}

bool ct_equal(const uint8_t* a, const uint8_t* b, size_t len) {
    uint8_t diff = 0;
    for (size_t i = 0; i < len; ++i) {
        diff |= static_cast<uint8_t>(a[i] ^ b[i]);
    }
    return diff == 0;
}

bool is_mqtt_signaling_str(const std::string& raw) {
    std::string low = to_lower_str(trim_str(raw));
    return low.empty() || low == "public" || low == "stun" || low == "auto" ||
           low.compare(0, 8, "mqtts://") == 0 || low.compare(0, 7, "mqtt://") == 0;
}

bool parse_endpoint_str(const std::string& raw,
                        const std::string& default_port,
                        bool default_tls,
                        ParsedEndpoint& out,
                        bool is_relay_signaling = false,
                        bool allow_insecure_opt_in = false) {
    osf_crypto::EndpointInfo info;
    std::string err;
    if (!osf_crypto::parse_endpoint_checked_cpp(
            raw, default_port, is_relay_signaling, default_tls, allow_insecure_opt_in, info, err)) {
        if (!err.empty()) {
            std::fprintf(stderr, "[OSF] Endpoint rejected ('%s'): %s\n", raw.c_str(), err.c_str());
        }
        return false;
    }
    out = ParsedEndpoint{};
    out.host = std::move(info.host);
    out.port = std::move(info.port);
    out.use_tls = info.use_tls;
    out.has_pin = info.has_pin;
    out.allow_insecure = info.allow_insecure;
    out.pin_sha256 = info.pin_sha256;
    return true;
}

std::vector<ParsedEndpoint> build_mqtt_broker_list(const std::string& server,
                                                   bool allow_insecure_opt_in) {
    std::vector<ParsedEndpoint> out;
    std::string low = to_lower_str(trim_str(server));
    if (!low.empty() && low != "public" && low != "stun" && low != "auto") {
        // ZERO silent fallback to public brokers when a custom broker is configured (OSF-009)
        ParsedEndpoint ep;
        std::string def_port = (low.compare(0, 7, "mqtt://") == 0) ? "1883" : "8883";
        bool def_tls = (low.compare(0, 7, "mqtt://") != 0);
        if (parse_endpoint_str(server, def_port, def_tls, ep, false, allow_insecure_opt_in)) {
            out.push_back(std::move(ep));
        }
        return out;
    }

    const char* defaults[] = {
        "mqtts://broker.emqx.io:8883",
        "mqtts://broker.hivemq.com:8883",
        "mqtts://test.mosquitto.org:8886",
    };
    for (const char* d : defaults) {
        ParsedEndpoint ep;
        if (parse_endpoint_str(d, "8883", true, ep, false, allow_insecure_opt_in)) {
            out.push_back(std::move(ep));
        }
    }
    return out;
}

uint64_t normalize_steam_id(uint64_t raw) {
    if (raw == 0) return 0;
    if (raw < 0x100000000ULL) {
        return 0x0110000100000000ULL | raw;
    }
    return raw;
}

std::string get_dll_dir() {
#if defined(_WIN32)
    HMODULE hm = nullptr;
    if (GetModuleHandleExA(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            reinterpret_cast<LPCSTR>(&get_dll_dir),
            &hm)) {
        char buf[MAX_PATH] = {};
        DWORD n = GetModuleFileNameA(hm, buf, MAX_PATH);
        if (n > 0 && n < MAX_PATH) {
            std::string p(buf, n);
            size_t slash = p.find_last_of("\\/");
            if (slash != std::string::npos) {
                return p.substr(0, slash + 1);
            }
        }
    }
#else
    Dl_info info{};
    if (dladdr(reinterpret_cast<const void*>(&get_dll_dir), &info) != 0 && info.dli_fname) {
        std::string p(info.dli_fname);
        size_t slash = p.find_last_of('/');
        if (slash != std::string::npos) {
            return p.substr(0, slash + 1);
        }
    }
#endif
    return {};
}

uint32_t parse_u32_clamped(const std::string& val, uint32_t fallback, uint32_t max_val) {
    std::string t = trim_str(val);
    if (t.empty()) return fallback;
    for (unsigned char c : t) {
        if (c < '0' || c > '9') return fallback;
    }
    try {
        unsigned long long parsed = std::stoull(t);
        if (parsed > max_val) return max_val;
        return static_cast<uint32_t>(parsed);
    } catch (...) {
        return fallback;
    }
}

void parse_ini_content(const std::string& content, BridgeConfig& cfg) {
    std::istringstream stream(content);
    std::string line;
    std::string section;
    while (std::getline(stream, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        std::string pre = trim_str(line);
        if (pre.empty() || pre.front() == '#' || pre.front() == ';') continue;

        if (pre.front() == '[' && pre.back() == ']') {
            section = to_lower_str(trim_str(pre.substr(1, pre.size() - 2)));
            continue;
        }
        size_t eq = pre.find('=');
        if (eq == std::string::npos) continue;
        std::string key = to_lower_str(trim_str(pre.substr(0, eq)));
        std::string raw_val = pre.substr(eq + 1);
        // Preserve `#` and `;` inside RoomPassphrase values (1:1 parity with Rust OsfConfig).
        bool keep_comments = (section == "networking" && key == "roompassphrase");
        if (!keep_comments) {
            size_t cpos = raw_val.find_first_of("#;");
            if (cpos != std::string::npos) raw_val = raw_val.substr(0, cpos);
        }
        std::string val = trim_str(raw_val);

        try {
            if (section == "game" && key == "realappid") {
                cfg.real_app_id = static_cast<uint32_t>(std::stoul(val));
            } else if ((section == "game" && key == "playername") ||
                       (section == "player" && (key == "name" || key == "playername"))) {
                cfg.player_name = val;
            } else if ((section == "game" && key == "steamid") ||
                       (section == "player" && key == "steamid")) {
                cfg.steam_id = normalize_steam_id(std::stoull(val));
            } else if (section == "networking" && key == "tunnelappid") {
                cfg.tunnel_app_id = static_cast<uint32_t>(std::stoul(val));
            } else if (section == "networking" && key == "mode") {
                cfg.mode = to_lower_str(val);
            } else if ((section == "networking" && key == "roomcode") ||
                       (section == "room" && key == "code")) {
                cfg.room_code = to_upper_str(val);
            } else if (section == "networking" && key == "signalingserver") {
                if (!val.empty()) cfg.signaling_server = trim_str(val);
            } else if (section == "networking" && key == "relayserver") {
                if (!val.empty()) cfg.relay_server = trim_str(val);
            } else if (section == "networking" && key == "roomkey") {
                std::string rk = trim_str(val);
                if (!rk.empty()) {
                    std::array<uint8_t, 32> parsed{};
                    if (!parse_hex_32(rk, parsed)) {
                        cfg.config_error = true;
                        cfg.config_error_msg = "malformed RoomKey hex";
                    } else {
                        secure_zeroize(parsed.data(), parsed.size());
                    }
                }
                cfg.room_key_hex = std::move(rk);
            } else if (section == "networking" && key == "roompassphrase") {
                cfg.room_passphrase = std::move(val);
            } else if (section == "networking" && key == "allowedpubkeys") {
                cfg.allowed_pubkeys.clear();
                size_t start = 0;
                while (start <= val.size()) {
                    size_t comma = val.find(',', start);
                    std::string item = trim_str(
                        comma == std::string::npos ? val.substr(start)
                                                   : val.substr(start, comma - start));
                    std::array<uint8_t, 32> pk{};
                    if (!item.empty()) {
                        if (osf_crypto::parse_hex_fixed(item, pk.data(), 32)) {
                            cfg.allowed_pubkeys.push_back(pk);
                        } else {
                            cfg.config_error = true;
                            cfg.config_error_msg = "malformed AllowedPubkeys entry";
                        }
                    }
                    if (comma == std::string::npos) break;
                    start = comma + 1;
                }
            } else if (section == "networking" && key == "approvedpubkeys") {
                cfg.approved_pubkeys.clear();
                size_t start = 0;
                while (start <= val.size()) {
                    size_t comma = val.find(',', start);
                    std::string item = trim_str(
                        comma == std::string::npos ? val.substr(start)
                                                   : val.substr(start, comma - start));
                    std::array<uint8_t, 32> pk{};
                    if (!item.empty()) {
                        if (osf_crypto::parse_hex_fixed(item, pk.data(), 32)) {
                            cfg.approved_pubkeys.push_back(pk);
                        } else {
                            cfg.config_error = true;
                            cfg.config_error_msg = "malformed ApprovedPubkeys entry";
                        }
                    }
                    if (comma == std::string::npos) break;
                    start = comma + 1;
                }
            } else if (section == "networking" && key == "ownerpubkey") {
                std::array<uint8_t, 32> pk{};
                if (!val.empty()) {
                    if (osf_crypto::parse_hex_fixed(val, pk.data(), 32)) {
                        cfg.owner_pubkey = pk;
                        cfg.has_owner_pubkey = true;
                    } else {
                        cfg.config_error = true;
                        cfg.config_error_msg = "malformed OwnerPubkey hex";
                    }
                }
            } else if (section == "networking" && key == "requirepeerapproval") {
                cfg.require_peer_approval = parse_bool_str(val, cfg.require_peer_approval);
            } else if (section == "networking" && key == "allowopenroom") {
                cfg.allow_open_room = parse_bool_str(val, cfg.allow_open_room);
            } else if (section == "networking" && key == "allowinsecuresignaling") {
                cfg.allow_insecure_signaling = parse_bool_str(val, cfg.allow_insecure_signaling);
            } else if (section == "networking" && key == "identityfile") {
                cfg.identity_file = trim_str(val);
            } else if (section == "networking" && key == "allowlanfallback") {
                cfg.allow_lan_fallback = parse_bool_str(val, cfg.allow_lan_fallback);
            } else if ((section == "networking" || section.empty()) &&
                       (key == "enableipv6" || key == "enable_ipv6")) {
                cfg.enable_ipv6 = parse_bool_str(val, cfg.enable_ipv6);
            } else if (section == "networking" && key == "stunservers") {
                std::vector<std::string> list;
                size_t start = 0;
                while (start <= val.size()) {
                    size_t comma = val.find(',', start);
                    std::string item = trim_str(
                        comma == std::string::npos ? val.substr(start)
                                                   : val.substr(start, comma - start));
                    if (!item.empty()) list.push_back(item);
                    if (comma == std::string::npos) break;
                    start = comma + 1;
                }
                if (!list.empty()) cfg.stun_servers = std::move(list);
            } else if (key == "autoacceptinvites" &&
                       (section == "networking" || section == "game" ||
                        section == "compatibility" || section == "overlay" || section.empty())) {
                cfg.auto_accept_invites = parse_bool_str(val, cfg.auto_accept_invites);
            } else if (key == "autosendinvites" &&
                       (section == "networking" || section == "game" ||
                        section == "compatibility" || section == "overlay" || section.empty())) {
                cfg.auto_send_invites = parse_bool_str(val, cfg.auto_send_invites);
            } else if (key == "autoinvitedelayms" &&
                       (section == "networking" || section == "game" ||
                        section == "compatibility" || section == "overlay" || section.empty())) {
                cfg.auto_invite_delay_ms = parse_u32_clamped(val, cfg.auto_invite_delay_ms, 60000);
            } else if (key == "autoinviteretrycooldownms" &&
                       (section == "networking" || section == "game" ||
                        section == "compatibility" || section == "overlay" || section.empty())) {
                cfg.auto_invite_retry_cooldown_ms =
                    parse_u32_clamped(val, cfg.auto_invite_retry_cooldown_ms, 120000);
            } else if (key == "autoinvitemaxretries" &&
                       (section == "networking" || section == "game" ||
                        section == "compatibility" || section == "overlay" || section.empty())) {
                cfg.auto_invite_max_retries =
                    parse_u32_clamped(val, cfg.auto_invite_max_retries, 10);
            } else if (key == "enableoverlay" &&
                       (section == "overlay" || section == "compatibility" ||
                        section == "game" || section.empty())) {
                cfg.enable_overlay = parse_bool_str(val, cfg.enable_overlay);
            }
        } catch (...) {
        }
    }
}

std::vector<std::string> build_ini_candidates(const std::string& explicit_path, const char* program_dir) {
    std::vector<std::string> candidates;
    if (!explicit_path.empty()) candidates.emplace_back(explicit_path);
    if (const char* env_cfg = std::getenv("OSF_CONFIG"); env_cfg && env_cfg[0]) {
        candidates.emplace_back(env_cfg);
    }
    std::string dll_dir = get_dll_dir();
    if (!dll_dir.empty()) candidates.push_back(dll_dir + "openspacefix.ini");
    if (program_dir && program_dir[0]) {
        std::string pd(program_dir);
        if (pd.back() != '\\' && pd.back() != '/') pd.push_back('/');
        candidates.push_back(pd + "openspacefix.ini");
    }
    candidates.emplace_back("openspacefix.ini");
    return candidates;
}

bool find_readable_ini(const std::string& explicit_path,
                       const char* program_dir,
                       std::string& out_path,
                       std::string& out_raw) {
    for (const auto& path : build_ini_candidates(explicit_path, program_dir)) {
        std::ifstream file(path, std::ios::binary);
        if (!file.is_open()) continue;
        out_path = path;
        out_raw.assign(std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>());
        return true;
    }
    out_path.clear();
    out_raw.clear();
    return false;
}

void apply_env_overrides(BridgeConfig& cfg) {
    if (const char* v = std::getenv("OSF_APP_ID"); v && v[0]) {
        try { cfg.real_app_id = static_cast<uint32_t>(std::stoul(v)); } catch (...) {}
    }
    if (const char* v = std::getenv("OSF_PLAYER_NAME"); v && v[0]) cfg.player_name = v;
    if (const char* v = std::getenv("OSF_STEAM_ID"); v && v[0]) {
        try { cfg.steam_id = normalize_steam_id(std::stoull(v)); } catch (...) {}
    }
    if (const char* v = std::getenv("OSF_ROOM_CODE"); v && v[0]) cfg.room_code = to_upper_str(trim_str(v));
    if (const char* v = std::getenv("OSF_MODE"); v && v[0]) cfg.mode = to_lower_str(trim_str(v));
    if (const char* v = std::getenv("OSF_SIGNAL_SERVER"); v && v[0]) cfg.signaling_server = trim_str(v);
    if (const char* v = std::getenv("OSF_RELAY_SERVER"); v && v[0]) cfg.relay_server = trim_str(v);
    if (const char* v = std::getenv("OSF_ROOM_KEY"); v && v[0]) cfg.room_key_hex = trim_str(v);
    if (const char* v = std::getenv("OSF_ROOM_PASSPHRASE"); v && v[0]) cfg.room_passphrase = trim_str(v);
    if (const char* v = std::getenv("OSF_IDENTITY_FILE"); v && v[0]) cfg.identity_file = trim_str(v);
    if (const char* v = std::getenv("OSF_REQUIRE_PEER_APPROVAL"); v && v[0]) {
        cfg.require_peer_approval = parse_bool_str(v, cfg.require_peer_approval);
    }
    if (const char* v = std::getenv("OSF_ALLOW_OPEN_ROOM"); v && v[0]) {
        cfg.allow_open_room = parse_bool_str(v, cfg.allow_open_room);
    }
    if (const char* v = std::getenv("OSF_ALLOW_INSECURE_SIGNALING"); v && v[0]) {
        cfg.allow_insecure_signaling = parse_bool_str(v, cfg.allow_insecure_signaling);
    }
    if (const char* v = std::getenv("OSF_OWNER_PUBKEY"); v && v[0]) {
        std::array<uint8_t, 32> pk{};
        if (osf_crypto::parse_hex_fixed(v, pk.data(), 32)) {
            cfg.owner_pubkey = pk;
            cfg.has_owner_pubkey = true;
        } else {
            cfg.config_error = true;
            cfg.config_error_msg = "malformed OSF_OWNER_PUBKEY hex";
        }
    }
    if (!cfg.room_key_hex.empty()) {
        std::array<uint8_t, 32> rk{};
        if (!parse_hex_32(cfg.room_key_hex, rk)) {
            cfg.config_error = true;
            cfg.config_error_msg = "malformed RoomKey/OSF_ROOM_KEY hex";
        } else {
            secure_zeroize(rk.data(), rk.size());
        }
    }
    if (const char* v = std::getenv("OSF_ALLOW_LAN_FALLBACK"); v && v[0]) {
        cfg.allow_lan_fallback = parse_bool_str(v, cfg.allow_lan_fallback);
    }
    if (const char* v = std::getenv("OSF_AUTO_ACCEPT_INVITES"); v && v[0]) {
        cfg.auto_accept_invites = parse_bool_str(v, cfg.auto_accept_invites);
    }
    if (const char* v = std::getenv("OSF_AUTO_SEND_INVITES"); v && v[0]) {
        cfg.auto_send_invites = parse_bool_str(v, cfg.auto_send_invites);
    }
    if (const char* v = std::getenv("OSF_AUTO_INVITE_DELAY_MS"); v && v[0]) {
        cfg.auto_invite_delay_ms = parse_u32_clamped(v, cfg.auto_invite_delay_ms, 60000);
    }
    if (const char* v = std::getenv("OSF_AUTO_INVITE_RETRY_COOLDOWN_MS"); v && v[0]) {
        cfg.auto_invite_retry_cooldown_ms =
            parse_u32_clamped(v, cfg.auto_invite_retry_cooldown_ms, 120000);
    }
    if (const char* v = std::getenv("OSF_AUTO_INVITE_MAX_RETRIES"); v && v[0]) {
        cfg.auto_invite_max_retries = parse_u32_clamped(v, cfg.auto_invite_max_retries, 10);
    }
    if (const char* v = std::getenv("OSF_DISABLE_OVERLAY"); v && v[0]) {
        if (parse_bool_str(v, false)) cfg.enable_overlay = false;
    }
}

BridgeConfig load_bridge_config(const char* explicit_path,
                                const char* program_dir,
                                std::string* out_ini_path = nullptr,
                                std::string* out_ini_raw = nullptr) {
    BridgeConfig cfg;
    std::string found_path;
    std::string raw;
    if (find_readable_ini(explicit_path ? explicit_path : "", program_dir, found_path, raw)) {
        cfg.found_ini = true;
        parse_ini_content(raw, cfg);
    }
    if (out_ini_path) *out_ini_path = std::move(found_path);
    if (out_ini_raw) *out_ini_raw = std::move(raw);
    else secure_zeroize_string(raw);
    apply_env_overrides(cfg);
    return cfg;
}

std::string json_escape(const std::string& in) {
    std::string out;
    out.reserve(in.size() + 8);
    for (unsigned char c : in) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
        }
    }
    return out;
}

size_t find_json_key(const std::string& json, const std::string& key, size_t start = 0) {
    std::string needle = "\"" + key + "\"";
    bool in_str = false;
    bool escaped = false;
    for (size_t i = start; i < json.size(); ++i) {
        char c = json[i];
        if (escaped) {
            escaped = false;
            continue;
        }
        if (in_str) {
            if (c == '\\') escaped = true;
            else if (c == '"') in_str = false;
            continue;
        }
        if (c == '"') {
            if (json.compare(i, needle.size(), needle) == 0) {
                size_t after = i + needle.size();
                while (after < json.size() && std::isspace(static_cast<unsigned char>(json[after]))) ++after;
                if (after < json.size() && json[after] == ':') {
                    ++after;
                    while (after < json.size() && std::isspace(static_cast<unsigned char>(json[after]))) ++after;
                    return after;
                }
            }
            in_str = true;
        }
    }
    return std::string::npos;
}

bool extract_json_string(const std::string& json, const std::string& key, std::string& out) {
    size_t pos = find_json_key(json, key);
    if (pos == std::string::npos || pos >= json.size() || json[pos] != '"') return false;
    ++pos;
    out.clear();
    while (pos < json.size()) {
        char c = json[pos++];
        if (c == '"') return true;
        if (c == '\\' && pos < json.size()) {
            char esc = json[pos++];
            switch (esc) {
                case '"': out.push_back('"'); break;
                case '\\': out.push_back('\\'); break;
                case '/': out.push_back('/'); break;
                case 'b': out.push_back('\b'); break;
                case 'f': out.push_back('\f'); break;
                case 'n': out.push_back('\n'); break;
                case 'r': out.push_back('\r'); break;
                case 't': out.push_back('\t'); break;
                default: out.push_back(esc); break;
            }
        } else {
            out.push_back(c);
        }
    }
    return false;
}

bool extract_json_u64(const std::string& json, const std::string& key, uint64_t& out) {
    size_t pos = find_json_key(json, key);
    if (pos == std::string::npos || pos >= json.size()) return false;
    if (!std::isdigit(static_cast<unsigned char>(json[pos]))) return false;
    errno = 0;
    const char* start = json.c_str() + pos;
    char* end = nullptr;
    unsigned long long v = std::strtoull(start, &end, 10);
    if (errno == ERANGE || end == start) return false;
    out = static_cast<uint64_t>(v);
    return true;
}

std::vector<uint64_t> extract_json_u64_array(const std::string& json, const std::string& key) {
    std::vector<uint64_t> res;
    size_t pos = find_json_key(json, key);
    if (pos == std::string::npos || pos >= json.size() || json[pos] != '[') return res;
    ++pos;
    while (pos < json.size() && json[pos] != ']' && res.size() < kMaxJsonU64ArrayLen) {
        if (std::isdigit(static_cast<unsigned char>(json[pos]))) {
            errno = 0;
            const char* start = json.c_str() + pos;
            char* end = nullptr;
            unsigned long long v = std::strtoull(start, &end, 10);
            if (errno != ERANGE && end > start) {
                res.push_back(static_cast<uint64_t>(v));
                pos = static_cast<size_t>(end - json.c_str());
                continue;
            }
        }
        ++pos;
    }
    return res;
}

std::vector<std::string> extract_json_string_array(const std::string& json, const std::string& key) {
    std::vector<std::string> res;
    size_t pos = find_json_key(json, key);
    if (pos == std::string::npos || pos >= json.size() || json[pos] != '[') return res;
    ++pos;
    while (pos < json.size() && json[pos] != ']') {
        if (json[pos] == '"') {
            ++pos;
            std::string item;
            while (pos < json.size() && json[pos] != '"') {
                if (json[pos] == '\\' && pos + 1 < json.size()) ++pos;
                item.push_back(json[pos++]);
            }
            if (pos < json.size() && json[pos] == '"') ++pos;
            res.push_back(item);
        } else {
            ++pos;
        }
    }
    return res;
}

void close_sock(osf_sock_t& s) {
    if (s != kInvalidSock) {
#if defined(_WIN32)
        closesocket(s);
#else
        close(s);
#endif
        s = kInvalidSock;
    }
}

void set_nonblocking(osf_sock_t s) {
#if defined(_WIN32)
    u_long nb = 1;
    ioctlsocket(s, FIONBIO, &nb);
#else
    int flags = fcntl(s, F_GETFL, 0);
    if (flags >= 0) fcntl(s, F_SETFL, flags | O_NONBLOCK);
#endif
}

bool would_block_err() {
#if defined(_WIN32)
    int err = WSAGetLastError();
    return err == WSAEWOULDBLOCK || err == WSAEINPROGRESS || err == WSAEALREADY;
#else
    return errno == EWOULDBLOCK || errno == EAGAIN || errno == EINPROGRESS;
#endif
}

bool resolve_host_port(const std::string& host, const std::string& port, sockaddr_in& out_addr) {
    if (host.empty() || port.empty()) return false;
    addrinfo hints{};
    hints.ai_family = AF_INET;
    addrinfo* res = nullptr;
    if (getaddrinfo(host.c_str(), port.c_str(), &hints, &res) != 0 || !res) return false;
    std::memcpy(&out_addr, res->ai_addr, sizeof(sockaddr_in));
    freeaddrinfo(res);
    return true;
}

bool resolve_host_port_str(const std::string& hostport, sockaddr_in& out_addr) {
    ParsedEndpoint ep;
    if (!parse_endpoint_str(hostport, "39660", false, ep, false, true)) return false;
    return resolve_host_port(ep.host, ep.port, out_addr);
}

bool is_sockaddr_loopback(const sockaddr_in& addr) {
    uint32_t ip_h = ntohl(addr.sin_addr.s_addr);
    return (ip_h >> 24) == 127;
}

bool parse_ipv4_port(const std::string& s, sockaddr_in& out) {
    size_t colon = s.rfind(':');
    if (colon == std::string::npos) return false;
    std::string ip = s.substr(0, colon);
    int port = std::atoi(s.substr(colon + 1).c_str());
    if (port <= 0 || port > 65535) return false;
    std::memset(&out, 0, sizeof(out));
    out.sin_family = AF_INET;
    out.sin_port = htons(static_cast<uint16_t>(port));
    return inet_pton(AF_INET, ip.c_str(), &out.sin_addr) == 1;
}

bool resolve_host_port_v6(const std::string& host, const std::string& port, sockaddr_in6& out_addr) {
    if (host.empty() || port.empty()) return false;
    addrinfo hints{};
    hints.ai_family = AF_INET6;
    addrinfo* res = nullptr;
    if (getaddrinfo(host.c_str(), port.c_str(), &hints, &res) != 0 || !res) return false;
    std::memcpy(&out_addr, res->ai_addr, sizeof(sockaddr_in6));
    freeaddrinfo(res);
    return true;
}

bool resolve_host_port_str_v6(const std::string& hostport, osf::UdpEndpoint& out_ep) {
    ParsedEndpoint ep;
    if (!parse_endpoint_str(hostport, "39660", false, ep, false, true)) return false;
    sockaddr_in6 sa6{};
    if (!resolve_host_port_v6(ep.host, ep.port, sa6)) return false;
    out_ep = osf::UdpEndpoint::from_v6(sa6);
    return true;
}

std::string detect_global_ipv6() {
    osf_sock_t probe = socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP);
    if (probe == kInvalidSock) return {};
    sockaddr_in6 remote{};
    remote.sin6_family = AF_INET6;
    remote.sin6_port = htons(80);
    if (inet_pton(AF_INET6, "2606:4700:4700::1111", &remote.sin6_addr) != 1) {
        close_sock(probe);
        return {};
    }
    std::string result;
    if (osf_tcp_connect(probe, reinterpret_cast<const sockaddr*>(&remote), sizeof(remote)) == 0) {
        sockaddr_in6 local{};
#if defined(_WIN32)
        int len = sizeof(local);
#else
        socklen_t len = sizeof(local);
#endif
        if (getsockname(probe, reinterpret_cast<sockaddr*>(&local), &len) == 0 &&
            osf::is_global_unicast_ipv6_addr(local.sin6_addr)) {
            char ip[INET6_ADDRSTRLEN] = {};
            if (inet_ntop(AF_INET6, &local.sin6_addr, ip, sizeof(ip))) {
                result = "[" + std::string(ip) + "]";
            }
        }
    }
    close_sock(probe);
    return result;
}

std::string detect_lan_ipv4() {
    osf_sock_t probe = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (probe == kInvalidSock) return {};
    sockaddr_in remote{};
    remote.sin_family = AF_INET;
    remote.sin_port = htons(80);
    inet_pton(AF_INET, "8.8.8.8", &remote.sin_addr);
    std::string result;
    if (osf_tcp_connect(probe, reinterpret_cast<const sockaddr*>(&remote), sizeof(remote)) == 0) {
        sockaddr_in local{};
#if defined(_WIN32)
        int len = sizeof(local);
#else
        socklen_t len = sizeof(local);
#endif
        if (getsockname(probe, reinterpret_cast<sockaddr*>(&local), &len) == 0) {
            char ip[INET_ADDRSTRLEN] = {};
            if (inet_ntop(AF_INET, &local.sin_addr, ip, sizeof(ip))) {
                result = ip;
            }
        }
    }
    close_sock(probe);
    return result;
}

// MQTT v3.1.1 packet builders
void mqtt_encode_rem_len(size_t len, std::vector<uint8_t>& out) {
    do {
        uint8_t byte = static_cast<uint8_t>(len % 128);
        len /= 128;
        if (len > 0) byte |= 0x80;
        out.push_back(byte);
    } while (len > 0);
}

void mqtt_push_str(std::vector<uint8_t>& out, const std::string& s) {
    uint16_t len = static_cast<uint16_t>((std::min)(s.size(), size_t(65535)));
    out.push_back(static_cast<uint8_t>(len >> 8));
    out.push_back(static_cast<uint8_t>(len & 0xFF));
    out.insert(out.end(), s.begin(), s.begin() + len);
}

std::vector<uint8_t> mqtt_build_connect(const std::string& client_id, uint16_t keepalive) {
    std::vector<uint8_t> payload;
    mqtt_push_str(payload, "MQTT");
    payload.push_back(4);
    payload.push_back(0x02);
    payload.push_back(static_cast<uint8_t>(keepalive >> 8));
    payload.push_back(static_cast<uint8_t>(keepalive & 0xFF));
    mqtt_push_str(payload, client_id);

    std::vector<uint8_t> pkt;
    pkt.push_back(0x10);
    mqtt_encode_rem_len(payload.size(), pkt);
    pkt.insert(pkt.end(), payload.begin(), payload.end());
    return pkt;
}

std::vector<uint8_t> mqtt_build_subscribe(uint16_t packet_id, const std::vector<std::string>& topics) {
    std::vector<uint8_t> payload;
    payload.push_back(static_cast<uint8_t>(packet_id >> 8));
    payload.push_back(static_cast<uint8_t>(packet_id & 0xFF));
    for (const auto& t : topics) {
        mqtt_push_str(payload, t);
        payload.push_back(0x00);
    }
    std::vector<uint8_t> pkt;
    pkt.push_back(0x82);
    mqtt_encode_rem_len(payload.size(), pkt);
    pkt.insert(pkt.end(), payload.begin(), payload.end());
    return pkt;
}

std::vector<uint8_t> mqtt_build_publish(const std::string& topic, const std::string& body) {
    std::vector<uint8_t> payload;
    mqtt_push_str(payload, topic);
    payload.insert(payload.end(), body.begin(), body.end());

    std::vector<uint8_t> pkt;
    pkt.push_back(0x30);
    mqtt_encode_rem_len(payload.size(), pkt);
    pkt.insert(pkt.end(), payload.begin(), payload.end());
    return pkt;
}

#if defined(OSF_HAS_MBEDTLS)

void ensure_psa_initialized() {
    static std::once_flag flag;
    std::call_once(flag, []() {
        (void)psa_crypto_init();
    });
}

bool sha256_bytes(const uint8_t* data, size_t len, uint8_t out[32]) {
    return mbedtls_sha256(data, len, out, 0) == 0;
}

bool hkdf_sha256(const uint8_t* salt, size_t salt_len,
                 const uint8_t* ikm, size_t ikm_len,
                 const uint8_t* info, size_t info_len,
                 uint8_t* out, size_t out_len) {
    const mbedtls_md_info_t* md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    if (!md) return false;
    return mbedtls_hkdf(md, salt, salt_len, ikm, ikm_len, info, info_len, out, out_len) == 0;
}

bool hmac_sha256_tag16(const uint8_t* key, size_t key_len,
                       const uint8_t* prefix, size_t prefix_len,
                       const uint8_t* header, size_t header_len,
                       const uint8_t* payload, size_t payload_len,
                       uint8_t out_tag[16]) {
    const mbedtls_md_info_t* md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    if (!md) return false;
    mbedtls_md_context_t ctx;
    mbedtls_md_init(&ctx);
    uint8_t full[32] = {};
    bool ok = mbedtls_md_setup(&ctx, md, 1) == 0 &&
              mbedtls_md_hmac_starts(&ctx, key, key_len) == 0 &&
              mbedtls_md_hmac_update(&ctx, prefix, prefix_len) == 0 &&
              mbedtls_md_hmac_update(&ctx, header, header_len) == 0 &&
              (payload_len == 0 || mbedtls_md_hmac_update(&ctx, payload, payload_len) == 0) &&
              mbedtls_md_hmac_finish(&ctx, full) == 0;
    mbedtls_md_free(&ctx);
    if (ok) std::memcpy(out_tag, full, 16);
    mbedtls_platform_zeroize(full, sizeof(full));
    return ok;
}

bool chachapoly_seal(const uint8_t key[32],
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

bool chachapoly_open(const uint8_t key[32],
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

// 1:1 mirror of crates/osf-core/src/mqtt_crypto.rs (Argon2id m=19456 KiB, t=2, p=1)
bool derive_manual_room_key_cpp(const std::string& room_code,
                                const std::string& passphrase,
                                std::array<uint8_t, 32>& out) {
    return osf_crypto::derive_room_key_argon2id_cpp(room_code, passphrase, out);
}

std::string get_identity_base_dir() {
#if defined(_WIN32)
    if (const char* appdata = std::getenv("APPDATA"); appdata && appdata[0]) {
        return std::string(appdata) + "\\OpenSpaceFix";
    }
#else
    if (const char* home = std::getenv("HOME"); home && home[0]) {
        return std::string(home) + "/.config/OpenSpaceFix";
    }
#endif
    std::string dll_dir = get_dll_dir();
    if (!dll_dir.empty()) {
        std::string p = dll_dir + "steam_settings";
        while (!p.empty() && (p.back() == '\\' || p.back() == '/')) p.pop_back();
        return p;
    }
    return ".";
}

bool has_path_traversal_segment(const std::string& p) {
    size_t i = 0;
    while (i < p.size()) {
        while (i < p.size() && (p[i] == '\\' || p[i] == '/')) ++i;
        size_t start = i;
        while (i < p.size() && p[i] != '\\' && p[i] != '/') ++i;
        if (i - start == 2 && p[start] == '.' && p[start + 1] == '.') return true;
    }
    return false;
}

std::string normalize_cmp_path(std::string p) {
#if defined(_WIN32)
    for (char& c : p) {
        if (c == '/') c = '\\';
        else c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    while (p.size() > 3 && p.back() == '\\') p.pop_back();
#else
    while (p.size() > 1 && p.back() == '/') p.pop_back();
#endif
    return p;
}

bool is_path_strictly_inside_dir(const std::string& target, const std::string& base_dir) {
    std::string t = normalize_cmp_path(target);
    std::string b = normalize_cmp_path(base_dir);
    if (t.size() <= b.size() + 1) return false;
#if defined(_WIN32)
    const char sep = '\\';
#else
    const char sep = '/';
#endif
    if (b.back() != sep) b.push_back(sep);
    return t.compare(0, b.size(), b) == 0;
}

bool resolve_safe_identity_key_path(const std::string& explicit_path, std::string& out_path) {
    std::string base_dir = get_identity_base_dir();
#if defined(_WIN32)
    const char sep = '\\';
#else
    const char sep = '/';
#endif
    if (explicit_path.empty()) {
        if (base_dir == ".") {
            out_path = "osf_identity.key";
        } else {
            out_path = base_dir + sep +
#if defined(_WIN32)
                       (std::getenv("APPDATA") ? "vlan_identity.key" : "osf_identity.key");
#else
                       (std::getenv("HOME") ? "vlan_identity.key" : "osf_identity.key");
#endif
        }
        return true;
    }

    for (unsigned char c : explicit_path) {
        if (c < 0x20 || c == 0x7F) return false;
    }
    if (explicit_path.size() >= 2 &&
        ((explicit_path[0] == '\\' && explicit_path[1] == '\\') ||
         (explicit_path[0] == '/' && explicit_path[1] == '/'))) {
        return false; // Reject UNC / device paths
    }
    if (has_path_traversal_segment(explicit_path)) return false;

    size_t colon_pos = explicit_path.find(':');
#if defined(_WIN32)
    if (colon_pos != std::string::npos) {
        bool drive_prefix = (colon_pos == 1 && explicit_path.size() >= 3 &&
                             std::isalpha(static_cast<unsigned char>(explicit_path[0])) &&
                             (explicit_path[2] == '\\' || explicit_path[2] == '/'));
        if (!drive_prefix || explicit_path.find(':', 2) != std::string::npos) {
            return false; // Reject NTFS alternate data streams or weird colons
        }
    }
    bool is_abs = (explicit_path.size() >= 3 &&
                   std::isalpha(static_cast<unsigned char>(explicit_path[0])) &&
                   explicit_path[1] == ':' &&
                   (explicit_path[2] == '\\' || explicit_path[2] == '/'));
    std::string candidate = is_abs ? explicit_path : (base_dir + sep + explicit_path);
    char full_base[MAX_PATH] = {};
    char full_target[MAX_PATH] = {};
    DWORD nb = GetFullPathNameA(base_dir.c_str(), MAX_PATH, full_base, nullptr);
    DWORD nt = GetFullPathNameA(candidate.c_str(), MAX_PATH, full_target, nullptr);
    if (nb == 0 || nb >= MAX_PATH || nt == 0 || nt >= MAX_PATH) return false;
    if (!is_path_strictly_inside_dir(full_target, full_base)) return false;
    out_path.assign(full_target, nt);
    return true;
#else
    if (colon_pos != std::string::npos) return false;
    std::string candidate = (!explicit_path.empty() && explicit_path[0] == '/')
                                ? explicit_path
                                : (base_dir + sep + explicit_path);
    char real_base[4096] = {};
    if (!::realpath(base_dir.c_str(), real_base)) return false;
    size_t slash = candidate.find_last_of('/');
    if (slash == std::string::npos) return false;
    std::string parent = (slash == 0) ? "/" : candidate.substr(0, slash);
    std::string fname = candidate.substr(slash + 1);
    if (fname.empty() || fname == "." || fname == "..") return false;
    char real_parent[4096] = {};
    if (!::realpath(parent.c_str(), real_parent)) return false;
    std::string resolved = std::string(real_parent);
    if (resolved.back() != '/') resolved.push_back('/');
    resolved += fname;
    if (!is_path_strictly_inside_dir(resolved, real_base)) return false;
    out_path = std::move(resolved);
    return true;
#endif
}

void ensure_parent_dir_exists(const std::string& path) {
    size_t slash = path.find_last_of("\\/");
    if (slash == std::string::npos) return;
    std::string dir = path.substr(0, slash);
    if (dir.empty()) return;
#if defined(_WIN32)
    std::string cur;
    for (size_t i = 0; i < dir.size(); ++i) {
        char c = dir[i];
        cur.push_back(c);
        if ((c == '\\' || c == '/') && cur.size() > 3) {
            CreateDirectoryA(cur.c_str(), nullptr);
        }
    }
    CreateDirectoryA(dir.c_str(), nullptr);
#else
    std::string cur;
    for (size_t i = 0; i < dir.size(); ++i) {
        char c = dir[i];
        cur.push_back(c);
        if (c == '/' && cur.size() > 1) {
            ::mkdir(cur.c_str(), 0700);
        }
    }
    ::mkdir(dir.c_str(), 0700);
#endif
}

bool load_or_create_identity_seed_cpp(const std::string& explicit_path,
                                      mbedtls_ctr_drbg_context& drbg,
                                      std::array<uint8_t, 32>& out_seed,
                                      std::array<uint8_t, 32>& out_pk) {
    std::string path;
    if (!resolve_safe_identity_key_path(explicit_path, path)) {
        std::fprintf(stderr, "[OSF] Rejected unsafe IdentityFile path.\n");
        return false;
    }

    auto parse_existing_seed = [&](std::string raw) -> bool {
        raw = trim_str(raw);
        if (raw.empty()) return false;
        std::string hex_seed = raw;
#if defined(_WIN32)
        if (raw.compare(0, 6, "dpapi:") == 0) {
            std::vector<uint8_t> cipher;
            if (hex_decode(trim_str(raw.substr(6)), cipher) && !cipher.empty()) {
                DATA_BLOB in_blob{static_cast<DWORD>(cipher.size()), cipher.data()};
                DATA_BLOB out_blob{0, nullptr};
                if (CryptUnprotectData(&in_blob, nullptr, nullptr, nullptr, nullptr,
                                       CRYPTPROTECT_UI_FORBIDDEN, &out_blob) &&
                    out_blob.pbData && out_blob.cbData > 0) {
                    hex_seed.assign(reinterpret_cast<const char*>(out_blob.pbData), out_blob.cbData);
                    mbedtls_platform_zeroize(out_blob.pbData, out_blob.cbData);
                    LocalFree(out_blob.pbData);
                } else {
                    hex_seed.clear();
                }
            } else {
                hex_seed.clear();
            }
        }
#endif
        bool ok = !hex_seed.empty() &&
                  osf_crypto::parse_hex_fixed(hex_seed, out_seed.data(), 32) &&
                  osf_crypto::ed25519_public_from_seed(out_seed.data(), out_pk.data());
        if (!hex_seed.empty()) mbedtls_platform_zeroize(&hex_seed[0], hex_seed.size());
        if (!raw.empty()) mbedtls_platform_zeroize(&raw[0], raw.size());
        if (!ok) {
            mbedtls_platform_zeroize(out_seed.data(), out_seed.size());
            std::fprintf(stderr, "[OSF] IdentityFile exists but failed to parse/decrypt; refusing to overwrite.\n");
        }
        return ok;
    };

    bool exists_and_empty = false;
#if defined(_WIN32)
    size_t slash = path.find_last_of("\\/");
    if (slash != std::string::npos) {
        std::string pdir = path.substr(0, slash);
        DWORD pattr = GetFileAttributesA(pdir.c_str());
        if (pattr != INVALID_FILE_ATTRIBUTES && (pattr & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
            std::fprintf(stderr, "[OSF] IdentityFile parent directory is a reparse point; rejecting.\n");
            return false;
        }
    }
    HANDLE h_read = CreateFileA(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                                OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (h_read != INVALID_HANDLE_VALUE) {
        BY_HANDLE_FILE_INFORMATION fi{};
        if (!GetFileInformationByHandle(h_read, &fi) ||
            (fi.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) != 0) {
            CloseHandle(h_read);
            std::fprintf(stderr, "[OSF] IdentityFile is a symlink/reparse point or directory; rejecting.\n");
            return false;
        }
        LARGE_INTEGER fsz{};
        if (!GetFileSizeEx(h_read, &fsz) || fsz.QuadPart < 0 || fsz.QuadPart > 65536) {
            CloseHandle(h_read);
            std::fprintf(stderr, "[OSF] IdentityFile has invalid size; refusing to overwrite.\n");
            return false;
        }
        if (fsz.QuadPart > 0) {
            std::string raw(static_cast<size_t>(fsz.QuadPart), '\0');
            DWORD total = 0;
            while (total < static_cast<DWORD>(raw.size())) {
                DWORD got = 0;
                if (!ReadFile(h_read, &raw[total], static_cast<DWORD>(raw.size()) - total, &got, nullptr) || got == 0) {
                    break;
                }
                total += got;
            }
            CloseHandle(h_read);
            raw.resize(total);
            if (!trim_str(raw).empty()) {
                return parse_existing_seed(std::move(raw));
            }
            exists_and_empty = true;
        } else {
            CloseHandle(h_read);
            exists_and_empty = true;
        }
    } else {
        DWORD err = GetLastError();
        if (err != ERROR_FILE_NOT_FOUND && err != ERROR_PATH_NOT_FOUND) {
            std::fprintf(stderr, "[OSF] Failed to open existing IdentityFile (err=%lu); failing closed.\n",
                         static_cast<unsigned long>(err));
            return false;
        }
    }
#else
    struct stat st{};
    if (::lstat(path.c_str(), &st) == 0) {
        if (!S_ISREG(st.st_mode)) {
            std::fprintf(stderr, "[OSF] IdentityFile is not a regular file (symlink/special); rejecting.\n");
            return false;
        }
        if (st.st_size < 0 || st.st_size > 65536) {
            std::fprintf(stderr, "[OSF] IdentityFile has invalid size; refusing to overwrite.\n");
            return false;
        }
        int rfd = ::open(path.c_str(), O_RDONLY | O_NOFOLLOW);
        if (rfd < 0) return false;
        std::string raw(static_cast<size_t>(st.st_size), '\0');
        size_t total = 0;
        while (total < raw.size()) {
            ssize_t got = ::read(rfd, &raw[total], raw.size() - total);
            if (got <= 0) break;
            total += static_cast<size_t>(got);
        }
        ::close(rfd);
        raw.resize(total);
        if (!trim_str(raw).empty()) {
            return parse_existing_seed(std::move(raw));
        }
        exists_and_empty = true;
    } else if (errno != ENOENT) {
        return false;
    }
#endif

    if (mbedtls_ctr_drbg_random(&drbg, out_seed.data(), 32) != 0) return false;
    if (!osf_crypto::ed25519_public_from_seed(out_seed.data(), out_pk.data())) return false;

    std::string hex_seed = hex_encode(out_seed.data(), 32);
    std::string to_write = hex_seed;
#if defined(_WIN32)
    DATA_BLOB in_blob{static_cast<DWORD>(hex_seed.size()),
                      reinterpret_cast<BYTE*>(&hex_seed[0])};
    DATA_BLOB out_blob{0, nullptr};
    if (CryptProtectData(&in_blob, nullptr, nullptr, nullptr, nullptr,
                         CRYPTPROTECT_UI_FORBIDDEN, &out_blob) &&
        out_blob.pbData && out_blob.cbData > 0) {
        to_write = "dpapi:" + hex_encode(out_blob.pbData, out_blob.cbData);
        LocalFree(out_blob.pbData);
    }
#endif
    ensure_parent_dir_exists(path);
    bool wrote_ok = false;
#if defined(_WIN32)
    PSECURITY_DESCRIPTOR sd = nullptr;
    SECURITY_ATTRIBUTES sa{};
    LPSECURITY_ATTRIBUTES psa = nullptr;
    if (ConvertStringSecurityDescriptorToSecurityDescriptorA(
            "D:P(A;;FA;;;OW)(A;;FA;;;SY)", SDDL_REVISION_1, &sd, nullptr)) {
        sa.nLength = sizeof(sa);
        sa.lpSecurityDescriptor = sd;
        sa.bInheritHandle = FALSE;
        psa = &sa;
    }
    HANDLE h_write = CreateFileA(
        path.c_str(), GENERIC_WRITE, 0, psa,
        exists_and_empty ? OPEN_EXISTING : CREATE_NEW,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (sd) LocalFree(sd);
    if (h_write != INVALID_HANDLE_VALUE) {
        DWORD written = 0;
        if (WriteFile(h_write, to_write.data(), static_cast<DWORD>(to_write.size()), &written, nullptr) &&
            written == static_cast<DWORD>(to_write.size())) {
            wrote_ok = true;
        }
        CloseHandle(h_write);
    }
#else
    int flags = exists_and_empty ? (O_WRONLY | O_NOFOLLOW) : (O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW);
    int fd = ::open(path.c_str(), flags, 0600);
    if (fd >= 0) {
        ssize_t n = ::write(fd, to_write.data(), to_write.size());
        wrote_ok = (n == static_cast<ssize_t>(to_write.size()));
        ::close(fd);
    }
#endif
    mbedtls_platform_zeroize(&hex_seed[0], hex_seed.size());
    if (!to_write.empty()) mbedtls_platform_zeroize(&to_write[0], to_write.size());
    if (!wrote_ok) {
        mbedtls_platform_zeroize(out_seed.data(), out_seed.size());
        return false;
    }
    return true;
}

std::string derive_mqtt_topic_id_cpp(const std::string& domain,
                                     const std::string& room_code,
                                     bool has_room_key,
                                     const std::array<uint8_t, 32>& room_key) {
    std::string code = to_upper_str(trim_str(room_code));
    std::vector<uint8_t> buf;
    const std::string prefix = "osf-v2-topic:" + domain + ":" + code;
    buf.insert(buf.end(), prefix.begin(), prefix.end());
    if (has_room_key) {
        buf.insert(buf.end(), room_key.begin(), room_key.end());
    }
    uint8_t digest[32] = {};
    sha256_bytes(buf.data(), buf.size(), digest);
    if (!buf.empty()) mbedtls_platform_zeroize(buf.data(), buf.size());
    return hex_encode(digest, 16);
}

std::array<uint8_t, 32> derive_mqtt_envelope_key_cpp(const std::string& room_code,
                                                     bool has_room_key,
                                                     const std::array<uint8_t, 32>& room_key) {
    std::string code = to_upper_str(trim_str(room_code));
    std::vector<uint8_t> ikm;
    if (has_room_key) {
        ikm.insert(ikm.end(), room_key.begin(), room_key.end());
    }
    ikm.insert(ikm.end(), code.begin(), code.end());

    static const uint8_t kSalt[] = "osf-v2-mqtt-env-salt";
    static const uint8_t kInfo[] = "osf-v2-mqtt-envelope";
    std::array<uint8_t, 32> out{};
    hkdf_sha256(kSalt, sizeof(kSalt) - 1,
                ikm.data(), ikm.size(),
                kInfo, sizeof(kInfo) - 1,
                out.data(), out.size());
    if (!ikm.empty()) mbedtls_platform_zeroize(ikm.data(), ikm.size());
    return out;
}

bool seal_mqtt_envelope_cpp(const std::array<uint8_t, 32>& key,
                            const std::string& topic,
                            const std::string& plaintext,
                            mbedtls_ctr_drbg_context& drbg,
                            std::string& out_json) {
    uint8_t nonce[12] = {};
    if (mbedtls_ctr_drbg_random(&drbg, nonce, sizeof(nonce)) != 0) return false;
    std::vector<uint8_t> ct;
    if (!chachapoly_seal(key.data(), nonce,
                         reinterpret_cast<const uint8_t*>(topic.data()), topic.size(),
                         reinterpret_cast<const uint8_t*>(plaintext.data()), plaintext.size(),
                         ct)) {
        return false;
    }
    out_json = "{\"v\":2,\"n\":\"" + hex_encode(nonce, sizeof(nonce)) +
               "\",\"ct\":\"" + hex_encode(ct.data(), ct.size()) + "\"}";
    return true;
}

bool open_mqtt_envelope_cpp(const std::array<uint8_t, 32>& key,
                            const std::string& topic,
                            const std::string& payload,
                            std::string& out_plain,
                            std::array<uint8_t, 12>& out_nonce) {
    uint64_t ver = 0;
    if (!extract_json_u64(payload, "v", ver) || ver != 2) return false;
    std::string nonce_hex, ct_hex;
    if (!extract_json_string(payload, "n", nonce_hex) ||
        !extract_json_string(payload, "ct", ct_hex)) {
        return false;
    }
    std::vector<uint8_t> nonce, ct, plain;
    if (!hex_decode(trim_str(nonce_hex), nonce) || nonce.size() != 12) return false;
    if (!hex_decode(trim_str(ct_hex), ct) || ct.size() < 16) return false;
    if (!chachapoly_open(key.data(), nonce.data(),
                         reinterpret_cast<const uint8_t*>(topic.data()), topic.size(),
                         ct.data(), ct.size(), plain)) {
        return false;
    }
    std::memcpy(out_nonce.data(), nonce.data(), 12);
    out_plain.assign(reinterpret_cast<const char*>(plain.data()), plain.size());
    return true;
}

bool encode_relay_v3_packet(const std::string& room_code,
                            const std::string& peer_id,
                            const std::array<uint8_t, 16>& udp_token,
                            uint64_t counter,
                            const uint8_t* payload,
                            size_t payload_len,
                            std::vector<uint8_t>& out) {
    return osf_crypto::encode_relay_v3_packet_cpp(
        room_code, peer_id, udp_token, counter, payload, payload_len, out);
}

struct PinVerifyCtx {
    bool has_pin = false;
    std::array<uint8_t, 32> pin_sha256{};
};

int pin_verify_cb(void* data, mbedtls_x509_crt* crt, int depth, uint32_t* flags) {
    const auto* ctx = static_cast<const PinVerifyCtx*>(data);
    if (!ctx || !ctx->has_pin) return 0;
    if (depth == 0) {
        uint8_t digest[32] = {};
        if (sha256_bytes(crt->raw.p, crt->raw.len, digest) &&
            ct_equal(digest, ctx->pin_sha256.data(), 32)) {
            *flags &= (MBEDTLS_X509_BADCERT_EXPIRED | MBEDTLS_X509_BADCERT_FUTURE);
        } else {
            *flags |= MBEDTLS_X509_BADCERT_OTHER;
        }
        if (mbedtls_x509_time_is_past(&crt->valid_to)) {
            *flags |= MBEDTLS_X509_BADCERT_EXPIRED;
        }
        if (mbedtls_x509_time_is_future(&crt->valid_from)) {
            *flags |= MBEDTLS_X509_BADCERT_FUTURE;
        }
    } else {
        *flags = 0;
    }
    return 0;
}

void load_system_root_cas(mbedtls_x509_crt& ca_store) {
#if defined(_WIN32)
    size_t loaded = 0;
    HCERTSTORE hStore = CertOpenSystemStoreA(0, "ROOT");
    if (hStore) {
        PCCERT_CONTEXT pCtx = nullptr;
        while ((pCtx = CertEnumCertificatesInStore(hStore, pCtx)) != nullptr) {
            if (mbedtls_x509_crt_parse_der(&ca_store, pCtx->pbCertEncoded, pCtx->cbCertEncoded) == 0) {
                ++loaded;
            }
        }
        CertCloseStore(hStore, 0);
    }
    // Under Wine/Proton, the Windows ROOT store is often empty or incomplete.
    // Also load the host Linux CA bundle via Wine's Z: drive (and SSL_CERT_FILE if set).
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    const bool under_wine = ntdll && GetProcAddress(ntdll, "wine_get_version") != nullptr;
    if (under_wine || loaded == 0) {
        if (const char* env_ca = std::getenv("SSL_CERT_FILE"); env_ca && env_ca[0]) {
            (void)mbedtls_x509_crt_parse_file(&ca_store, env_ca);
        }
        const char* wine_paths[] = {
            "Z:\\etc\\ssl\\certs\\ca-certificates.crt",
            "Z:\\etc\\pki\\tls\\certs\\ca-bundle.crt",
            "Z:\\etc\\ssl\\cert.pem",
            "Z:\\etc\\ca-certificates\\extracted\\tls-ca-bundle.pem",
        };
        for (const char* p : wine_paths) {
            if (mbedtls_x509_crt_parse_file(&ca_store, p) >= 0) break;
        }
    }
#else
    if (const char* env_ca = std::getenv("SSL_CERT_FILE"); env_ca && env_ca[0]) {
        if (mbedtls_x509_crt_parse_file(&ca_store, env_ca) >= 0) return;
    }
    const char* paths[] = {
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/ssl/cert.pem",
        "/etc/ca-certificates/extracted/tls-ca-bundle.pem",
    };
    for (const char* p : paths) {
        if (mbedtls_x509_crt_parse_file(&ca_store, p) >= 0) break;
    }
#endif
}

struct TlsStream {
    osf_sock_t sock = kInvalidSock;
    bool handshake_done = false;
    mbedtls_ssl_context ssl{};
    mbedtls_ssl_config conf{};
    mbedtls_x509_crt ca{};
    PinVerifyCtx pin_ctx{};
    bool active = false;

    static int bio_send(void* ctx, const unsigned char* buf, size_t len) {
        osf_sock_t s = *static_cast<osf_sock_t*>(ctx);
        int rc = send(s, reinterpret_cast<const char*>(buf), static_cast<int>(len), 0);
        if (rc < 0) return would_block_err() ? MBEDTLS_ERR_SSL_WANT_WRITE : MBEDTLS_ERR_SSL_INTERNAL_ERROR;
        return rc;
    }

    static int bio_recv(void* ctx, unsigned char* buf, size_t len) {
        osf_sock_t s = *static_cast<osf_sock_t*>(ctx);
        int rc = recv(s, reinterpret_cast<char*>(buf), static_cast<int>(len), 0);
        if (rc == 0) return MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY;
        if (rc < 0) return would_block_err() ? MBEDTLS_ERR_SSL_WANT_READ : MBEDTLS_ERR_SSL_INTERNAL_ERROR;
        return rc;
    }

    bool start(osf_sock_t s, const ParsedEndpoint& ep, mbedtls_ctr_drbg_context& drbg) {
        cleanup();
        ensure_psa_initialized();
        sock = s;
        mbedtls_ssl_init(&ssl);
        mbedtls_ssl_config_init(&conf);
        mbedtls_x509_crt_init(&ca);
        active = true;
        handshake_done = false;

        pin_ctx.has_pin = ep.has_pin;
        pin_ctx.pin_sha256 = ep.pin_sha256;

        if (mbedtls_ssl_config_defaults(&conf, MBEDTLS_SSL_IS_CLIENT,
                                        MBEDTLS_SSL_TRANSPORT_STREAM,
                                        MBEDTLS_SSL_PRESET_DEFAULT) != 0) {
            cleanup();
            return false;
        }
        mbedtls_ssl_conf_rng(&conf, mbedtls_ctr_drbg_random, &drbg);
        if (ep.has_pin) {
            mbedtls_ssl_conf_authmode(&conf, MBEDTLS_SSL_VERIFY_OPTIONAL);
            mbedtls_ssl_conf_verify(&conf, pin_verify_cb, &pin_ctx);
        } else {
            load_system_root_cas(ca);
            mbedtls_ssl_conf_ca_chain(&conf, &ca, nullptr);
            mbedtls_ssl_conf_authmode(&conf, MBEDTLS_SSL_VERIFY_REQUIRED);
        }
        if (mbedtls_ssl_setup(&ssl, &conf) != 0 ||
            mbedtls_ssl_set_hostname(&ssl, ep.host.c_str()) != 0) {
            cleanup();
            return false;
        }
        mbedtls_ssl_set_bio(&ssl, &sock, bio_send, bio_recv, nullptr);
        return true;
    }

    // Returns 1 when ready, 0 while in progress, -1 on fatal error.
    int step_handshake() {
        if (!active) return -1;
        if (handshake_done) return 1;
        int rc = mbedtls_ssl_handshake(&ssl);
        if (rc == 0) {
            uint32_t vflags = mbedtls_ssl_get_verify_result(&ssl);
            if (vflags != 0) {
                std::fprintf(stderr, "[OSF] TLS certificate verify failed (flags=0x%x)\n", vflags);
                return -1;
            }
            handshake_done = true;
            return 1;
        }
        if (rc == MBEDTLS_ERR_SSL_WANT_READ || rc == MBEDTLS_ERR_SSL_WANT_WRITE) return 0;
        std::fprintf(stderr, "[OSF] TLS handshake error: -0x%04x\n", static_cast<unsigned>(-rc));
        return -1;
    }

    int write_bytes(const uint8_t* data, size_t len) {
        if (!active || !handshake_done) return -1;
        int rc = mbedtls_ssl_write(&ssl, data, len);
        if (rc == MBEDTLS_ERR_SSL_WANT_READ || rc == MBEDTLS_ERR_SSL_WANT_WRITE) return 0;
        return rc > 0 ? rc : -1;
    }

    // Returns >0 bytes, 0 would block, -1 closed/error.
    int read_bytes(uint8_t* buf, size_t cap) {
        if (!active || !handshake_done) return -1;
        int rc = mbedtls_ssl_read(&ssl, buf, cap);
        if (rc == MBEDTLS_ERR_SSL_WANT_READ || rc == MBEDTLS_ERR_SSL_WANT_WRITE) return 0;
        return rc > 0 ? rc : -1;
    }

    void cleanup() {
        if (active) {
            mbedtls_ssl_free(&ssl);
            mbedtls_ssl_config_free(&conf);
            mbedtls_x509_crt_free(&ca);
            active = false;
        }
        handshake_done = false;
        sock = kInvalidSock;
    }

    ~TlsStream() { cleanup(); }
};

class WanBridge {
public:
    static WanBridge& instance() {
        static WanBridge inst;
        return inst;
    }

    int32_t init(const char* config_path, uint64_t initial_steam_id, uint32_t app_id) {
        std::lock_guard<std::mutex> lock(mu_);
        if (running_) {
            if (initial_steam_id != 0) add_local_id_locked(initial_steam_id);
            return enabled_ ? 1 : 0;
        }

        ensure_psa_initialized();
        if (!crypto_ready_) {
            mbedtls_entropy_init(&entropy_);
            mbedtls_ctr_drbg_init(&drbg_);
            static const uint8_t kPers[] = "osf-wan-bridge-v2";
            if (mbedtls_ctr_drbg_seed(&drbg_, mbedtls_entropy_func, &entropy_,
                                      kPers, sizeof(kPers) - 1) != 0) {
                return 0;
            }
            crypto_ready_ = true;
        }

        explicit_config_path_ = (config_path && config_path[0]) ? config_path : "";
        {
            std::string raw_ini;
            cfg_ = load_bridge_config(
                explicit_config_path_.empty() ? nullptr : explicit_config_path_.c_str(),
                nullptr, &last_ini_path_, &raw_ini);
            has_last_ini_hash_ = !raw_ini.empty() &&
                sha256_bytes(reinterpret_cast<const uint8_t*>(raw_ini.data()),
                             raw_ini.size(), last_ini_sha256_.data());
            secure_zeroize_string(raw_ini);
        }
        auto_accept_invites_.store(cfg_.auto_accept_invites);
        auto_send_invites_.store(cfg_.auto_send_invites);
        auto_invite_delay_ms_.store(cfg_.auto_invite_delay_ms);
        auto_invite_retry_cooldown_ms_.store(cfg_.auto_invite_retry_cooldown_ms);
        auto_invite_max_retries_.store(cfg_.auto_invite_max_retries);
        allow_lan_fallback_.store(cfg_.allow_lan_fallback);
        config_loaded_.store(true);
        room_changed_.store(false);

        if (app_id != 0) app_id_ = app_id;
        else if (cfg_.real_app_id != 0) app_id_ = cfg_.real_app_id;
        else app_id_ = cfg_.tunnel_app_id;

        local_ids_.clear();
        if (initial_steam_id != 0) local_ids_.push_back(initial_steam_id);
        client_steam_id_ = cfg_.steam_id != 0 ? cfg_.steam_id : initial_steam_id;
        if (client_steam_id_ != 0) add_local_id_locked(client_steam_id_);
        player_name_ = cfg_.player_name;

#if defined(_WIN32)
        WSADATA wsa{};
        if (WSAStartup(MAKEWORD(2, 2), &wsa) == 0) wsa_started_ = true;
#endif
        if (cfg_.config_error) {
            std::fprintf(stderr, "[OSF] Config error: %s; refusing to activate WAN bridge.\n",
                         cfg_.config_error_msg.c_str());
        }
        const bool active = !cfg_.config_error &&
                            (cfg_.mode != "lan" && cfg_.mode != "offline" &&
                             cfg_.mode != "solo" && is_valid_room_code(cfg_.room_code));
        if (active) {
            if (!load_or_create_identity_seed_cpp(cfg_.identity_file, drbg_,
                                                  local_ed25519_seed_, local_ed25519_pk_)) {
                return 0;
            }
            if (mbedtls_ctr_drbg_random(&drbg_, local_hello_nonce_.data(), 16) != 0) {
                return 0;
            }
            configure_transport_locked();
        } else {
            use_mqtt_ = false;
            my_peer_id_.clear();
            topic_all_.clear();
            topic_me_.clear();
            has_relay_addr_ = false;
            has_udp_token_ = false;
            secure_zeroize(udp_token_.data(), udp_token_.size());
            secure_zeroize(mqtt_env_key_.data(), mqtt_env_key_.size());
        }

        enabled_.store(active);
        running_.store(true);
        joined_ = false;
        reset_runtime_queues_locked();
        worker_ = std::thread(&WanBridge::worker_loop, this);
        return active ? 1 : 0;
    }

    void shutdown() {
        {
            std::lock_guard<std::mutex> lock(mu_);
            if (!running_) {
                enabled_ = false;
                return;
            }
            ++transport_gen_;
            leave_active_room_locked();
            running_ = false;
            enabled_ = false;
        }
        if (worker_.joinable()) worker_.join();
        std::lock_guard<std::mutex> lock(mu_);
        tls_.cleanup();
        close_sock(tcp_sock_);
        close_sock(udp_sock_);
        close_sock(udp6_sock_);
        reset_runtime_queues_locked();
        secure_zeroize(local_ed25519_seed_.data(), local_ed25519_seed_.size());
        secure_zeroize(cached_pass_key_.data(), cached_pass_key_.size());
        secure_zeroize_string(cached_pass_value_);
        cached_pass_valid_ = false;
        secure_zeroize(room_key_.data(), room_key_.size());
        secure_zeroize(mqtt_env_key_.data(), mqtt_env_key_.size());
        secure_zeroize(udp_token_.data(), udp_token_.size());
        has_udp_token_ = false;
        secure_zeroize_string(cfg_.room_key_hex);
        secure_zeroize_string(cfg_.room_passphrase);
        secure_zeroize(last_ini_sha256_.data(), last_ini_sha256_.size());
        has_last_ini_hash_ = false;
        if (crypto_ready_) {
            mbedtls_ctr_drbg_free(&drbg_);
            mbedtls_entropy_free(&entropy_);
            crypto_ready_ = false;
        }
#if defined(_WIN32)
        if (wsa_started_) {
            WSACleanup();
            wsa_started_ = false;
        }
#endif
    }

    bool is_enabled() const { return enabled_.load(); }
    bool consume_room_changed() { return room_changed_.exchange(false); }

    bool get_auto_accept_invites(const char* program_dir) const {
        return config_loaded_.load() ? auto_accept_invites_.load()
                                     : load_bridge_config(nullptr, program_dir).auto_accept_invites;
    }
    bool get_auto_send_invites(const char* program_dir) const {
        return config_loaded_.load() ? auto_send_invites_.load()
                                     : load_bridge_config(nullptr, program_dir).auto_send_invites;
    }
    uint32_t get_auto_invite_delay_ms(const char* program_dir) const {
        return config_loaded_.load() ? auto_invite_delay_ms_.load()
                                     : load_bridge_config(nullptr, program_dir).auto_invite_delay_ms;
    }
    uint32_t get_auto_invite_retry_cooldown_ms(const char* program_dir) const {
        return config_loaded_.load()
                   ? auto_invite_retry_cooldown_ms_.load()
                   : load_bridge_config(nullptr, program_dir).auto_invite_retry_cooldown_ms;
    }
    uint32_t get_auto_invite_max_retries(const char* program_dir) const {
        return config_loaded_.load() ? auto_invite_max_retries_.load()
                                     : load_bridge_config(nullptr, program_dir).auto_invite_max_retries;
    }
    bool get_allow_lan_fallback(const char* program_dir) const {
        return config_loaded_.load() ? allow_lan_fallback_.load()
                                     : load_bridge_config(nullptr, program_dir).allow_lan_fallback;
    }

    void add_local_id(uint64_t steam_id) {
        if (steam_id == 0) return;
        std::lock_guard<std::mutex> lock(mu_);
        if (add_local_id_locked(steam_id) && joined_) {
            if (use_mqtt_) queue_mqtt_hello_locked(topic_all_, false);
            else queue_peer_ids_locked("*");
            send_encrypted_ids_update_locked();
        }
    }

    void set_rich_presence(const char* key, const char* value) {
        std::lock_guard<std::mutex> lock(mu_);
        bool changed = false;
        if (!key || !key[0]) {
            if (!rich_presence_.empty()) { rich_presence_.clear(); changed = true; }
        } else if (!value || !value[0]) {
            changed = rich_presence_.erase(key) > 0;
        } else {
            auto it = rich_presence_.find(key);
            if (it == rich_presence_.end() || it->second != value) {
                rich_presence_[key] = value;
                changed = true;
            }
        }
        if (changed && enabled_ && joined_ && use_mqtt_ && !topic_all_.empty()) {
            queue_mqtt_hello_locked(topic_all_, false);
        }
    }

    void set_persona(uint64_t client_steam_id, const char* name) {
        std::lock_guard<std::mutex> lock(mu_);
        bool changed = false;
        bool id_changed = false;
        if (client_steam_id != 0) {
            if (client_steam_id_ != client_steam_id) { client_steam_id_ = client_steam_id; changed = true; id_changed = true; }
            if (add_local_id_locked(client_steam_id)) { changed = true; id_changed = true; }
        }
        if (name && name[0] && player_name_ != name) { player_name_ = name; changed = true; }
        if (changed && joined_) {
            if (use_mqtt_) queue_mqtt_hello_locked(topic_all_, false);
            else { queue_update_peer_locked(); queue_peer_ids_locked("*"); }
            if (id_changed) send_encrypted_ids_update_locked();
        }
    }

    bool has_peer(uint64_t steam_id) {
        if (steam_id == 0 || !enabled_) return false;
        std::lock_guard<std::mutex> lock(mu_);
        return find_peer_by_steam_id_locked(steam_id) != nullptr;
    }

    bool is_peer_authenticated(uint64_t steam_id) {
        if (steam_id == 0 || !enabled_) return false;
        std::lock_guard<std::mutex> lock(mu_);
        WanPeer* p = find_peer_by_steam_id_locked(steam_id);
        return p != nullptr && p->has_e2ee;
    }

    int32_t send_message(uint64_t dest_steam_id, const uint8_t* bytes, size_t len, int32_t reliable) {
        if (!enabled_ || !bytes || len == 0 || len > kMaxWanMessageSize) return 0;
        std::lock_guard<std::mutex> lock(mu_);
        if (!joined_) return dest_steam_id == 0 ? 1 : 0;

        if (dest_steam_id == 0) {
            if (peers_.empty()) return 0;
            bool sent_any = false;
            for (auto& kv : peers_) {
                if (kv.second.has_e2ee) {
                    send_encrypted_to_peer_locked(kv.second, bytes, len, reliable);
                    sent_any = true;
                }
            }
            return sent_any ? 1 : 0;
        }

        WanPeer* target = find_peer_by_steam_id_locked(dest_steam_id);
        if (!target || !target->has_e2ee) return 0;
        send_encrypted_to_peer_locked(*target, bytes, len, reliable);
        return 1;
    }

    size_t peek_message_size() {
        std::lock_guard<std::mutex> lock(mu_);
        return inbound_.empty() ? 0 : inbound_.front().bytes.size();
    }

    int32_t poll_message(uint8_t* out_buf, size_t max_len, uint64_t* out_source_steam_id) {
        std::lock_guard<std::mutex> lock(mu_);
        if (inbound_.empty()) return 0;
        const auto& front = inbound_.front();
        if (max_len == 0 && front.bytes.size() > kMaxWanMessageSize) {
            const size_t dropped = front.bytes.size();
            inbound_.pop_front();
            inbound_total_bytes_ = inbound_total_bytes_ >= dropped ? inbound_total_bytes_ - dropped : 0;
            return -2;
        }
        if (!out_buf || max_len == 0) return -1;
        if (front.bytes.size() > max_len) return -1;
        std::memcpy(out_buf, front.bytes.data(), front.bytes.size());
        if (out_source_steam_id) *out_source_steam_id = front.source_steam_id;
        int32_t sz = static_cast<int32_t>(front.bytes.size());
        inbound_.pop_front();
        inbound_total_bytes_ = inbound_total_bytes_ >= static_cast<size_t>(sz)
            ? inbound_total_bytes_ - static_cast<size_t>(sz) : 0;
        return sz;
    }

    int32_t poll_peer_event(uint64_t* out_steam_id, uint32_t* out_app_id, int32_t* out_online) {
        std::lock_guard<std::mutex> lock(mu_);
        if (peer_events_.empty()) return 0;
        PeerEvent ev = peer_events_.front();
        peer_events_.pop_front();
        if (out_steam_id) *out_steam_id = ev.steam_id;
        if (out_app_id) *out_app_id = ev.app_id;
        if (out_online) *out_online = ev.online;
        return 1;
    }

private:
    WanBridge() = default;
    ~WanBridge() { shutdown(); }

    void push_inbound_locked(uint64_t src_sid, std::vector<uint8_t> bytes) {
        if (bytes.empty() || bytes.size() > kMaxWanMessageSize) return;
        if (inbound_.size() >= kMaxInboundQueue) return;
        if (inbound_total_bytes_ + bytes.size() > kMaxInboundBytes) return;
        inbound_total_bytes_ += bytes.size();
        inbound_.push_back(InboundMessage{src_sid, std::move(bytes)});
    }

    void push_peer_event_locked(uint64_t steam_id, uint32_t app_id, int32_t online) {
        if (peer_events_.size() >= kMaxPeerEvents) {
            peer_events_.pop_front();
        }
        peer_events_.push_back(PeerEvent{steam_id, app_id, online});
    }

    void reset_runtime_queues_locked() {
        for (auto& kv : peers_) {
            kv.second.zeroize_secrets();
        }
        peers_.clear();
        rich_presence_.clear();
        pending_reliable_.clear();
        reassembly_.clear();
        reassembly_total_bytes_ = 0;
        p2p_send_queue_.clear();
        peer_fifo_.clear();
        peer_tx_msg_id_.clear();
        inbound_.clear();
        inbound_total_bytes_ = 0;
        peer_events_.clear();
        tcp_out_queue_.clear();
        tcp_in_buf_.clear();
        mqtt_out_queue_.clear();
        mqtt_in_buf_.clear();
        mqtt_seen_nonces_.clear();
        mqtt_seen_nonce_order_.clear();
        revoked_presence_nonces_.clear();
        revoked_presence_order_.clear();
        seen_hs_init_nonces_.clear();
        seen_hs_init_order_.clear();
        pending_stun_probes_.clear();
        stun_candidate_.clear();
        stun_candidate_v6_.clear();
        lan_candidate_.clear();
        local_v6_candidate_.clear();
        stun_addrs_.clear();
    }

    void cleanup_peer_state_locked(const std::string& pid) {
        peer_fifo_.erase(pid);
        peer_tx_msg_id_.erase(pid);
        const std::string prefix = pid + ":";
        for (auto it = reassembly_.begin(); it != reassembly_.end(); ) {
            if (it->first.compare(0, prefix.size(), prefix) == 0) {
                if (reassembly_total_bytes_ >= it->second.total_bytes) {
                    reassembly_total_bytes_ -= it->second.total_bytes;
                } else {
                    reassembly_total_bytes_ = 0;
                }
                it = reassembly_.erase(it);
            } else {
                ++it;
            }
        }
        for (auto it = pending_reliable_.begin(); it != pending_reliable_.end(); ) {
            if (it->first.compare(0, prefix.size(), prefix) == 0) {
                it = pending_reliable_.erase(it);
            } else {
                ++it;
            }
        }
        for (auto it = p2p_send_queue_.begin(); it != p2p_send_queue_.end(); ) {
            if (it->peer_id == pid) {
                it = p2p_send_queue_.erase(it);
            } else {
                ++it;
            }
        }
    }

    void revoke_presence_nonce_locked(const std::array<uint8_t, 32>& pk,
                                      const std::array<uint8_t, 16>& nonce) {
        std::array<uint8_t, 48> key{};
        std::memcpy(key.data(), pk.data(), 32);
        std::memcpy(key.data() + 32, nonce.data(), 16);
        if (revoked_presence_nonces_.find(key) != revoked_presence_nonces_.end()) return;
        if (revoked_presence_order_.size() >= kMaxRevokedPresenceNonces) {
            revoked_presence_nonces_.erase(revoked_presence_order_.front());
            revoked_presence_order_.pop_front();
        }
        revoked_presence_nonces_.insert(key);
        revoked_presence_order_.push_back(key);
    }

    bool is_presence_nonce_revoked_locked(const std::array<uint8_t, 32>& pk,
                                          const std::array<uint8_t, 16>& nonce) const {
        std::array<uint8_t, 48> key{};
        std::memcpy(key.data(), pk.data(), 32);
        std::memcpy(key.data() + 32, nonce.data(), 16);
        return revoked_presence_nonces_.find(key) != revoked_presence_nonces_.end();
    }

    bool record_mqtt_nonce_locked(const std::array<uint8_t, 12>& nonce) {
        if (mqtt_seen_nonces_.find(nonce) != mqtt_seen_nonces_.end()) return false;
        if (mqtt_seen_nonce_order_.size() >= kMaxMqttNonceCache) {
            mqtt_seen_nonces_.erase(mqtt_seen_nonce_order_.front());
            mqtt_seen_nonce_order_.pop_front();
        }
        mqtt_seen_nonces_.insert(nonce);
        mqtt_seen_nonce_order_.push_back(nonce);
        return true;
    }

    void queue_tcp_line_locked(std::string line) {
        if (tcp_out_queue_.size() < kMaxTcpOutQueue) {
            tcp_out_queue_.push_back(std::move(line));
        }
    }

    std::string generate_local_peer_id_locked() {
        uint8_t rnd[4] = {};
        (void)mbedtls_ctr_drbg_random(&drbg_, rnd, sizeof(rnd));
        return hex_encode(rnd, sizeof(rnd));
    }

    bool is_peer_owner_locked(const std::array<uint8_t, 32>& pk) const {
        return cfg_.has_owner_pubkey && ct_equal(pk.data(), cfg_.owner_pubkey.data(), 32);
    }

    bool is_peer_identity_authorized_locked(const std::array<uint8_t, 32>& pk) const {
        // In owner-bound rooms, refuse non-owner handshakes/candidate leaks until the owner is verified.
        if (cfg_.has_owner_pubkey && !owner_verified_) {
            return is_peer_owner_locked(pk);
        }
        if (!cfg_.require_peer_approval && cfg_.allowed_pubkeys.empty() &&
            (has_room_key_ || cfg_.allow_open_room)) {
            return true;
        }
        for (const auto& k : cfg_.allowed_pubkeys) {
            if (ct_equal(pk.data(), k.data(), 32)) return true;
        }
        for (const auto& k : cfg_.approved_pubkeys) {
            if (ct_equal(pk.data(), k.data(), 32)) return true;
        }
        if (is_peer_owner_locked(pk)) {
            return true;
        }
        return false;
    }

    void on_owner_verified_locked() {
        if (owner_verified_) return;
        owner_verified_ = true;
        for (auto& kv : peers_) {
            WanPeer& other = kv.second;
            if (!other.has_e2ee && other.has_identity &&
                is_peer_identity_authorized_locked(other.remote_identity_pk)) {
                initiate_handshake_locked(other);
            }
        }
    }

    void clear_peer_hs_secrets(WanPeer& peer) {
        mbedtls_platform_zeroize(peer.init_eph_sk.data(), 32);
        mbedtls_platform_zeroize(peer.resp_tx_key.data(), 32);
        mbedtls_platform_zeroize(peer.resp_rx_key.data(), 32);
        mbedtls_platform_zeroize(peer.resp_punch_key.data(), 32);
        mbedtls_platform_zeroize(peer.resp_seal_fin_key.data(), 32);
        peer.has_pending_init = false;
        peer.has_pending_resp = false;
    }

    void send_hs_signal_locked(const std::string& target_peer, const std::string& kind, const std::string& fields_json) {
        if (!is_valid_peer_id(target_peer) || !is_valid_peer_id(my_peer_id_)) return;
        if (use_mqtt_) {
            std::string json = "{\"type\":\"" + json_escape(kind) +
                               "\",\"from_peer\":\"" + json_escape(my_peer_id_) +
                               "\",\"to_peer\":\"" + json_escape(target_peer) + "\"" + fields_json + "}";
            queue_mqtt_publish_locked(room_peer_topic(target_peer), json);
        } else {
            std::string line = "{\"type\":\"signal\",\"target_peer\":\"" + json_escape(target_peer) +
                               "\",\"payload\":{\"kind\":\"" + json_escape(kind) +
                               "\",\"to_peer\":\"" + json_escape(target_peer) +
                               "\"" + fields_json + "}}\n";
            queue_tcp_line_locked(std::move(line));
        }
    }

    void initiate_handshake_locked(WanPeer& peer) {
        if (!peer.has_identity || peer.has_e2ee || my_peer_id_.size() != 8 || peer.peer_id.size() != 8) {
            return;
        }
        if (!is_peer_identity_authorized_locked(peer.remote_identity_pk)) {
            return;
        }
        auto now = Clock::now();
        if (peer.has_pending_init && (now - peer.last_hs_attempt) < std::chrono::seconds(2)) {
            return;
        }
        if (!osf_crypto::generate_x25519_keypair(drbg_, peer.init_eph_sk, peer.init_eph_pk)) {
            return;
        }
        if (mbedtls_ctr_drbg_random(&drbg_, peer.init_nonce.data(), 16) != 0) {
            return;
        }
        peer.init_target_hello_nonce = peer.remote_hello_nonce;
        uint8_t digest[32] = {};
        uint8_t sig[64] = {};
        if (!osf_crypto::hs_init_digest(cfg_.room_code, my_peer_id_, peer.peer_id,
                                        local_ed25519_pk_.data(), peer.init_eph_pk.data(),
                                        peer.init_nonce.data(), peer.init_target_hello_nonce.data(),
                                        digest) ||
            !osf_crypto::ed25519_sign(local_ed25519_seed_.data(), local_ed25519_pk_.data(),
                                      digest, 32, sig)) {
            mbedtls_platform_zeroize(peer.init_eph_sk.data(), 32);
            return;
        }
        peer.has_pending_init = true;
        peer.last_hs_attempt = now;
        std::string fields =
            ",\"identity_pk\":\"" + hex_encode(local_ed25519_pk_.data(), 32) +
            "\",\"init_eph_pk\":\"" + hex_encode(peer.init_eph_pk.data(), 32) +
            "\",\"init_nonce\":\"" + hex_encode(peer.init_nonce.data(), 16) +
            "\",\"target_hello_nonce\":\"" + hex_encode(peer.init_target_hello_nonce.data(), 16) +
            "\",\"sig\":\"" + hex_encode(sig, 64) + "\"";
        send_hs_signal_locked(peer.peer_id, "bridge_hs_init", fields);
    }

    void apply_candidates_json_locked(WanPeer& peer, const std::string& json) {
        auto cands = extract_json_string_array(json, "candidates");
        if (cands.empty()) return;
        peer.candidates.clear();
        for (const auto& cstr : cands) {
            if (peer.candidates.size() >= kMaxPeerCandidates) break;
            osf::UdpEndpoint cand{};
            if (osf::parse_ip_port(cstr, cand) && osf::is_valid_peer_candidate_ep(cand)) {
                peer.candidates.push_back(cand);
            }
        }
    }

    std::string build_handshake_payload_json_locked() const {
        uint64_t sid = client_steam_id_ != 0 ? client_steam_id_
                       : (local_ids_.empty() ? 0 : local_ids_.front());
        return "{\"candidates\":" + build_candidates_json_locked() +
               ",\"steam_id\":" + std::to_string(sid) +
               ",\"app_id\":" + std::to_string(app_id_) +
               ",\"ids\":" + build_ids_json_locked() + "}";
    }

    void apply_peer_ids_json_locked(WanPeer& peer, const std::string& json) {
        uint64_t sid = 0, p_app = 0;
        extract_json_u64(json, "steam_id", sid);
        extract_json_u64(json, "app_id", p_app);
        if (p_app != 0) peer.app_id = static_cast<uint32_t>(p_app);
        if (peer.app_id == 0) peer.app_id = app_id_;
        register_peer_steam_id_locked(peer, sid, peer.app_id);
        for (uint64_t id_item : extract_json_u64_array(json, "ids")) {
            register_peer_steam_id_locked(peer, id_item, peer.app_id);
        }
    }

    void apply_handshake_payload_locked(WanPeer& peer, const std::string& json) {
        apply_candidates_json_locked(peer, json);
        apply_peer_ids_json_locked(peer, json);
    }

    void handle_hs_init_locked(const std::string& from_peer, const std::string& json) {
        if (!is_valid_peer_id(from_peer) || from_peer == my_peer_id_) return;
        std::string to_peer, id_hex, init_eph_hex, init_nonce_hex, target_nonce_hex, sig_hex;
        if (!extract_json_string(json, "to_peer", to_peer) || to_peer != my_peer_id_) return;
        if (!extract_json_string(json, "identity_pk", id_hex) ||
            !extract_json_string(json, "init_eph_pk", init_eph_hex) ||
            !extract_json_string(json, "init_nonce", init_nonce_hex) ||
            !extract_json_string(json, "target_hello_nonce", target_nonce_hex) ||
            !extract_json_string(json, "sig", sig_hex)) {
            return;
        }
        std::array<uint8_t, 32> remote_id{}, init_eph{};
        std::array<uint8_t, 16> init_nonce{}, target_nonce{};
        std::array<uint8_t, 64> sig{};
        if (!osf_crypto::parse_hex_fixed(id_hex, remote_id.data(), 32) ||
            !osf_crypto::parse_hex_fixed(init_eph_hex, init_eph.data(), 32) ||
            !osf_crypto::parse_hex_fixed(init_nonce_hex, init_nonce.data(), 16) ||
            !osf_crypto::parse_hex_fixed(target_nonce_hex, target_nonce.data(), 16) ||
            !osf_crypto::parse_hex_fixed(sig_hex, sig.data(), 64)) {
            return;
        }
        if (!ct_equal(target_nonce.data(), local_hello_nonce_.data(), 16)) return;

        uint8_t digest[32] = {};
        if (!osf_crypto::hs_init_digest(cfg_.room_code, from_peer, my_peer_id_,
                                        remote_id.data(), init_eph.data(),
                                        init_nonce.data(), target_nonce.data(), digest) ||
            !osf_crypto::ed25519_verify_strict(remote_id.data(), digest, 32, sig.data())) {
            return;
        }
        // Authorize remote identity before inserting into peers_ or the replay cache.
        if (!is_peer_identity_authorized_locked(remote_id)) {
            return; // Withhold candidates & reject unauthorized peer
        }

        const auto now = Clock::now();
        auto existing = peers_.find(from_peer);
        if (existing != peers_.end()) {
            WanPeer& ep = existing->second;
            if (ep.has_identity && !ct_equal(ep.remote_identity_pk.data(), remote_id.data(), 32)) {
                return; // Reject mid-session identity key change
            }
            if (ep.has_e2ee) {
                return; // Protect active authenticated session from overwrite/downgrade
            }
            if (ep.has_pending_resp && (now - ep.resp_started_at) < std::chrono::seconds(5)) {
                return; // Protect in-flight handshake response from overwrite
            }
            if (ep.last_hs_init_rx != Clock::time_point{} &&
                (now - ep.last_hs_init_rx) < std::chrono::seconds(1)) {
                return; // Per-peer HsInit cooldown
            }
            if (ep.has_pending_init && my_peer_id_ < from_peer) {
                return; // Deterministic simultaneous-open tie-breaker
            }
        } else if (peers_.size() >= kMaxTrackedPeers) {
            return;
        }

        std::array<uint8_t, 48> nonce_key{};
        std::memcpy(nonce_key.data(), remote_id.data(), 32);
        std::memcpy(nonce_key.data() + 32, init_nonce.data(), 16);
        if (seen_hs_init_nonces_.find(nonce_key) != seen_hs_init_nonces_.end()) {
            return; // Replay of a previously verified HsInit
        }
        if (seen_hs_init_order_.size() >= kMaxHsInitNonceCache) {
            seen_hs_init_nonces_.erase(seen_hs_init_order_.front());
            seen_hs_init_order_.pop_front();
        }
        seen_hs_init_nonces_.insert(nonce_key);
        seen_hs_init_order_.push_back(nonce_key);

        auto& p = peers_[from_peer];
        p.peer_id = from_peer;
        p.last_seen = now;
        p.last_hs_init_rx = now;
        p.has_identity = true;
        p.remote_identity_pk = remote_id;

        std::array<uint8_t, 32> resp_sk{}, resp_pk{};
        if (!osf_crypto::generate_x25519_keypair(drbg_, resp_sk, resp_pk)) return;
        uint8_t th[32] = {};
        uint8_t shared[32] = {};
        osf_crypto::BridgeHsSecrets sec;
        if (!osf_crypto::hs_transcript_hash(cfg_.room_code, from_peer, my_peer_id_,
                                            remote_id.data(), local_ed25519_pk_.data(),
                                            init_eph.data(), resp_pk.data(),
                                            init_nonce.data(), target_nonce.data(), th) ||
            !osf_crypto::compute_x25519_shared(drbg_, resp_sk, init_eph, shared) ||
            !osf_crypto::derive_hs_secrets(th, shared, has_room_key_, room_key_, sec)) {
            mbedtls_platform_zeroize(resp_sk.data(), 32);
            mbedtls_platform_zeroize(shared, 32);
            return;
        }
        mbedtls_platform_zeroize(resp_sk.data(), 32);
        mbedtls_platform_zeroize(shared, 32);

        uint8_t resp_digest[32] = {};
        uint8_t resp_sig[64] = {};
        if (!osf_crypto::hs_resp_digest(th, resp_digest) ||
            !osf_crypto::ed25519_sign(local_ed25519_seed_.data(), local_ed25519_pk_.data(),
                                      resp_digest, 32, resp_sig)) {
            return;
        }
        const std::string cands_plain = build_handshake_payload_json_locked();
        const uint8_t zero_nonce[12] = {};
        std::vector<uint8_t> sealed_cands;
        if (!chachapoly_seal(sec.seal_resp_key.data(), zero_nonce, th, 32,
                             reinterpret_cast<const uint8_t*>(cands_plain.data()),
                             cands_plain.size(), sealed_cands)) {
            return;
        }

        std::memcpy(p.resp_th.data(), th, 32);
        p.resp_tx_key = sec.r2i_key;
        p.resp_rx_key = sec.i2r_key;
        p.resp_punch_key = sec.punch_key;
        p.resp_seal_fin_key = sec.seal_fin_key;
        p.has_pending_resp = true;
        p.resp_started_at = now;
        p.has_pending_init = false;
        mbedtls_platform_zeroize(p.init_eph_sk.data(), 32);

        std::string fields =
            ",\"identity_pk\":\"" + hex_encode(local_ed25519_pk_.data(), 32) +
            "\",\"init_eph_pk\":\"" + hex_encode(init_eph.data(), 32) +
            "\",\"resp_eph_pk\":\"" + hex_encode(resp_pk.data(), 32) +
            "\",\"sig\":\"" + hex_encode(resp_sig, 64) +
            "\",\"sealed_candidates_hex\":\"" + hex_encode(sealed_cands.data(), sealed_cands.size()) + "\"";
        send_hs_signal_locked(from_peer, "bridge_hs_resp", fields);
    }

    void handle_hs_resp_locked(const std::string& from_peer, const std::string& json) {
        auto it = peers_.find(from_peer);
        if (it == peers_.end() || !it->second.has_pending_init) return;
        WanPeer& p = it->second;
        std::string to_peer, id_hex, init_eph_hex, resp_eph_hex, sig_hex, sealed_hex;
        if (!extract_json_string(json, "to_peer", to_peer) || to_peer != my_peer_id_) return;
        if (!extract_json_string(json, "identity_pk", id_hex) ||
            !extract_json_string(json, "init_eph_pk", init_eph_hex) ||
            !extract_json_string(json, "resp_eph_pk", resp_eph_hex) ||
            !extract_json_string(json, "sig", sig_hex) ||
            !extract_json_string(json, "sealed_candidates_hex", sealed_hex)) {
            return;
        }
        std::array<uint8_t, 32> remote_id{}, init_eph{}, resp_eph{};
        std::array<uint8_t, 64> sig{};
        std::vector<uint8_t> sealed_cands, plain_cands;
        if (!osf_crypto::parse_hex_fixed(id_hex, remote_id.data(), 32) ||
            !osf_crypto::parse_hex_fixed(init_eph_hex, init_eph.data(), 32) ||
            !osf_crypto::parse_hex_fixed(resp_eph_hex, resp_eph.data(), 32) ||
            !osf_crypto::parse_hex_fixed(sig_hex, sig.data(), 64) ||
            !hex_decode(sealed_hex, sealed_cands)) {
            return;
        }
        if (!ct_equal(remote_id.data(), p.remote_identity_pk.data(), 32) ||
            !ct_equal(init_eph.data(), p.init_eph_pk.data(), 32)) {
            return;
        }
        if (!is_peer_identity_authorized_locked(remote_id)) return;

        uint8_t th[32] = {};
        uint8_t resp_digest[32] = {};
        if (!osf_crypto::hs_transcript_hash(cfg_.room_code, my_peer_id_, from_peer,
                                            local_ed25519_pk_.data(), remote_id.data(),
                                            p.init_eph_pk.data(), resp_eph.data(),
                                            p.init_nonce.data(), p.init_target_hello_nonce.data(),
                                            th) ||
            !osf_crypto::hs_resp_digest(th, resp_digest) ||
            !osf_crypto::ed25519_verify_strict(remote_id.data(), resp_digest, 32, sig.data())) {
            return;
        }

        uint8_t shared[32] = {};
        osf_crypto::BridgeHsSecrets sec;
        if (!osf_crypto::compute_x25519_shared(drbg_, p.init_eph_sk, resp_eph, shared) ||
            !osf_crypto::derive_hs_secrets(th, shared, has_room_key_, room_key_, sec)) {
            mbedtls_platform_zeroize(shared, 32);
            return;
        }
        mbedtls_platform_zeroize(shared, 32);

        const uint8_t zero_nonce[12] = {};
        if (!chachapoly_open(sec.seal_resp_key.data(), zero_nonce, th, 32,
                             sealed_cands.data(), sealed_cands.size(), plain_cands)) {
            return;
        }
        const std::string cands_json(reinterpret_cast<const char*>(plain_cands.data()), plain_cands.size());
        const std::string my_cands_plain = build_handshake_payload_json_locked();
        std::vector<uint8_t> sealed_fin;
        if (!chachapoly_seal(sec.seal_fin_key.data(), zero_nonce, th, 32,
                             reinterpret_cast<const uint8_t*>(my_cands_plain.data()),
                             my_cands_plain.size(), sealed_fin)) {
            return;
        }

        p.tx_key = sec.i2r_key;
        p.rx_key = sec.r2i_key;
        p.punch_key = sec.punch_key;
        p.tx_counter = 1;
        p.rx_window = ReplayWindow{};
        p.punch_tx_counter = 1;
        p.punch_rx_window = ReplayWindow{};
        p.pending_challenges.clear();
        p.has_e2ee = true;
        p.last_seen = Clock::now();
        clear_peer_hs_secrets(p);
        apply_handshake_payload_locked(p, cands_json);
        if (is_peer_owner_locked(p.remote_identity_pk)) {
            on_owner_verified_locked();
        }

        std::string fields =
            ",\"init_eph_pk\":\"" + hex_encode(init_eph.data(), 32) +
            "\",\"resp_eph_pk\":\"" + hex_encode(resp_eph.data(), 32) +
            "\",\"sealed_candidates_hex\":\"" + hex_encode(sealed_fin.data(), sealed_fin.size()) + "\"";
        send_hs_signal_locked(from_peer, "bridge_hs_fin", fields);
        emit_peer_online_if_ready_locked(p);
        send_udp_keepalive_and_punches_locked();
    }

    void handle_hs_fin_locked(const std::string& from_peer, const std::string& json) {
        auto it = peers_.find(from_peer);
        if (it == peers_.end() || !it->second.has_pending_resp) return;
        WanPeer& p = it->second;
        std::string to_peer, sealed_hex;
        if (!extract_json_string(json, "to_peer", to_peer) || to_peer != my_peer_id_) return;
        if (!extract_json_string(json, "sealed_candidates_hex", sealed_hex)) return;
        std::vector<uint8_t> sealed_fin, plain_cands;
        if (!hex_decode(sealed_hex, sealed_fin)) return;
        const uint8_t zero_nonce[12] = {};
        if (!chachapoly_open(p.resp_seal_fin_key.data(), zero_nonce, p.resp_th.data(), 32,
                             sealed_fin.data(), sealed_fin.size(), plain_cands)) {
            return;
        }
        const std::string cands_json(reinterpret_cast<const char*>(plain_cands.data()), plain_cands.size());
        p.tx_key = p.resp_tx_key;
        p.rx_key = p.resp_rx_key;
        p.punch_key = p.resp_punch_key;
        p.tx_counter = 1;
        p.rx_window = ReplayWindow{};
        p.punch_tx_counter = 1;
        p.punch_rx_window = ReplayWindow{};
        p.pending_challenges.clear();
        p.has_e2ee = true;
        p.last_seen = Clock::now();
        clear_peer_hs_secrets(p);
        apply_handshake_payload_locked(p, cands_json);
        if (is_peer_owner_locked(p.remote_identity_pk)) {
            on_owner_verified_locked();
        }
        emit_peer_online_if_ready_locked(p);
        send_udp_keepalive_and_punches_locked();
    }

    void send_encrypted_ids_update_locked() {
        uint64_t sid = client_steam_id_ != 0 ? client_steam_id_
                       : (local_ids_.empty() ? 0 : local_ids_.front());
        std::string msg = std::string("\x00OSFIDS:", 8) +
                          "{\"steam_id\":" + std::to_string(sid) +
                          ",\"app_id\":" + std::to_string(app_id_) +
                          ",\"ids\":" + build_ids_json_locked() + "}";
        for (auto& kv : peers_) {
            if (kv.second.has_e2ee) {
                send_encrypted_to_peer_locked(
                    kv.second,
                    reinterpret_cast<const uint8_t*>(msg.data()),
                    msg.size(),
                    1);
            }
        }
    }

    void send_encrypted_candidate_update_locked() {
        std::string msg = std::string("\x00OSFCAND:", 9) +
                          "{\"candidates\":" + build_candidates_json_locked() + "}";
        for (auto& kv : peers_) {
            if (kv.second.has_e2ee) {
                send_encrypted_to_peer_locked(
                    kv.second,
                    reinterpret_cast<const uint8_t*>(msg.data()),
                    msg.size(),
                    1);
            }
        }
    }

    bool handle_if_control_message_locked(WanPeer* peer, const std::vector<uint8_t>& plain) {
        if (plain.size() > 9 && std::memcmp(plain.data(), "\x00OSFCAND:", 9) == 0) {
            std::string json(reinterpret_cast<const char*>(plain.data() + 9), plain.size() - 9);
            apply_candidates_json_locked(*peer, json);
            const auto now = Clock::now();
            if (udp_sock_ != kInvalidSock &&
                my_peer_id_.size() == 8 &&
                (cfg_.mode == "auto" || cfg_.mode == "p2p_only") &&
                (peer->last_cand_punch_at == Clock::time_point{} ||
                 (now - peer->last_cand_punch_at) >= std::chrono::seconds(2))) {
                peer->last_cand_punch_at = now;
                send_udp_punches_for_peer_locked(peer->peer_id, *peer, now);
            }
            return true;
        }
        if (plain.size() > 8 && std::memcmp(plain.data(), "\x00OSFIDS:", 8) == 0) {
            std::string json(reinterpret_cast<const char*>(plain.data() + 8), plain.size() - 8);
            apply_peer_ids_json_locked(*peer, json);
            return true;
        }
        return false;
    }

    bool seal_peer_e2ee_locked(WanPeer& peer,
                               const uint8_t* plain, size_t plain_len,
                               uint32_t msg_id,
                               std::vector<uint8_t>& out_frame) {
        if (!peer.has_e2ee || !is_valid_peer_id(my_peer_id_)) return false;
        uint64_t ctr = peer.tx_counter++;
        uint8_t hdr[kBridgeE2eeHeaderLen] = {};
        hdr[0] = 'O'; hdr[1] = 'S'; hdr[2] = 'F'; hdr[3] = 'B';
        hdr[4] = kBridgeE2eeVersion;
        std::memcpy(hdr + 5, my_peer_id_.data(), 8);
        for (int i = 0; i < 8; ++i) hdr[13 + i] = static_cast<uint8_t>((ctr >> (8 * i)) & 0xFF);

        uint8_t nonce[12] = {};
        std::memcpy(nonce + 4, hdr + 13, 8);

        std::vector<uint8_t> aad(hdr, hdr + sizeof(hdr));
        aad.insert(aad.end(), cfg_.room_code.begin(), cfg_.room_code.end());
        aad.push_back(static_cast<uint8_t>((msg_id >> 24) & 0xFF));
        aad.push_back(static_cast<uint8_t>((msg_id >> 16) & 0xFF));
        aad.push_back(static_cast<uint8_t>((msg_id >> 8) & 0xFF));
        aad.push_back(static_cast<uint8_t>(msg_id & 0xFF));

        std::vector<uint8_t> ct;
        if (!chachapoly_seal(peer.tx_key.data(), nonce, aad.data(), aad.size(), plain, plain_len, ct)) {
            return false;
        }
        out_frame.clear();
        out_frame.reserve(sizeof(hdr) + ct.size());
        out_frame.insert(out_frame.end(), hdr, hdr + sizeof(hdr));
        out_frame.insert(out_frame.end(), ct.begin(), ct.end());
        return true;
    }

    bool open_peer_e2ee_locked(const uint8_t* frame, size_t frame_len,
                               uint32_t msg_id,
                               std::string& out_sender_pid,
                               WanPeer*& out_peer,
                               std::vector<uint8_t>& out_plain) {
        if (frame_len < kBridgeE2eeHeaderLen + kBridgeE2eeTagLen) return false;
        if (std::memcmp(frame, "OSFB", 4) != 0 || frame[4] != kBridgeE2eeVersion) return false;

        std::string sender(reinterpret_cast<const char*>(frame + 5), 8);
        if (!is_valid_peer_id(sender)) return false;
        auto it = peers_.find(sender);
        if (it == peers_.end() || !it->second.has_e2ee) return false;

        uint64_t ctr = 0;
        for (int i = 0; i < 8; ++i) ctr |= static_cast<uint64_t>(frame[13 + i]) << (8 * i);
        uint8_t nonce[12] = {};
        std::memcpy(nonce + 4, frame + 13, 8);

        std::vector<uint8_t> aad(frame, frame + kBridgeE2eeHeaderLen);
        aad.insert(aad.end(), cfg_.room_code.begin(), cfg_.room_code.end());
        aad.push_back(static_cast<uint8_t>((msg_id >> 24) & 0xFF));
        aad.push_back(static_cast<uint8_t>((msg_id >> 16) & 0xFF));
        aad.push_back(static_cast<uint8_t>((msg_id >> 8) & 0xFF));
        aad.push_back(static_cast<uint8_t>(msg_id & 0xFF));

        if (!chachapoly_open(it->second.rx_key.data(), nonce, aad.data(), aad.size(),
                             frame + kBridgeE2eeHeaderLen, frame_len - kBridgeE2eeHeaderLen,
                             out_plain)) {
            return false;
        }
        if (!it->second.rx_window.accept_and_mark(ctr)) {
            out_plain.clear();
            return false;
        }
        out_sender_pid = sender;
        out_peer = &it->second;
        return true;
    }

    int send_udp_to_locked(const void* data, size_t len, const osf::UdpEndpoint& dst) {
        if (dst.is_v6()) {
            if (udp6_sock_ == kInvalidSock) return -1;
            return osf_udp_sendto(udp6_sock_, reinterpret_cast<const char*>(data),
                                  static_cast<int>(len), 0, dst.as_sockaddr(), dst.len);
        }
        if (dst.is_v4()) {
            if (udp_sock_ == kInvalidSock) return -1;
            return osf_udp_sendto(udp_sock_, reinterpret_cast<const char*>(data),
                                  static_cast<int>(len), 0, dst.as_sockaddr(), dst.len);
        }
        return -1;
    }

    static bool should_replace_direct_addr(const WanPeer& peer, const osf::UdpEndpoint& next, Clock::time_point now) {
        if (!peer.has_direct) return true;
        if (peer.direct_addr.is_v6() && next.is_v4() &&
            (now - peer.direct_last_seen) < std::chrono::seconds(6)) {
            return false;
        }
        return true;
    }

    // Never migrate peer->direct_addr from an unverified UDP packet source.
    // Refresh timestamp if already verified; otherwise send a rate-limited OSFPv2 path challenge.
    void maybe_probe_or_refresh_direct_addr_locked(WanPeer& peer,
                                                   const osf::UdpEndpoint& src_addr,
                                                   bool from_relay,
                                                   Clock::time_point now) {
        if (from_relay || !osf::is_valid_peer_candidate_ep(src_addr)) return;
        if (peer.has_direct && peer.direct_addr.equals(src_addr)) {
            peer.direct_last_seen = now;
            return;
        }
        if (!should_replace_direct_addr(peer, src_addr, now)) return;
        if (!is_valid_peer_id(my_peer_id_) || !peer.has_e2ee) return;
        if ((now - peer.last_reverse_probe) < std::chrono::seconds(1)) return;
        peer.last_reverse_probe = now;
        std::array<uint8_t, 8> rev_ch{};
        if (mbedtls_ctr_drbg_random(&drbg_, rev_ch.data(), rev_ch.size()) != 0) return;
        uint8_t probe[osf_crypto::kOsfpV2Len];
        if (osf_crypto::encode_auth_punch_cpp(
                peer.punch_key, cfg_.room_code, false,
                my_peer_id_, peer.peer_id, peer.punch_tx_counter++, rev_ch.data(), probe)) {
            if (peer.pending_challenges.size() >= 8) peer.pending_challenges.pop_front();
            peer.pending_challenges.push_back(PendingPathChallenge{rev_ch, src_addr, now});
            send_udp_to_locked(probe, sizeof(probe), src_addr);
        }
    }

    void send_encrypted_to_peer_locked(WanPeer& target, const uint8_t* bytes, size_t len, int32_t reliable) {
        auto now = Clock::now();
        if (use_mqtt_) {
            if (udp_sock_ != kInvalidSock && target.has_direct &&
                (now - target.direct_last_seen) < std::chrono::seconds(10)) {
                constexpr size_t kMaxChunk = 1150;
                const size_t approx_sealed = len + kBridgeE2eeHeaderLen + kBridgeE2eeTagLen;
                uint32_t msg_id = 0;
                if (reliable != 0 || approx_sealed > kMaxChunk) {
                    if (reliable != 0) {
                        auto& tx = peer_tx_msg_id_[target.peer_id];
                        if (tx == 0 || (tx & 0x80000000u) != 0) tx = 1;
                        msg_id = tx++;
                    } else {
                        msg_id = 0x80000000u | (next_reliable_msg_id_++ & 0x7FFFFFFFu);
                    }
                }
                std::vector<uint8_t> sealed;
                if (!seal_peer_e2ee_locked(target, bytes, len, msg_id, sealed)) return;
                send_p2p_frame_locked(target, sealed.data(), sealed.size(), msg_id, reliable, now);
                return;
            }
            std::vector<uint8_t> sealed;
            if (!seal_peer_e2ee_locked(target, bytes, len, 0, sealed)) return;
            std::string hex = hex_encode(sealed.data(), sealed.size());
            std::string json = "{\"type\":\"gbe\",\"from_peer\":\"" + json_escape(my_peer_id_) +
                               "\",\"e2ee\":2,\"hex\":\"" + hex + "\"}";
            queue_mqtt_publish_locked(room_peer_topic(target.peer_id), json);
            return;
        }

        std::vector<uint8_t> sealed;
        if (!seal_peer_e2ee_locked(target, bytes, len, 0, sealed)) return;

        if (reliable == 0 && sealed.size() <= 1200 && udp_sock_ != kInvalidSock && is_valid_peer_id(my_peer_id_)) {
            if (target.has_direct && (now - target.direct_last_seen) < std::chrono::seconds(10)) {
                std::vector<uint8_t> pkt;
                pkt.reserve(4 + sealed.size());
                pkt.insert(pkt.end(), {'O', 'S', 'F', 'E'});
                pkt.insert(pkt.end(), sealed.begin(), sealed.end());
                send_udp_to_locked(pkt.data(), pkt.size(), target.direct_addr);
                return;
            }
            if (cfg_.mode != "p2p_only" && has_relay_addr_ && has_udp_token_) {
                std::vector<uint8_t> inner;
                inner.reserve(4 + sealed.size());
                inner.insert(inner.end(), {'O', 'S', 'F', 'E'});
                inner.insert(inner.end(), sealed.begin(), sealed.end());
                std::vector<uint8_t> relay_pkt;
                if (encode_relay_v3_packet(cfg_.room_code, my_peer_id_, udp_token_,
                                           udp_relay_tx_counter_++,
                                           inner.data(), inner.size(), relay_pkt)) {
                    osf_udp_sendto(udp_sock_, reinterpret_cast<const char*>(relay_pkt.data()),
                           static_cast<int>(relay_pkt.size()), 0,
                           reinterpret_cast<const sockaddr*>(&relay_addr_),
                           sizeof(sockaddr_in));
                    return;
                }
            }
        }

        std::string hex = hex_encode(sealed.data(), sealed.size());
        std::string line = "{\"type\":\"signal\",\"target_peer\":\"" + json_escape(target.peer_id) +
                           "\",\"payload\":{\"kind\":\"gbe\",\"e2ee\":2,\"hex\":\"" + hex + "\"}}\n";
        queue_tcp_line_locked(std::move(line));
    }

    std::string room_peer_topic(const std::string& pid) const {
        return "osf/v2/r/" + topic_id_ + "/peer/" + pid;
    }

    void queue_mqtt_publish_locked(const std::string& topic, const std::string& plain_json) {
        if (mqtt_out_queue_.size() >= kMaxMqttOutQueue) return;
        std::string env;
        if (seal_mqtt_envelope_cpp(mqtt_env_key_, topic, plain_json, drbg_, env)) {
            mqtt_out_queue_.push_back(mqtt_build_publish(topic, env));
        }
    }

    bool add_local_id_locked(uint64_t sid) {
        if (std::find(local_ids_.begin(), local_ids_.end(), sid) == local_ids_.end()) {
            local_ids_.push_back(sid);
            return true;
        }
        return false;
    }

    WanPeer* find_peer_by_steam_id_locked(uint64_t sid) {
        for (auto& kv : peers_) {
            if (!kv.second.has_e2ee) continue;
            if (kv.second.primary_steam_id == sid) return &kv.second;
            if (std::find(kv.second.steam_ids.begin(), kv.second.steam_ids.end(), sid) !=
                kv.second.steam_ids.end()) {
                return &kv.second;
            }
        }
        return nullptr;
    }

    std::string build_candidates_json_locked() const {
        std::vector<std::string> cands;
        const bool allow_p2p = (cfg_.mode == "auto" || cfg_.mode == "p2p_only");
        if (allow_p2p && !lan_candidate_.empty()) cands.push_back(lan_candidate_);
        if (!stun_candidate_.empty() && (!allow_p2p || stun_candidate_ != lan_candidate_)) {
            cands.push_back(stun_candidate_);
        }
        if (allow_p2p && cfg_.enable_ipv6) {
            if (!stun_candidate_v6_.empty() &&
                std::find(cands.begin(), cands.end(), stun_candidate_v6_) == cands.end()) {
                cands.push_back(stun_candidate_v6_);
            }
            if (!local_v6_candidate_.empty() &&
                std::find(cands.begin(), cands.end(), local_v6_candidate_) == cands.end()) {
                cands.push_back(local_v6_candidate_);
            }
        }
        std::string out = "[";
        for (size_t i = 0; i < cands.size(); ++i) {
            if (i > 0) out.push_back(',');
            out += "\"" + json_escape(cands[i]) + "\"";
        }
        out.push_back(']');
        return out;
    }

    std::string build_ids_json_locked() const {
        std::string ids_json = "[";
        for (size_t i = 0; i < local_ids_.size(); ++i) {
            if (i > 0) ids_json.push_back(',');
            ids_json += std::to_string(local_ids_[i]);
        }
        ids_json.push_back(']');
        return ids_json;
    }

    std::string rich_presence_status_locked() const {
        auto it_status = rich_presence_.find("status");
        if (it_status != rich_presence_.end() && !it_status->second.empty()) return it_status->second;
        auto it_disp = rich_presence_.find("steam_display");
        if (it_disp != rich_presence_.end() && !it_disp->second.empty()) return it_disp->second;
        return app_id_ != 0 ? "In-Game" : std::string();
    }

    std::string rich_presence_connect_locked() const {
        auto it_conn = rich_presence_.find("connect");
        return it_conn != rich_presence_.end() ? it_conn->second : std::string();
    }

    void queue_mqtt_hello_locked(const std::string& topic, bool want_reply) {
        if (!is_valid_peer_id(my_peer_id_)) return;
        uint64_t sid = client_steam_id_ != 0 ? client_steam_id_
                       : (local_ids_.empty() ? 0 : local_ids_.front());
        uint64_t now_unix = current_unix_secs_cpp();
        std::string status = rich_presence_status_locked();
        std::string conn = rich_presence_connect_locked();
        osf_crypto::BridgePresenceFields fields;
        fields.msg_type = "hello";
        fields.steam_id = sid;
        fields.app_id = app_id_;
        fields.direct = 0;
        fields.ts_unix = now_unix;
        fields.name = player_name_;
        fields.status = status;
        fields.connect = conn;
        fields.ids = local_ids_;
        uint8_t sig[64] = {};
        if (!osf_crypto::sign_bridge_presence_v3_cpp(
                cfg_.room_code, my_peer_id_,
                local_ed25519_seed_.data(), local_ed25519_pk_.data(),
                local_hello_nonce_.data(), fields, sig)) {
            return;
        }
        // Withhold STUN/LAN candidates from unauthenticated hello broadcasts;
        // endpoints are released strictly inside E2EE-sealed handshake frames.
        std::string json = "{\"type\":\"hello\",\"peer_id\":\"" + json_escape(my_peer_id_) +
                           "\",\"sig_v\":3,\"ts\":" + std::to_string(now_unix) +
                           ",\"identity_pk\":\"" + hex_encode(local_ed25519_pk_.data(), 32) +
                           "\",\"hello_nonce\":\"" + hex_encode(local_hello_nonce_.data(), 16) +
                           "\",\"hello_sig\":\"" + hex_encode(sig, 64) +
                           "\",\"steam_id\":" + std::to_string(sid) +
                           ",\"name\":\"" + json_escape(player_name_) +
                           "\",\"app_id\":" + std::to_string(app_id_) +
                           ",\"reply\":" + std::string(want_reply ? "1" : "0") +
                           ",\"status\":\"" + json_escape(status) +
                           "\",\"connect\":\"" + json_escape(conn) +
                           "\",\"ids\":" + build_ids_json_locked() +
                           ",\"candidates\":[]}";
        queue_mqtt_publish_locked(topic, json);
    }

    void queue_update_peer_locked() {
        uint64_t sid = client_steam_id_ != 0 ? client_steam_id_
                       : (local_ids_.empty() ? 0 : local_ids_.front());
        std::string line = "{\"type\":\"update_peer\",\"steam_id\":" + std::to_string(sid) +
                           ",\"name\":\"" + json_escape(player_name_) +
                           "\",\"app_id\":" + std::to_string(app_id_) +
                           ",\"pubkey_hex\":\"" + hex_encode(local_ed25519_pk_.data(), 32) + "\"}\n";
        queue_tcp_line_locked(std::move(line));
    }

    void queue_peer_ids_locked(const std::string& target) {
        if (!is_valid_peer_id(my_peer_id_)) return;
        if (target != "*" && !is_valid_peer_id(target)) return;
        uint64_t now_unix = current_unix_secs_cpp();
        osf_crypto::BridgePresenceFields fields;
        fields.msg_type = "peer_ids";
        fields.steam_id = 0;
        fields.app_id = app_id_;
        fields.direct = 0;
        fields.ts_unix = now_unix;
        fields.ids = local_ids_;
        uint8_t sig[64] = {};
        if (!osf_crypto::sign_bridge_presence_v3_cpp(
                cfg_.room_code, my_peer_id_,
                local_ed25519_seed_.data(), local_ed25519_pk_.data(),
                local_hello_nonce_.data(), fields, sig)) {
            return;
        }
        // Withhold STUN/LAN candidates until the authenticated 3-step handshake completes.
        std::string line = "{\"type\":\"signal\",\"target_peer\":\"" + json_escape(target) +
                           "\",\"payload\":{\"kind\":\"peer_ids\",\"sig_v\":3,\"ts\":" +
                           std::to_string(now_unix) +
                           ",\"app_id\":" + std::to_string(app_id_) +
                           ",\"identity_pk\":\"" + hex_encode(local_ed25519_pk_.data(), 32) +
                           "\",\"hello_nonce\":\"" + hex_encode(local_hello_nonce_.data(), 16) +
                           "\",\"hello_sig\":\"" + hex_encode(sig, 64) +
                           ",\"ids\":" + build_ids_json_locked() +
                           ",\"candidates\":[]}}\n";
        queue_tcp_line_locked(std::move(line));
    }

    void configure_transport_locked() {
        ++transport_gen_;
        owner_mismatch_ = false;
        owner_verified_ = !cfg_.has_owner_pubkey ||
                          ct_equal(local_ed25519_pk_.data(), cfg_.owner_pubkey.data(), 32);
        has_room_key_ = false;
        secure_zeroize(room_key_.data(), room_key_.size());
        if (!cfg_.room_key_hex.empty()) {
            has_room_key_ = parse_hex_32(cfg_.room_key_hex, room_key_);
        } else if (!cfg_.room_passphrase.empty()) {
            if (cached_pass_valid_ &&
                cached_pass_room_code_ == cfg_.room_code &&
                cached_pass_value_ == cfg_.room_passphrase) {
                room_key_ = cached_pass_key_;
                has_room_key_ = true;
            } else if (derive_manual_room_key_cpp(cfg_.room_code, cfg_.room_passphrase, room_key_)) {
                cached_pass_room_code_ = cfg_.room_code;
                secure_zeroize_string(cached_pass_value_);
                cached_pass_value_ = cfg_.room_passphrase;
                cached_pass_key_ = room_key_;
                cached_pass_valid_ = true;
                has_room_key_ = true;
            }
        }

        use_mqtt_ = is_mqtt_signaling_str(cfg_.signaling_server);
        has_udp_token_ = false;
        secure_zeroize(udp_token_.data(), udp_token_.size());
        udp_relay_tx_counter_ = 1;
        if (use_mqtt_) {
            mqtt_brokers_ = build_mqtt_broker_list(cfg_.signaling_server, cfg_.allow_insecure_signaling);
            mqtt_broker_idx_ = 0;
            my_peer_id_ = generate_local_peer_id_locked();
            topic_id_ = derive_mqtt_topic_id_cpp("room", cfg_.room_code, has_room_key_, room_key_);
            mqtt_env_key_ = derive_mqtt_envelope_key_cpp(cfg_.room_code, has_room_key_, room_key_);
            topic_all_ = "osf/v2/r/" + topic_id_ + "/all";
            topic_me_ = "osf/v2/r/" + topic_id_ + "/peer/" + my_peer_id_;
            has_relay_addr_ = false;
        } else {
            my_peer_id_.clear();
            topic_id_.clear();
            topic_all_.clear();
            topic_me_.clear();
            secure_zeroize(mqtt_env_key_.data(), mqtt_env_key_.size());
            std::string rel = to_lower_str(trim_str(cfg_.relay_server));
            has_relay_addr_ = !rel.empty() && rel != "auto" && rel != "none" &&
                              resolve_host_port_str(cfg_.relay_server, relay_addr_);
        }
    }

    void refresh_stun_addrs_locked() {
        stun_addrs_.clear();
        if (cfg_.mode == "auto" || cfg_.mode == "p2p_only") {
            for (const auto& srv : cfg_.stun_servers) {
                sockaddr_in sa{};
                if (resolve_host_port_str(srv, sa)) {
                    stun_addrs_.push_back(osf::UdpEndpoint::from_v4(sa));
                }
                if (udp6_sock_ != kInvalidSock) {
                    osf::UdpEndpoint sa6{};
                    if (resolve_host_port_str_v6(srv, sa6)) {
                        stun_addrs_.push_back(sa6);
                    }
                }
            }
        }
    }

    void emit_peer_online_if_ready_locked(WanPeer& peer) {
        if (!peer.has_e2ee || peer.online_announced) return;
        peer.online_announced = true;
        for (uint64_t sid : peer.steam_ids) {
            push_peer_event_locked(sid, peer.app_id ? peer.app_id : app_id_, 1);
        }
    }

    void register_peer_steam_id_locked(WanPeer& peer, uint64_t sid, uint32_t p_app_id) {
        if (sid == 0) return;
        if (!peer.has_identity || !is_peer_identity_authorized_locked(peer.remote_identity_pk)) return;
        if (std::find(local_ids_.begin(), local_ids_.end(), sid) != local_ids_.end()) return;
        // Reject claiming a SteamID already bound to another authenticated/authorized identity.
        for (const auto& kv : peers_) {
            if (kv.first == peer.peer_id) continue;
            const auto& other = kv.second;
            if (!other.has_e2ee &&
                !(other.has_identity && is_peer_identity_authorized_locked(other.remote_identity_pk))) {
                continue;
            }
            if (ct_equal(other.remote_identity_pk.data(), peer.remote_identity_pk.data(), 32)) {
                continue;
            }
            if (other.primary_steam_id == sid ||
                std::find(other.steam_ids.begin(), other.steam_ids.end(), sid) != other.steam_ids.end()) {
                return;
            }
        }
        if (peer.primary_steam_id == 0) peer.primary_steam_id = sid;
        if (p_app_id != 0) peer.app_id = p_app_id;
        if (std::find(peer.steam_ids.begin(), peer.steam_ids.end(), sid) == peer.steam_ids.end()) {
            if (peer.steam_ids.size() >= kMaxPeerSteamIds) return;
            peer.steam_ids.push_back(sid);
            if (peer.online_announced) {
                push_peer_event_locked(sid, peer.app_id ? peer.app_id : app_id_, 1);
            }
        }
    }

    void emit_peer_offline_locked(const WanPeer& peer) {
        if (!peer.online_announced) return;
        for (uint64_t sid : peer.steam_ids) {
            push_peer_event_locked(sid, peer.app_id ? peer.app_id : app_id_, 0);
        }
    }

    int transport_send_locked(const uint8_t* data, size_t len) {
        if (active_tls_) return tls_.write_bytes(data, len);
        int rc = send(tcp_sock_, reinterpret_cast<const char*>(data), static_cast<int>(len), 0);
        if (rc > 0) return rc;
        return would_block_err() ? 0 : -1;
    }

    int transport_recv_locked(uint8_t* buf, size_t cap) {
        if (active_tls_) return tls_.read_bytes(buf, cap);
        int rc = recv(tcp_sock_, reinterpret_cast<char*>(buf), static_cast<int>(cap), 0);
        if (rc > 0) return rc;
        if (rc == 0) return -1;
        return would_block_err() ? 0 : -1;
    }

    void leave_active_room_locked() {
        if (joined_ && tcp_sock_ != kInvalidSock) {
            if (use_mqtt_) {
                uint8_t bsig[64] = {};
                std::string bye = "{\"type\":\"bye\",\"peer_id\":\"" + json_escape(my_peer_id_) + "\"";
                if (osf_crypto::sign_mqtt_bye_cpp(
                        cfg_.room_code, my_peer_id_,
                        local_ed25519_seed_.data(), local_ed25519_pk_.data(),
                        local_hello_nonce_.data(), bsig)) {
                    bye += ",\"identity_pk\":\"" + hex_encode(local_ed25519_pk_.data(), 32) +
                           "\",\"bye_nonce\":\"" + hex_encode(local_hello_nonce_.data(), 16) +
                           "\",\"bye_sig\":\"" + hex_encode(bsig, 64) + "\"";
                }
                bye += "}";
                std::string env;
                if (seal_mqtt_envelope_cpp(mqtt_env_key_, topic_all_, bye, drbg_, env)) {
                    auto pkt = mqtt_build_publish(topic_all_, env);
                    (void)transport_send_locked(pkt.data(), pkt.size());
                }
                const uint8_t disc[2] = {0xE0, 0x00};
                (void)transport_send_locked(disc, 2);
            } else {
                static constexpr char kLeaveMsg[] = "{\"type\":\"leave_room\"}\n";
                (void)transport_send_locked(reinterpret_cast<const uint8_t*>(kLeaveMsg), sizeof(kLeaveMsg) - 1);
            }
        }
        ++transport_gen_;
        tls_.cleanup();
        active_tls_ = false;
        close_sock(tcp_sock_);
        joined_ = false;
        has_udp_token_ = false;
        owner_verified_ = !cfg_.has_owner_pubkey ||
                          ct_equal(local_ed25519_pk_.data(), cfg_.owner_pubkey.data(), 32);
        secure_zeroize(udp_token_.data(), udp_token_.size());
        secure_zeroize(mqtt_env_key_.data(), mqtt_env_key_.size());
        for (auto& kv : peers_) {
            kv.second.zeroize_secrets();
            emit_peer_offline_locked(kv.second);
        }
        reset_runtime_queues_locked();
    }

    void reload_config_if_changed_locked(Clock::time_point& last_connect_try) {
        std::string path, raw;
        find_readable_ini(explicit_config_path_, nullptr, path, raw);
        if (path.empty() || raw.empty()) {
            secure_zeroize_string(raw);
            return;
        }
        std::array<uint8_t, 32> raw_hash{};
        const bool hashed = sha256_bytes(reinterpret_cast<const uint8_t*>(raw.data()),
                                         raw.size(), raw_hash.data());
        if (hashed && has_last_ini_hash_ && path == last_ini_path_ &&
            ct_equal(raw_hash.data(), last_ini_sha256_.data(), 32)) {
            secure_zeroize_string(raw);
            return;
        }
        last_ini_path_ = path;
        if (hashed) {
            last_ini_sha256_ = raw_hash;
            has_last_ini_hash_ = true;
        } else {
            has_last_ini_hash_ = false;
        }

        BridgeConfig next_cfg;
        next_cfg.found_ini = true;
        parse_ini_content(raw, next_cfg);
        secure_zeroize_string(raw);
        apply_env_overrides(next_cfg);

        if (next_cfg.config_error) {
            std::fprintf(stderr, "[OSF] Config error during reload: %s; disabling WAN bridge.\n",
                         next_cfg.config_error_msg.c_str());
            leave_active_room_locked();
            cfg_ = std::move(next_cfg);
            enabled_.store(false);
            use_mqtt_ = false;
            my_peer_id_.clear();
            topic_id_.clear();
            topic_all_.clear();
            topic_me_.clear();
            has_relay_addr_ = false;
            has_udp_token_ = false;
            secure_zeroize(udp_token_.data(), udp_token_.size());
            secure_zeroize(mqtt_env_key_.data(), mqtt_env_key_.size());
            secure_zeroize_string(cached_pass_value_);
            secure_zeroize(cached_pass_key_.data(), cached_pass_key_.size());
            cached_pass_valid_ = false;
            secure_zeroize(room_key_.data(), room_key_.size());
            has_room_key_ = false;
            return;
        }

        auto_accept_invites_.store(next_cfg.auto_accept_invites);
        auto_send_invites_.store(next_cfg.auto_send_invites);
        auto_invite_delay_ms_.store(next_cfg.auto_invite_delay_ms);
        auto_invite_retry_cooldown_ms_.store(next_cfg.auto_invite_retry_cooldown_ms);
        auto_invite_max_retries_.store(next_cfg.auto_invite_max_retries);
        allow_lan_fallback_.store(next_cfg.allow_lan_fallback);

        bool persona_changed = !next_cfg.player_name.empty() && next_cfg.player_name != player_name_;
        if (persona_changed) player_name_ = next_cfg.player_name;

        const bool transport_changed =
            next_cfg.room_code != cfg_.room_code ||
            next_cfg.mode != cfg_.mode ||
            next_cfg.signaling_server != cfg_.signaling_server ||
            next_cfg.relay_server != cfg_.relay_server ||
            next_cfg.room_key_hex != cfg_.room_key_hex ||
            next_cfg.room_passphrase != cfg_.room_passphrase ||
            next_cfg.allow_insecure_signaling != cfg_.allow_insecure_signaling ||
            next_cfg.has_owner_pubkey != cfg_.has_owner_pubkey ||
            (next_cfg.has_owner_pubkey && next_cfg.owner_pubkey != cfg_.owner_pubkey) ||
            next_cfg.identity_file != cfg_.identity_file ||
            next_cfg.enable_ipv6 != cfg_.enable_ipv6;

        if (!transport_changed) {
            cfg_.stun_servers = std::move(next_cfg.stun_servers);
            cfg_.auto_accept_invites = next_cfg.auto_accept_invites;
            cfg_.auto_send_invites = next_cfg.auto_send_invites;
            cfg_.auto_invite_delay_ms = next_cfg.auto_invite_delay_ms;
            cfg_.auto_invite_retry_cooldown_ms = next_cfg.auto_invite_retry_cooldown_ms;
            cfg_.auto_invite_max_retries = next_cfg.auto_invite_max_retries;
            cfg_.allow_lan_fallback = next_cfg.allow_lan_fallback;
            cfg_.enable_overlay = next_cfg.enable_overlay;
            cfg_.allowed_pubkeys = std::move(next_cfg.allowed_pubkeys);
            cfg_.approved_pubkeys = std::move(next_cfg.approved_pubkeys);
            cfg_.require_peer_approval = next_cfg.require_peer_approval;
            cfg_.allow_open_room = next_cfg.allow_open_room;
            if (enabled_.load() && joined_) {
                if (persona_changed) {
                    if (use_mqtt_) queue_mqtt_hello_locked(topic_all_, false);
                    else queue_update_peer_locked();
                }
                // Live hot-reload of AllowedPubkeys/ApprovedPubkeys: start handshakes for newly
                // authorized peers and evict/zeroize newly revoked peers immediately.
                auto it = peers_.begin();
                while (it != peers_.end()) {
                    if (it->second.has_identity) {
                        if (!is_peer_identity_authorized_locked(it->second.remote_identity_pk)) {
                            cleanup_peer_state_locked(it->first);
                            if (it->second.has_e2ee) {
                                emit_peer_offline_locked(it->second);
                                it->second.has_e2ee = false;
                                it->second.online_announced = false;
                                it->second.primary_steam_id = 0;
                                it->second.steam_ids.clear();
                            }
                            it->second.zeroize_secrets();
                        } else if (!it->second.has_e2ee && !it->second.has_pending_init &&
                                   !it->second.has_pending_resp) {
                            initiate_handshake_locked(it->second);
                        }
                    }
                    ++it;
                }
            }
            return;
        }

        leave_active_room_locked();
        cfg_ = std::move(next_cfg);
        const bool active = (cfg_.mode != "lan" && cfg_.mode != "offline" &&
                             cfg_.mode != "solo" && is_valid_room_code(cfg_.room_code));
        room_changed_.store(true);
        if (active) {
            if (!load_or_create_identity_seed_cpp(cfg_.identity_file, drbg_,
                                                   local_ed25519_seed_, local_ed25519_pk_)) {
                enabled_.store(false);
                std::fprintf(stderr, "[OSF] Failed to load IdentityFile during reload; disabling WAN bridge.\n");
                return;
            }
            (void)mbedtls_ctr_drbg_random(&drbg_, local_hello_nonce_.data(), 16);
            enabled_.store(true);
            configure_transport_locked();
            refresh_stun_addrs_locked();
            if ((cfg_.mode == "auto" || cfg_.mode == "p2p_only") &&
                udp_sock_ != kInvalidSock && lan_candidate_.empty()) {
                sockaddr_in bound{};
#if defined(_WIN32)
                int blen = sizeof(bound);
#else
                socklen_t blen = sizeof(bound);
#endif
                if (getsockname(udp_sock_, reinterpret_cast<sockaddr*>(&bound), &blen) == 0) {
                    std::string lan_ip = detect_lan_ipv4();
                    if (!lan_ip.empty()) lan_candidate_ = lan_ip + ":" + std::to_string(ntohs(bound.sin_port));
                }
            }
            if (udp_sock_ != kInvalidSock) send_stun_probes_locked();
            last_connect_try = Clock::now() - std::chrono::seconds(10);
        } else {
            enabled_.store(false);
            use_mqtt_ = false;
            my_peer_id_.clear();
            topic_id_.clear();
            topic_all_.clear();
            topic_me_.clear();
            has_relay_addr_ = false;
            has_udp_token_ = false;
            secure_zeroize(udp_token_.data(), udp_token_.size());
            secure_zeroize(mqtt_env_key_.data(), mqtt_env_key_.size());
            secure_zeroize_string(cached_pass_value_);
            secure_zeroize(cached_pass_key_.data(), cached_pass_key_.size());
            cached_pass_valid_ = false;
            secure_zeroize(room_key_.data(), room_key_.size());
            has_room_key_ = false;
        }
    }

    void setup_udp_locked() {
        if (udp_sock_ != kInvalidSock) return;
        osf_sock_t s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        if (s == kInvalidSock) return;
        sockaddr_in bind_addr{};
        bind_addr.sin_family = AF_INET;
        bind_addr.sin_addr.s_addr = INADDR_ANY;
        bind_addr.sin_port = 0;
        if (bind(s, reinterpret_cast<const sockaddr*>(&bind_addr), sizeof(bind_addr)) != 0) {
            close_sock(s);
            return;
        }
        set_nonblocking(s);
        udp_sock_ = s;

        if (cfg_.enable_ipv6 && cfg_.mode != "relay_only" && udp6_sock_ == kInvalidSock) {
            osf_sock_t s6 = socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP);
            if (s6 != kInvalidSock) {
                int v6only = 1;
                setsockopt(s6, IPPROTO_IPV6, IPV6_V6ONLY,
                           reinterpret_cast<const char*>(&v6only), sizeof(v6only));
                sockaddr_in6 bind6{};
                bind6.sin6_family = AF_INET6;
                bind6.sin6_addr = in6addr_any;
                bind6.sin6_port = 0;
                if (bind(s6, reinterpret_cast<const sockaddr*>(&bind6), sizeof(bind6)) == 0) {
                    set_nonblocking(s6);
                    udp6_sock_ = s6;
                } else {
                    close_sock(s6);
                }
            }
        }

        if (cfg_.mode == "auto" || cfg_.mode == "p2p_only") {
            sockaddr_in bound{};
#if defined(_WIN32)
            int blen = sizeof(bound);
#else
            socklen_t blen = sizeof(bound);
#endif
            if (getsockname(udp_sock_, reinterpret_cast<sockaddr*>(&bound), &blen) == 0) {
                std::string lan_ip = detect_lan_ipv4();
                if (!lan_ip.empty()) lan_candidate_ = lan_ip + ":" + std::to_string(ntohs(bound.sin_port));
            }
            if (udp6_sock_ != kInvalidSock) {
                sockaddr_in6 bound6{};
#if defined(_WIN32)
                int b6len = sizeof(bound6);
#else
                socklen_t b6len = sizeof(bound6);
#endif
                if (getsockname(udp6_sock_, reinterpret_cast<sockaddr*>(&bound6), &b6len) == 0) {
                    std::string gv6 = detect_global_ipv6();
                    if (!gv6.empty()) {
                        local_v6_candidate_ = gv6 + ":" + std::to_string(ntohs(bound6.sin6_port));
                    }
                }
            }
        } else {
            lan_candidate_.clear();
            local_v6_candidate_.clear();
        }

        if (!use_mqtt_) {
            std::string rel = to_lower_str(trim_str(cfg_.relay_server));
            has_relay_addr_ = !rel.empty() && rel != "auto" && rel != "none" &&
                              resolve_host_port_str(cfg_.relay_server, relay_addr_);
        } else {
            has_relay_addr_ = false;
        }

        refresh_stun_addrs_locked();
        if (!stun_addrs_.empty()) send_stun_probes_locked();
    }

    void send_stun_probes_locked() {
        if (udp_sock_ == kInvalidSock || stun_addrs_.empty()) return;
        const auto now = Clock::now();
        while (!pending_stun_probes_.empty() &&
               (now - pending_stun_probes_.front().sent_at) > std::chrono::seconds(15)) {
            pending_stun_probes_.pop_front();
        }
        for (size_t i = 0; i < stun_addrs_.size(); ++i) {
            std::array<uint8_t, 12> tx_id{};
            if (mbedtls_ctr_drbg_random(&drbg_, tx_id.data(), tx_id.size()) != 0) continue;
            uint8_t req[20] = {
                0x00, 0x01, 0x00, 0x00,
                0x21, 0x12, 0xA4, 0x42
            };
            std::memcpy(req + 8, tx_id.data(), 12);
            if (pending_stun_probes_.size() >= kMaxPendingStunProbes) {
                pending_stun_probes_.pop_front();
            }
            pending_stun_probes_.push_back(PendingStunProbe{stun_addrs_[i], tx_id, now});
            send_udp_to_locked(req, sizeof(req), stun_addrs_[i]);
        }
    }

    void send_udp_punches_for_peer_locked(const std::string& peer_id,
                                          WanPeer& p,
                                          Clock::time_point now) {
        if (udp_sock_ == kInvalidSock || my_peer_id_.size() != 8) return;
        if (!p.has_e2ee || p.candidates.empty()) return;
        while (!p.pending_challenges.empty() &&
               (now - p.pending_challenges.front().sent_at) > std::chrono::seconds(15)) {
            p.pending_challenges.pop_front();
        }
        uint8_t probe[osf_crypto::kOsfpV2Len];
        for (const auto& cand : p.candidates) {
            std::array<uint8_t, 8> ch{};
            if (mbedtls_ctr_drbg_random(&drbg_, ch.data(), ch.size()) != 0) continue;
            if (!osf_crypto::encode_auth_punch_cpp(
                    p.punch_key, cfg_.room_code, false,
                    my_peer_id_, peer_id, p.punch_tx_counter++, ch.data(), probe)) {
                continue;
            }
            if (p.pending_challenges.size() >= 8) p.pending_challenges.pop_front();
            p.pending_challenges.push_back(PendingPathChallenge{ch, cand, now});
            send_udp_to_locked(probe, sizeof(probe), cand);
        }
    }

    void send_udp_keepalive_and_punches_locked() {
        if (udp_sock_ == kInvalidSock || my_peer_id_.size() != 8) return;
        if (!use_mqtt_ && has_relay_addr_ && has_udp_token_ && cfg_.mode != "p2p_only") {
            std::vector<uint8_t> ka;
            if (encode_relay_v3_packet(cfg_.room_code, my_peer_id_, udp_token_,
                                       udp_relay_tx_counter_++, nullptr, 0, ka)) {
                osf_udp_sendto(udp_sock_, reinterpret_cast<const char*>(ka.data()),
                       static_cast<int>(ka.size()), 0,
                       reinterpret_cast<const sockaddr*>(&relay_addr_), sizeof(sockaddr_in));
            }
        }
        if (cfg_.mode == "auto" || cfg_.mode == "p2p_only") {
            auto now = Clock::now();
            for (auto& kv : peers_) {
                send_udp_punches_for_peer_locked(kv.first, kv.second, now);
            }
        }
    }

    bool connect_tcp_locked(std::unique_lock<std::mutex>& lock) {
        if (tcp_sock_ != kInvalidSock) return true;
        ParsedEndpoint ep;
        const bool use_mqtt_snap = use_mqtt_;
        if (use_mqtt_snap) {
            if (mqtt_brokers_.empty()) return false;
            ep = mqtt_brokers_[mqtt_broker_idx_ % mqtt_brokers_.size()];
            mqtt_broker_idx_ = (mqtt_broker_idx_ + 1) % mqtt_brokers_.size();
        } else {
            if (!parse_endpoint_str(cfg_.signaling_server, "39660", true, ep,
                                    true, cfg_.allow_insecure_signaling)) {
                return false;
            }
        }
        const uint64_t gen = transport_gen_;

        // Perform DNS resolution and non-blocking TCP connect outside mu_.
        lock.unlock();
        osf_sock_t s = kInvalidSock;
        bool connected = false;
        sockaddr_in addr{};
        if (resolve_host_port(ep.host, ep.port, addr)) {
            if (!ep.use_tls && !ep.allow_insecure && !is_sockaddr_loopback(addr)) {
                std::fprintf(stderr, "[OSF] Blocked plaintext signaling to non-loopback IP\n");
            } else {
                s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
                if (s != kInvalidSock) {
                    set_nonblocking(s);
                    int rc = osf_tcp_connect(s, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr));
                    if (rc == 0) {
                        connected = true;
                    } else if (would_block_err()) {
                        const auto deadline = Clock::now() + std::chrono::seconds(2);
                        while (running_.load() && Clock::now() < deadline) {
                            fd_set wfds, efds;
                            FD_ZERO(&wfds);
                            FD_ZERO(&efds);
                            FD_SET(s, &wfds);
                            FD_SET(s, &efds);
                            timeval tv{};
                            tv.tv_sec = 0;
                            tv.tv_usec = 100000;
                            int sel = select(static_cast<int>(s + 1), nullptr, &wfds, &efds, &tv);
                            if (sel > 0) {
                                int so_err = 0;
#if defined(_WIN32)
                                int elen = sizeof(so_err);
#else
                                socklen_t elen = sizeof(so_err);
#endif
                                if (getsockopt(s, SOL_SOCKET, SO_ERROR,
                                               reinterpret_cast<char*>(&so_err), &elen) == 0 &&
                                    so_err == 0) {
                                    connected = true;
                                }
                                break;
                            }
                            if (sel < 0) break;
                        }
                    }
                    if (!connected) close_sock(s);
                }
            }
        }
        lock.lock();

        if (!connected || s == kInvalidSock) return false;
        if (!running_.load() || !enabled_.load() || tcp_sock_ != kInvalidSock || transport_gen_ != gen) {
            close_sock(s);
            return false;
        }

        tcp_sock_ = s;
        active_tls_ = ep.use_tls;
        if (active_tls_) {
            if (!tls_.start(s, ep, drbg_)) {
                close_sock(tcp_sock_);
                active_tls_ = false;
                return false;
            }
            tls_handshake_started_ = Clock::now();
        }

        joined_ = false;
        tcp_in_buf_.clear();
        tcp_out_queue_.clear();
        mqtt_in_buf_.clear();
        mqtt_out_queue_.clear();

        if (use_mqtt_) {
            // Neutral random client_id prevents leaking room code / peer_id metadata to broker.
            uint8_t rnd[8] = {};
            (void)mbedtls_ctr_drbg_random(&drbg_, rnd, sizeof(rnd));
            mqtt_out_queue_.push_back(mqtt_build_connect("c" + hex_encode(rnd, sizeof(rnd)), 20));
        } else {
            // Request a connection challenge first so osf-relay can verify Ed25519 ownership.
            tcp_out_queue_.push_back("{\"type\":\"request_challenge\"}\n");
        }
        return true;
    }

    void handle_tcp_disconnect_locked() {
        ++transport_gen_;
        tls_.cleanup();
        active_tls_ = false;
        close_sock(tcp_sock_);
        joined_ = false;
        has_udp_token_ = false;
        owner_verified_ = !cfg_.has_owner_pubkey ||
                          ct_equal(local_ed25519_pk_.data(), cfg_.owner_pubkey.data(), 32);
        secure_zeroize(udp_token_.data(), udp_token_.size());
        for (auto& kv : peers_) {
            kv.second.zeroize_secrets();
            emit_peer_offline_locked(kv.second);
        }
        reset_runtime_queues_locked();
    }

    void process_mqtt_json_locked(const std::string& json) {
        std::string msg_type;
        if (!extract_json_string(json, "type", msg_type)) return;

        if (msg_type == "who") {
            auto now = Clock::now();
            if ((now - last_who_reply_) < std::chrono::milliseconds(500)) return;
            std::string reply_to;
            if (extract_json_string(json, "reply_to", reply_to) && is_valid_reply_to(reply_to)) {
                last_who_reply_ = now;
                bool any_direct = false;
                for (const auto& kv : peers_) {
                    if (kv.second.has_direct && (now - kv.second.direct_last_seen) < std::chrono::seconds(10)) {
                        any_direct = true;
                        break;
                    }
                }
                uint64_t sid = client_steam_id_ != 0 ? client_steam_id_
                               : (local_ids_.empty() ? 0 : local_ids_.front());
                uint64_t now_unix = current_unix_secs_cpp();
                std::string status = rich_presence_status_locked();
                std::string conn = rich_presence_connect_locked();
                osf_crypto::BridgePresenceFields fields;
                fields.msg_type = "here";
                fields.steam_id = sid;
                fields.app_id = app_id_;
                fields.direct = any_direct ? 1 : 0;
                fields.ts_unix = now_unix;
                fields.name = player_name_;
                fields.status = status;
                fields.connect = conn;
                fields.ids = local_ids_;
                uint8_t sig[64] = {};
                if (!osf_crypto::sign_bridge_presence_v3_cpp(
                        cfg_.room_code, my_peer_id_,
                        local_ed25519_seed_.data(), local_ed25519_pk_.data(),
                        local_hello_nonce_.data(), fields, sig)) {
                    return;
                }
                std::string here = "{\"type\":\"here\",\"peer_id\":\"" + json_escape(my_peer_id_) +
                                   "\",\"sig_v\":3,\"ts\":" + std::to_string(now_unix) +
                                   ",\"steam_id\":" + std::to_string(sid) +
                                   ",\"name\":\"" + json_escape(player_name_) +
                                   "\",\"app_id\":" + std::to_string(app_id_) +
                                   ",\"status\":\"" + json_escape(status) +
                                   "\",\"connect\":\"" + json_escape(conn) +
                                   "\",\"direct\":" + std::string(any_direct ? "1" : "0") +
                                   ",\"ids\":" + build_ids_json_locked() +
                                   ",\"identity_pk\":\"" + hex_encode(local_ed25519_pk_.data(), 32) +
                                   "\",\"hello_nonce\":\"" + hex_encode(local_hello_nonce_.data(), 16) +
                                   "\",\"hello_sig\":\"" + hex_encode(sig, 64) + "\"}";
                queue_mqtt_publish_locked(room_peer_topic(reply_to), here);
            }
        } else if (msg_type == "hello") {
            std::string pid, id_hex, nonce_hex, sig_hex;
            if (!extract_json_string(json, "peer_id", pid) || !is_valid_peer_id(pid) || pid == my_peer_id_) return;
            uint64_t sig_v = 0, ts_unix = 0;
            if (!extract_json_u64(json, "sig_v", sig_v) || sig_v != 3) return;
            if (!extract_json_u64(json, "ts", ts_unix) || !is_ts_fresh_cpp(ts_unix, current_unix_secs_cpp())) return;
            if (!extract_json_string(json, "identity_pk", id_hex) ||
                !extract_json_string(json, "hello_nonce", nonce_hex) ||
                !extract_json_string(json, "hello_sig", sig_hex)) {
                return;
            }
            std::array<uint8_t, 32> remote_id{};
            std::array<uint8_t, 16> remote_nonce{};
            std::array<uint8_t, 64> remote_sig{};
            if (!osf_crypto::parse_hex_fixed(id_hex, remote_id.data(), 32) ||
                !osf_crypto::parse_hex_fixed(nonce_hex, remote_nonce.data(), 16) ||
                !osf_crypto::parse_hex_fixed(sig_hex, remote_sig.data(), 64)) {
                return;
            }
            uint64_t sid = 0, p_app = 0, want_reply = 0, direct_u = 0;
            std::string pname, pstatus, pconn;
            extract_json_u64(json, "steam_id", sid);
            extract_json_u64(json, "app_id", p_app);
            extract_json_u64(json, "reply", want_reply);
            extract_json_u64(json, "direct", direct_u);
            extract_json_string(json, "name", pname);
            extract_json_string(json, "status", pstatus);
            extract_json_string(json, "connect", pconn);
            std::vector<uint64_t> ids = extract_json_u64_array(json, "ids");

            osf_crypto::BridgePresenceFields fields;
            fields.msg_type = "hello";
            fields.steam_id = sid;
            fields.app_id = static_cast<uint32_t>(p_app);
            fields.direct = static_cast<uint8_t>(direct_u != 0 ? 1 : 0);
            fields.ts_unix = ts_unix;
            fields.name = pname;
            fields.status = pstatus;
            fields.connect = pconn;
            fields.ids = ids;
            if (!osf_crypto::verify_bridge_presence_v3_cpp(
                    cfg_.room_code, pid, remote_id.data(), remote_nonce.data(), fields, remote_sig.data())) {
                return;
            }
            if (is_presence_nonce_revoked_locked(remote_id, remote_nonce)) return;

            bool is_new = (peers_.find(pid) == peers_.end());
            if (is_new && peers_.size() >= kMaxTrackedPeers) return;
            auto& p = peers_[pid];
            if (p.has_identity && !ct_equal(p.remote_identity_pk.data(), remote_id.data(), 32)) {
                return; // Reject mid-session Ed25519 identity swap
            }
            if (p.has_identity && ts_unix < p.last_hello_ts) {
                return; // Reject stale timestamp replay
            }
            bool nonce_changed = p.has_identity &&
                                 !ct_equal(p.remote_hello_nonce.data(), remote_nonce.data(), 16);
            if (nonce_changed) {
                revoke_presence_nonce_locked(p.remote_identity_pk, p.remote_hello_nonce);
                clear_peer_hs_secrets(p);
                cleanup_peer_state_locked(pid);
                if (p.has_e2ee) {
                    emit_peer_offline_locked(p);
                    p.has_e2ee = false;
                    p.online_announced = false;
                }
                p.primary_steam_id = 0;
                p.steam_ids.clear();
            }
            auto now = Clock::now();
            p.peer_id = pid;
            p.has_identity = true;
            p.remote_identity_pk = remote_id;
            p.remote_hello_nonce = remote_nonce;
            p.last_hello_ts = ts_unix;
            p.last_seen = now;

            if (!pname.empty()) p.name = pname;
            if (p_app != 0) p.app_id = static_cast<uint32_t>(p_app);
            if (p.app_id == 0) p.app_id = app_id_;

            if (is_peer_identity_authorized_locked(p.remote_identity_pk)) {
                register_peer_steam_id_locked(p, sid, p.app_id);
                for (uint64_t id_item : ids) {
                    register_peer_steam_id_locked(p, id_item, p.app_id);
                }
            }
            // Never accept plaintext candidates from hello!
            if ((want_reply != 0 || is_new) &&
                (now - p.last_hello_reply) >= std::chrono::seconds(2)) {
                p.last_hello_reply = now;
                queue_mqtt_hello_locked(room_peer_topic(pid), false);
            }
            if (!p.has_e2ee && is_peer_identity_authorized_locked(p.remote_identity_pk)) {
                initiate_handshake_locked(p);
            }
        } else if (msg_type == "bridge_hs_init") {
            std::string from_peer;
            if (extract_json_string(json, "from_peer", from_peer) && is_valid_peer_id(from_peer)) {
                handle_hs_init_locked(from_peer, json);
            }
        } else if (msg_type == "bridge_hs_resp") {
            std::string from_peer;
            if (extract_json_string(json, "from_peer", from_peer) && is_valid_peer_id(from_peer)) {
                handle_hs_resp_locked(from_peer, json);
            }
        } else if (msg_type == "bridge_hs_fin") {
            std::string from_peer;
            if (extract_json_string(json, "from_peer", from_peer) && is_valid_peer_id(from_peer)) {
                handle_hs_fin_locked(from_peer, json);
            }
        } else if (msg_type == "bye") {
            std::string pid;
            if (extract_json_string(json, "peer_id", pid) && is_valid_peer_id(pid)) {
                auto it = peers_.find(pid);
                if (it != peers_.end()) {
                    if (it->second.has_identity) {
                        std::string pk_hex, nonce_hex, sig_hex;
                        if (!extract_json_string(json, "identity_pk", pk_hex) ||
                            !extract_json_string(json, "bye_nonce", nonce_hex) ||
                            !extract_json_string(json, "bye_sig", sig_hex)) {
                            return;
                        }
                        std::array<uint8_t, 32> bpk{};
                        std::array<uint8_t, 16> bnonce{};
                        std::array<uint8_t, 64> bsig{};
                        if (!osf_crypto::parse_hex_fixed(pk_hex, bpk.data(), 32) ||
                            !osf_crypto::parse_hex_fixed(nonce_hex, bnonce.data(), 16) ||
                            !osf_crypto::parse_hex_fixed(sig_hex, bsig.data(), 64) ||
                            !ct_equal(bpk.data(), it->second.remote_identity_pk.data(), 32) ||
                            !ct_equal(bnonce.data(), it->second.remote_hello_nonce.data(), 16) ||
                            !osf_crypto::verify_mqtt_bye_cpp(cfg_.room_code, pid, bpk.data(),
                                                             bnonce.data(), bsig.data())) {
                            return;
                        }
                        revoke_presence_nonce_locked(bpk, bnonce);
                    }
                    clear_peer_hs_secrets(it->second);
                    cleanup_peer_state_locked(pid);
                    emit_peer_offline_locked(it->second);
                    peers_.erase(it);
                }
            }
        } else if (msg_type == "gbe") {
            std::string from_peer, hex;
            uint64_t e2ee = 0;
            if (!extract_json_string(json, "from_peer", from_peer) ||
                !is_valid_peer_id(from_peer) || from_peer == my_peer_id_) return;
            if (!extract_json_u64(json, "e2ee", e2ee) || e2ee != 2) return;
            if (!extract_json_string(json, "hex", hex)) return;
            std::vector<uint8_t> sealed, plain;
            if (!hex_decode(hex, sealed)) return;
            std::string auth_sender;
            WanPeer* peer = nullptr;
            if (!open_peer_e2ee_locked(sealed.data(), sealed.size(), 0, auth_sender, peer, plain)) return;
            if (auth_sender != from_peer || plain.empty() || plain.size() > kMaxWanMessageSize) return;
            peer->last_seen = Clock::now();
            if (handle_if_control_message_locked(peer, plain)) return;
            push_inbound_locked(peer->primary_steam_id, std::move(plain));
        }
    }

    void process_mqtt_incoming_locked() {
        while (mqtt_in_buf_.size() >= 2) {
            size_t rem_len = 0, mult = 1, len_bytes = 0;
            bool complete_len = false;
            for (size_t i = 1; i < mqtt_in_buf_.size() && i <= 4; ++i) {
                uint8_t b = mqtt_in_buf_[i];
                rem_len += static_cast<size_t>(b & 0x7F) * mult;
                ++len_bytes;
                if (rem_len > kMaxMqttRemLen) {
                    handle_tcp_disconnect_locked();
                    return;
                }
                if ((b & 0x80) == 0) { complete_len = true; break; }
                mult *= 128;
            }
            if (!complete_len) {
                if (len_bytes == 4) {
                    handle_tcp_disconnect_locked();
                }
                return;
            }
            size_t total_len = 1 + len_bytes + rem_len;
            if (mqtt_in_buf_.size() < total_len) break;

            uint8_t hdr = mqtt_in_buf_[0];
            const uint8_t* body = mqtt_in_buf_.data() + 1 + len_bytes;
            uint8_t pkt_type = hdr & 0xF0;

            if (pkt_type == 0x20) { // CONNACK
                if (rem_len >= 2 && body[1] == 0) {
                    joined_ = true;
                    mqtt_out_queue_.push_back(mqtt_build_subscribe(1, {topic_all_, topic_me_}));
                    queue_mqtt_hello_locked(topic_all_, true);
                    send_udp_keepalive_and_punches_locked();
                } else {
                    mqtt_in_buf_.erase(mqtt_in_buf_.begin(), mqtt_in_buf_.begin() + total_len);
                    handle_tcp_disconnect_locked();
                    return;
                }
            } else if (pkt_type == 0x30) { // PUBLISH
                if (rem_len >= 2) {
                    size_t tlen = (static_cast<size_t>(body[0]) << 8) | static_cast<size_t>(body[1]);
                    uint8_t qos = (hdr >> 1) & 0x03;
                    size_t poff = 2 + tlen + (qos > 0 ? 2 : 0);
                    if (2 + tlen <= rem_len && poff <= rem_len) {
                        std::string topic(reinterpret_cast<const char*>(body + 2), tlen);
                        if (topic == topic_all_ || topic == topic_me_) {
                            std::string env_payload(reinterpret_cast<const char*>(body + poff), rem_len - poff);
                            std::string plain_json;
                            std::array<uint8_t, 12> env_nonce{};
                            if (open_mqtt_envelope_cpp(mqtt_env_key_, topic, env_payload, plain_json, env_nonce) &&
                                record_mqtt_nonce_locked(env_nonce)) {
                                process_mqtt_json_locked(plain_json);
                            }
                        }
                    }
                }
            }
            mqtt_in_buf_.erase(mqtt_in_buf_.begin(), mqtt_in_buf_.begin() + total_len);
        }
    }

    void process_signal_line_locked(const std::string& line) {
        std::string msg_type;
        if (!extract_json_string(line, "type", msg_type)) return;

        if (msg_type == "challenge") {
            std::string pid, nonce_hex;
            if (!extract_json_string(line, "peer_id", pid) ||
                !extract_json_string(line, "nonce", nonce_hex)) {
                return;
            }
            std::array<uint8_t, 16> nonce{};
            if (!osf_crypto::parse_hex_fixed(nonce_hex, nonce.data(), 16)) return;
            uint8_t sig[64] = {};
            if (!osf_crypto::sign_relay_owner_auth_cpp(
                    "join_or_create_room", cfg_.room_code, pid, nonce.data(),
                    local_ed25519_seed_.data(), local_ed25519_pk_.data(), {}, sig)) {
                return;
            }
            uint64_t sid = client_steam_id_ != 0 ? client_steam_id_
                           : (local_ids_.empty() ? 0 : local_ids_.front());
            std::string owner_fields;
            if (cfg_.has_owner_pubkey) {
                std::string owner_hex = hex_encode(cfg_.owner_pubkey.data(), 32);
                owner_fields = ",\"expected_owner_pubkey\":\"" + owner_hex + "\"";
                if (ct_equal(local_ed25519_pk_.data(), cfg_.owner_pubkey.data(), 32)) {
                    owner_fields += ",\"owner_pubkey\":\"" + owner_hex + "\"";
                }
            }
            std::string join_msg =
                "{\"type\":\"join_or_create_room\",\"code\":\"" + json_escape(cfg_.room_code) +
                "\",\"steam_id\":" + std::to_string(sid) +
                ",\"name\":\"" + json_escape(player_name_) +
                "\",\"app_id\":" + std::to_string(app_id_) +
                ",\"pubkey_hex\":\"" + hex_encode(local_ed25519_pk_.data(), 32) +
                "\",\"auth_sig\":\"" + hex_encode(sig, 64) + "\"" + owner_fields + "}\n";
            tcp_out_queue_.push_back(std::move(join_msg));
            return;
        }
        if (msg_type == "joined_room" || msg_type == "room_created") {
            if (cfg_.has_owner_pubkey) {
                std::string returned_owner_hex;
                std::array<uint8_t, 32> returned_owner{};
                if (!extract_json_string(line, "owner_pubkey", returned_owner_hex) ||
                    !osf_crypto::parse_hex_fixed(returned_owner_hex, returned_owner.data(), 32) ||
                    !ct_equal(returned_owner.data(), cfg_.owner_pubkey.data(), 32)) {
                    owner_mismatch_ = true;
                    handle_tcp_disconnect_locked();
                    return;
                }
                owner_verified_ = true;
            }
            std::string pid, tok_hex;
            if (extract_json_string(line, "peer_id", pid)) my_peer_id_ = pid;
            if (extract_json_string(line, "udp_token", tok_hex)) {
                std::vector<uint8_t> tok;
                if (hex_decode(trim_str(tok_hex), tok) && tok.size() == 16) {
                    std::memcpy(udp_token_.data(), tok.data(), 16);
                    has_udp_token_ = true;
                    udp_relay_tx_counter_ = 1;
                }
            }
            joined_ = true;
            for (const auto& existing_pid : extract_json_string_array(line, "existing_peers")) {
                if (is_valid_peer_id(existing_pid) && existing_pid != my_peer_id_ &&
                    peers_.find(existing_pid) == peers_.end() && peers_.size() < kMaxTrackedPeers) {
                    WanPeer p;
                    p.peer_id = existing_pid;
                    p.app_id = app_id_;
                    p.last_seen = Clock::now();
                    peers_[existing_pid] = std::move(p);
                }
            }
            queue_peer_ids_locked("*");
            send_udp_keepalive_and_punches_locked();
        } else if (msg_type == "peer_joined") {
            std::string pid;
            if (extract_json_string(line, "peer_id", pid) && is_valid_peer_id(pid) && pid != my_peer_id_) {
                if (peers_.find(pid) == peers_.end() && peers_.size() < kMaxTrackedPeers) {
                    WanPeer p;
                    p.peer_id = pid;
                    p.app_id = app_id_;
                    p.last_seen = Clock::now();
                    peers_[pid] = std::move(p);
                }
                queue_peer_ids_locked(pid);
            }
        } else if (msg_type == "peer_updated") {
            std::string pid;
            if (extract_json_string(line, "peer_id", pid) && is_valid_peer_id(pid) && pid != my_peer_id_) {
                auto it = peers_.find(pid);
                if (it != peers_.end()) {
                    it->second.last_seen = Clock::now();
                    if (!it->second.has_e2ee) {
                        std::string pname;
                        if (extract_json_string(line, "name", pname) && !pname.empty()) {
                            it->second.name = pname;
                        }
                    }
                }
            }
        } else if (msg_type == "peer_left") {
            std::string pid;
            if (extract_json_string(line, "peer_id", pid) && is_valid_peer_id(pid)) {
                auto it = peers_.find(pid);
                if (it != peers_.end()) {
                    clear_peer_hs_secrets(it->second);
                    cleanup_peer_state_locked(pid);
                    emit_peer_offline_locked(it->second);
                    peers_.erase(it);
                }
            }
        } else if (msg_type == "signal") {
            std::string from_peer, kind;
            if (!extract_json_string(line, "from_peer", from_peer) ||
                !is_valid_peer_id(from_peer) || from_peer == my_peer_id_) return;
            if (!extract_json_string(line, "kind", kind)) return;

            if (peers_.find(from_peer) == peers_.end() && peers_.size() >= kMaxTrackedPeers) return;
            auto& p = peers_[from_peer];
            p.peer_id = from_peer;
            p.last_seen = Clock::now();
            if (p.app_id == 0) p.app_id = app_id_;

            if (kind == "peer_ids") {
                std::string id_hex, nonce_hex, sig_hex;
                uint64_t sig_v = 0, ts_unix = 0, p_app = 0;
                if (!extract_json_u64(line, "sig_v", sig_v) || sig_v != 3) return;
                if (!extract_json_u64(line, "ts", ts_unix) || !is_ts_fresh_cpp(ts_unix, current_unix_secs_cpp())) return;
                if (!extract_json_string(line, "identity_pk", id_hex) ||
                    !extract_json_string(line, "hello_nonce", nonce_hex) ||
                    !extract_json_string(line, "hello_sig", sig_hex)) {
                    return;
                }
                extract_json_u64(line, "app_id", p_app);
                std::vector<uint64_t> ids = extract_json_u64_array(line, "ids");
                std::array<uint8_t, 32> remote_id{};
                std::array<uint8_t, 16> remote_nonce{};
                std::array<uint8_t, 64> remote_sig{};
                osf_crypto::BridgePresenceFields fields;
                fields.msg_type = "peer_ids";
                fields.steam_id = 0;
                fields.app_id = static_cast<uint32_t>(p_app);
                fields.direct = 0;
                fields.ts_unix = ts_unix;
                fields.ids = ids;
                if (!osf_crypto::parse_hex_fixed(id_hex, remote_id.data(), 32) ||
                    !osf_crypto::parse_hex_fixed(nonce_hex, remote_nonce.data(), 16) ||
                    !osf_crypto::parse_hex_fixed(sig_hex, remote_sig.data(), 64) ||
                    !osf_crypto::verify_bridge_presence_v3_cpp(cfg_.room_code, from_peer,
                                                               remote_id.data(), remote_nonce.data(),
                                                               fields, remote_sig.data())) {
                    return;
                }
                if (is_presence_nonce_revoked_locked(remote_id, remote_nonce)) return;
                if (p.has_identity && !ct_equal(p.remote_identity_pk.data(), remote_id.data(), 32)) {
                    return;
                }
                if (p.has_identity && ts_unix < p.last_hello_ts) return;
                bool nonce_changed = p.has_identity &&
                                     !ct_equal(p.remote_hello_nonce.data(), remote_nonce.data(), 16);
                if (nonce_changed) {
                    revoke_presence_nonce_locked(p.remote_identity_pk, p.remote_hello_nonce);
                    clear_peer_hs_secrets(p);
                    cleanup_peer_state_locked(from_peer);
                    if (p.has_e2ee) {
                        emit_peer_offline_locked(p);
                        p.has_e2ee = false;
                        p.online_announced = false;
                    }
                    p.primary_steam_id = 0;
                    p.steam_ids.clear();
                }
                p.has_identity = true;
                p.remote_identity_pk = remote_id;
                p.remote_hello_nonce = remote_nonce;
                p.last_hello_ts = ts_unix;
                if (p_app != 0) p.app_id = static_cast<uint32_t>(p_app);
                if (is_peer_identity_authorized_locked(p.remote_identity_pk)) {
                    for (uint64_t sid : ids) {
                        register_peer_steam_id_locked(p, sid, p.app_id);
                    }
                }
                // Never accept plaintext candidates from peer_ids!
                if (!p.has_e2ee && is_peer_identity_authorized_locked(p.remote_identity_pk)) {
                    initiate_handshake_locked(p);
                }
            } else if (kind == "bridge_hs_init") {
                handle_hs_init_locked(from_peer, line);
            } else if (kind == "bridge_hs_resp") {
                handle_hs_resp_locked(from_peer, line);
            } else if (kind == "bridge_hs_fin") {
                handle_hs_fin_locked(from_peer, line);
            } else if (kind == "gbe") {
                uint64_t e2ee = 0;
                std::string hex;
                if (!extract_json_u64(line, "e2ee", e2ee) || e2ee != 2) return;
                if (!extract_json_string(line, "hex", hex)) return;
                std::vector<uint8_t> sealed, plain;
                if (!hex_decode(hex, sealed)) return;
                std::string auth_sender;
                WanPeer* peer = nullptr;
                if (!open_peer_e2ee_locked(sealed.data(), sealed.size(), 0, auth_sender, peer, plain)) return;
                if (auth_sender != from_peer || plain.empty() || plain.size() > kMaxWanMessageSize) return;
                if (handle_if_control_message_locked(peer, plain)) return;
                push_inbound_locked(peer->primary_steam_id, std::move(plain));
            }
        }
    }

    void process_udp_packet_locked(const uint8_t* data, size_t len, const osf::UdpEndpoint& src_addr) {
        // STUN Binding Response (RFC 5389)
        if (len >= 20 && data[0] == 0x01 && data[1] == 0x01 &&
            data[4] == 0x21 && data[5] == 0x12 && data[6] == 0xA4 && data[7] == 0x42) {
            const uint16_t msg_len = static_cast<uint16_t>((data[2] << 8) | data[3]);
            if (20 + static_cast<size_t>(msg_len) > len) return;
            const auto now = Clock::now();
            while (!pending_stun_probes_.empty() &&
                   (now - pending_stun_probes_.front().sent_at) > std::chrono::seconds(15)) {
                pending_stun_probes_.pop_front();
            }
            bool matched = false;
            std::array<uint8_t, 12> matched_tx{};
            for (auto pit = pending_stun_probes_.begin(); pit != pending_stun_probes_.end(); ++pit) {
                if (pit->addr.equals(src_addr) &&
                    ct_equal(pit->tx_id.data(), data + 8, 12)) {
                    matched_tx = pit->tx_id;
                    pending_stun_probes_.erase(pit);
                    matched = true;
                    break;
                }
            }
            if (!matched) return;
            osf::UdpEndpoint mapped{};
            if (osf::parse_stun_mapped_addr(data, len, matched_tx.data(), mapped) &&
                osf::is_valid_peer_candidate_ep(mapped)) {
                std::string formatted = mapped.format();
                if (!formatted.empty()) {
                    bool changed = false;
                    if (mapped.is_v6()) {
                        if (stun_candidate_v6_ != formatted) {
                            stun_candidate_v6_ = formatted;
                            changed = true;
                        }
                    } else if (stun_candidate_ != formatted) {
                        stun_candidate_ = formatted;
                        changed = true;
                    }
                    if (changed && joined_) {
                        // Only send candidate updates inside E2EE channel to authenticated peers!
                        send_encrypted_candidate_update_locked();
                    }
                }
            }
            return;
        }

        // Authenticated OSFPv2 direct P2P punch probe / ack (45 bytes: counter + challenge + HMAC)
        if (len == osf_crypto::kOsfpV2Len && std::memcmp(data, "OSFP", 4) == 0 && (data[4] == 0x10 || data[4] == 0x11)) {
            std::string from_peer(reinterpret_cast<const char*>(data + 5), 8);
            if (!is_valid_peer_id(from_peer)) return;
            auto it = peers_.find(from_peer);
            if (it != peers_.end() && it->second.has_e2ee) {
                WanPeer& p = it->second;
                bool is_ack = false;
                std::string verified_sender;
                uint64_t counter = 0;
                uint8_t challenge[8] = {};
                if (osf_crypto::verify_auth_punch_cpp(
                        p.punch_key, cfg_.room_code, my_peer_id_,
                        data, len, is_ack, verified_sender, counter, challenge) &&
                    verified_sender == from_peer &&
                    p.punch_rx_window.accept_and_mark(counter)) {
                    auto now = Clock::now();
                    p.last_seen = now;
                    if (!is_ack) {
                        if (is_valid_peer_id(my_peer_id_)) {
                            uint8_t ack[osf_crypto::kOsfpV2Len];
                            if (osf_crypto::encode_auth_punch_cpp(
                                    p.punch_key, cfg_.room_code, true,
                                    my_peer_id_, from_peer, p.punch_tx_counter++, challenge, ack)) {
                                send_udp_to_locked(ack, sizeof(ack), src_addr);
                            }
                            // Return-routability: send our own challenge probe before trusting src_addr.
                            if ((now - p.last_reverse_probe) >= std::chrono::seconds(1) &&
                                osf::is_valid_peer_candidate_ep(src_addr)) {
                                p.last_reverse_probe = now;
                                std::array<uint8_t, 8> rev_ch{};
                                if (mbedtls_ctr_drbg_random(&drbg_, rev_ch.data(), rev_ch.size()) == 0) {
                                    uint8_t probe[osf_crypto::kOsfpV2Len];
                                    if (osf_crypto::encode_auth_punch_cpp(
                                            p.punch_key, cfg_.room_code, false,
                                            my_peer_id_, from_peer, p.punch_tx_counter++, rev_ch.data(), probe)) {
                                        if (p.pending_challenges.size() >= 8) p.pending_challenges.pop_front();
                                        p.pending_challenges.push_back(PendingPathChallenge{rev_ch, src_addr, now});
                                        send_udp_to_locked(probe, sizeof(probe), src_addr);
                                    }
                                }
                            }
                        }
                    } else {
                        for (auto cit = p.pending_challenges.begin(); cit != p.pending_challenges.end(); ++cit) {
                            if ((now - cit->sent_at) <= std::chrono::seconds(15) &&
                                cit->addr.equals(src_addr) &&
                                ct_equal(cit->challenge.data(), challenge, 8)) {
                                p.pending_challenges.erase(cit);
                                if (should_replace_direct_addr(p, src_addr, now)) {
                                    p.direct_addr = src_addr;
                                    p.has_direct = true;
                                    p.direct_last_seen = now;
                                }
                                break;
                            }
                        }
                    }
                }
            }
            return;
        }

        // Unwrap relayed v3 prefix: [8B sender_peer_id][payload] (relay strips outer header + HMAC)
        const uint8_t* payload = data;
        size_t payload_len = len;
        bool from_relay = has_relay_addr_ && src_addr.is_v4() &&
            src_addr.as_v4()->sin_addr.s_addr == relay_addr_.sin_addr.s_addr &&
            src_addr.as_v4()->sin_port == relay_addr_.sin_port;
        std::string relay_sender_hint;
        if (from_relay && len > 12 && std::memcmp(data + 8, "OSFE", 4) == 0) {
            relay_sender_hint.assign(reinterpret_cast<const char*>(data), 8);
            payload = data + 8;
            payload_len = len - 8;
        }

        // E2EE unicast frame: "OSFE" + OSFB v2 sealed envelope
        if (payload_len > 4 + kBridgeE2eeHeaderLen + kBridgeE2eeTagLen &&
            std::memcmp(payload, "OSFE", 4) == 0) {
            std::string auth_sender;
            WanPeer* peer = nullptr;
            std::vector<uint8_t> plain;
            if (!open_peer_e2ee_locked(payload + 4, payload_len - 4, 0, auth_sender, peer, plain)) {
                return;
            }
            if (!relay_sender_hint.empty() && relay_sender_hint != auth_sender) return;
            const auto now = Clock::now();
            peer->last_seen = now;
            maybe_probe_or_refresh_direct_addr_locked(*peer, src_addr, from_relay, now);
            if (!plain.empty() && plain.size() <= kMaxWanMessageSize) {
                if (!handle_if_control_message_locked(peer, plain)) {
                    push_inbound_locked(peer->primary_steam_id, std::move(plain));
                }
            }
            return;
        }

        // Authenticated reliable/chunked ACK: [8B sender_pid]["OSFA"][4B msg_id][2B chunk_idx][16B MAC]
        if (len == kMaxOsfaAckLen && std::memcmp(data + 8, "OSFA", 4) == 0) {
            std::string from_peer(reinterpret_cast<const char*>(data), 8);
            if (!is_valid_peer_id(from_peer)) return;
            auto it = peers_.find(from_peer);
            if (it == peers_.end() || !it->second.has_e2ee) return;
            uint32_t msg_id = (static_cast<uint32_t>(data[12]) << 24) |
                              (static_cast<uint32_t>(data[13]) << 16) |
                              (static_cast<uint32_t>(data[14]) << 8) |
                              static_cast<uint32_t>(data[15]);
            uint16_t chunk_idx = static_cast<uint16_t>((data[16] << 8) | data[17]);
            uint8_t expected[16] = {};
            if (!osf_crypto::compute_osfa_ack_tag_cpp(
                    it->second.punch_key, cfg_.room_code, from_peer, my_peer_id_,
                    msg_id, chunk_idx, expected) ||
                !ct_equal(expected, data + 18, 16)) {
                return;
            }
            pending_reliable_.erase(make_reliable_key(from_peer, msg_id, chunk_idx));
            return;
        }

        // Authenticated reliable/chunked E2EE frame:
        // [8B sender_pid]["OSFR"][4B msg_id][2B chunk_idx][2B total_chunks][16B MAC][sealed_chunk]
        if (len > kMaxOsfrHeaderLen && std::memcmp(data + 8, "OSFR", 4) == 0) {
            std::string from_peer(reinterpret_cast<const char*>(data), 8);
            if (!is_valid_peer_id(from_peer)) return;
            auto it = peers_.find(from_peer);
            if (it == peers_.end() || !it->second.has_e2ee) return;

            const size_t chunk_len = len - kMaxOsfrHeaderLen;
            if (chunk_len > kMaxOsfrChunkPayload) return;

            uint32_t msg_id = (static_cast<uint32_t>(data[12]) << 24) |
                              (static_cast<uint32_t>(data[13]) << 16) |
                              (static_cast<uint32_t>(data[14]) << 8) |
                              static_cast<uint32_t>(data[15]);
            uint16_t chunk_idx = static_cast<uint16_t>((data[16] << 8) | data[17]);
            uint16_t total_chunks = static_cast<uint16_t>((data[18] << 8) | data[19]);
            if (total_chunks == 0 || total_chunks > kMaxReassemblyChunks || chunk_idx >= total_chunks) return;

            uint8_t expected[16] = {};
            if (!osf_crypto::compute_osfr_chunk_tag_cpp(
                    it->second.punch_key, cfg_.room_code, from_peer, my_peer_id_,
                    msg_id, chunk_idx, total_chunks, data + kMaxOsfrHeaderLen, chunk_len, expected) ||
                !ct_equal(expected, data + 20, 16)) {
                return;
            }

            const auto ack_now = Clock::now();
            const bool path_verified = !from_relay && it->second.has_direct &&
                                       it->second.direct_addr.equals(src_addr);
            bool allow_direct_ack = path_verified;
            if (!allow_direct_ack && !from_relay && osf::is_valid_peer_candidate_ep(src_addr)) {
                if ((ack_now - it->second.unverified_ack_window_start) >= std::chrono::seconds(1)) {
                    it->second.unverified_ack_window_start = ack_now;
                    it->second.unverified_ack_window_count = 0;
                }
                if (it->second.unverified_ack_window_count < 4) {
                    it->second.unverified_ack_window_count++;
                    allow_direct_ack = true;
                }
            }
            if (is_valid_peer_id(my_peer_id_) && allow_direct_ack) {
                uint8_t ack[kMaxOsfaAckLen];
                std::memcpy(ack, my_peer_id_.data(), 8);
                std::memcpy(ack + 8, "OSFA", 4);
                std::memcpy(ack + 12, data + 12, 6);
                if (osf_crypto::compute_osfa_ack_tag_cpp(
                        it->second.punch_key, cfg_.room_code, my_peer_id_, from_peer,
                        msg_id, chunk_idx, ack + 18)) {
                    send_udp_to_locked(ack, sizeof(ack), src_addr);
                }
            }

            if (total_chunks == 1) {
                deliver_reassembled_e2ee_locked(from_peer, msg_id, data + kMaxOsfrHeaderLen, chunk_len, src_addr, from_relay);
                return;
            }

            std::string rkey = from_peer + ":" + std::to_string(msg_id);
            auto rit = reassembly_.find(rkey);
            if (rit == reassembly_.end()) {
                if (reassembly_.size() >= kMaxReassemblyEntries) return;
                const std::string peer_prefix = from_peer + ":";
                size_t peer_slots = 0;
                for (const auto& rkv : reassembly_) {
                    if (rkv.first.compare(0, peer_prefix.size(), peer_prefix) == 0) ++peer_slots;
                }
                if (peer_slots >= kMaxReassemblyEntriesPerPeer) return;
                rit = reassembly_.emplace(rkey, ReassemblyEntry{}).first;
            }
            auto& entry = rit->second;
            if (entry.chunks.empty()) {
                entry.total_chunks = total_chunks;
                entry.chunks.resize(total_chunks);
                entry.received.assign(total_chunks, 0);
                entry.created_at = Clock::now();
            }
            if (entry.total_chunks == total_chunks && !entry.received[chunk_idx]) {
                if (entry.total_bytes + chunk_len > kMaxWanMessageSize + 64 ||
                    reassembly_total_bytes_ + chunk_len > kMaxGlobalReassemblyBytes) {
                    if (reassembly_total_bytes_ >= entry.total_bytes) {
                        reassembly_total_bytes_ -= entry.total_bytes;
                    } else {
                        reassembly_total_bytes_ = 0;
                    }
                    reassembly_.erase(rit);
                    return;
                }
                entry.chunks[chunk_idx].assign(data + kMaxOsfrHeaderLen, data + len);
                entry.received[chunk_idx] = 1;
                entry.received_count++;
                entry.total_bytes += chunk_len;
                reassembly_total_bytes_ += chunk_len;
                if (entry.received_count == entry.total_chunks) {
                    std::vector<uint8_t> full;
                    full.reserve(entry.total_bytes);
                    bool overflow = false;
                    for (const auto& c : entry.chunks) {
                        if (full.size() + c.size() > kMaxWanMessageSize + 64) {
                            overflow = true;
                            break;
                        }
                        full.insert(full.end(), c.begin(), c.end());
                    }
                    if (reassembly_total_bytes_ >= entry.total_bytes) {
                        reassembly_total_bytes_ -= entry.total_bytes;
                    } else {
                        reassembly_total_bytes_ = 0;
                    }
                    reassembly_.erase(rit);
                    if (overflow) return;
                    deliver_reassembled_e2ee_locked(from_peer, msg_id, full.data(), full.size(), src_addr, from_relay);
                }
            }
        }
    }

    void deliver_reassembled_e2ee_locked(const std::string& from_peer,
                                         uint32_t msg_id,
                                         const uint8_t* sealed,
                                         size_t sealed_len,
                                         const osf::UdpEndpoint& src_addr,
                                         bool from_relay) {
        std::string auth_sender;
        WanPeer* peer = nullptr;
        std::vector<uint8_t> plain;
        if (!open_peer_e2ee_locked(sealed, sealed_len, msg_id, auth_sender, peer, plain)) return;
        if (auth_sender != from_peer || plain.empty() || plain.size() > kMaxWanMessageSize) return;
        peer->last_seen = Clock::now();
        maybe_probe_or_refresh_direct_addr_locked(*peer, src_addr, from_relay, peer->last_seen);
        if (handle_if_control_message_locked(peer, plain)) return;
        if ((msg_id & 0x80000000u) == 0) {
            deliver_reliable_ordered_locked(from_peer, peer->primary_steam_id, msg_id, std::move(plain));
        } else {
            push_inbound_locked(peer->primary_steam_id, std::move(plain));
        }
    }

    void worker_loop() {
        auto last_connect_try = Clock::now() - std::chrono::seconds(10);
        auto last_keepalive = Clock::now() - std::chrono::seconds(10);
        auto last_fast_punch = Clock::now() - std::chrono::seconds(10);
        auto last_stun = Clock::now();
        auto last_mqtt_ping = Clock::now();
        auto last_tcp_relay_ping = Clock::now();
        auto last_cfg_check = Clock::now();
        std::vector<uint8_t> udp_buf(65536);
        uint8_t io_buf[16384];

        while (running_) {
            {
                std::unique_lock<std::mutex> lock(mu_);
                auto now = Clock::now();
                for (auto it = pending_reliable_.begin(); it != pending_reliable_.end(); ) {
                    if (now - it->second.last_sent >= std::chrono::milliseconds(80)) {
                        if (it->second.retries >= 25) {
                            it = pending_reliable_.erase(it);
                            continue;
                        }
                        send_udp_to_locked(it->second.pkt.data(), it->second.pkt.size(), it->second.addr);
                        it->second.last_sent = now;
                        it->second.retries++;
                    }
                    ++it;
                }
                for (auto it = reassembly_.begin(); it != reassembly_.end(); ) {
                    if (now - it->second.created_at > std::chrono::seconds(10)) {
                        if (reassembly_total_bytes_ >= it->second.total_bytes) {
                            reassembly_total_bytes_ -= it->second.total_bytes;
                        } else {
                            reassembly_total_bytes_ = 0;
                        }
                        it = reassembly_.erase(it);
                    } else {
                        ++it;
                    }
                }
                for (size_t sent_now = 0; sent_now < 8 && !p2p_send_queue_.empty(); ++sent_now) {
                    auto item = std::move(p2p_send_queue_.front());
                    p2p_send_queue_.pop_front();
                    send_queued_chunk_locked(std::move(item), now);
                }
                for (auto& kv : peer_fifo_) {
                    auto& st = kv.second;
                    if (!st.holdback.empty() && (now - st.last_progress) > std::chrono::seconds(2)) {
                        st.next_expected_msg_id = st.holdback.begin()->first;
                        drain_peer_holdback_locked(kv.first, st);
                    }
                }

                if ((now - last_cfg_check) >= std::chrono::milliseconds(300)) {
                    last_cfg_check = now;
                    reload_config_if_changed_locked(last_connect_try);
                }

                if (enabled_.load() && !owner_mismatch_) {
                    setup_udp_locked();
                    if (tcp_sock_ == kInvalidSock && (now - last_connect_try) >= std::chrono::seconds(2)) {
                        last_connect_try = now;
                        connect_tcp_locked(lock);
                        now = Clock::now();
                    }

                    if (tcp_sock_ != kInvalidSock) {
                        bool io_ready = true;
                        if (active_tls_) {
                            int hs = tls_.step_handshake();
                            if (hs < 0) {
                                handle_tcp_disconnect_locked();
                                io_ready = false;
                            } else if (hs == 0) {
                                if ((now - tls_handshake_started_) > kTlsHandshakeTimeout) {
                                    std::fprintf(stderr, "[OSF] TLS handshake timed out after 10s; reconnecting.\n");
                                    handle_tcp_disconnect_locked();
                                }
                                io_ready = false;
                            }
                        }
                        if (io_ready) {
                            if (use_mqtt_) {
                                while (!mqtt_out_queue_.empty()) {
                                    auto& front = mqtt_out_queue_.front();
                                    int sent = transport_send_locked(front.data(), front.size());
                                    if (sent > 0) {
                                        if (static_cast<size_t>(sent) == front.size()) mqtt_out_queue_.pop_front();
                                        else { front.erase(front.begin(), front.begin() + sent); break; }
                                    } else if (sent < 0) {
                                        handle_tcp_disconnect_locked();
                                        break;
                                    } else break;
                                }
                            } else {
                                while (!tcp_out_queue_.empty()) {
                                    std::string& front = tcp_out_queue_.front();
                                    int sent = transport_send_locked(
                                        reinterpret_cast<const uint8_t*>(front.data()), front.size());
                                    if (sent > 0) {
                                        if (static_cast<size_t>(sent) == front.size()) tcp_out_queue_.pop_front();
                                        else { front.erase(0, static_cast<size_t>(sent)); break; }
                                    } else if (sent < 0) {
                                        handle_tcp_disconnect_locked();
                                        break;
                                    } else break;
                                }
                            }
                        }

                        if (tcp_sock_ != kInvalidSock && io_ready) {
                            size_t read_this_tick = 0;
                            for (; read_this_tick < kMaxRecvPerTick; ) {
                                int n = transport_recv_locked(io_buf, sizeof(io_buf));
                                if (n > 0) {
                                    read_this_tick += static_cast<size_t>(n);
                                    if (use_mqtt_) {
                                        if (mqtt_in_buf_.size() + static_cast<size_t>(n) > kMaxMqttInBuf) {
                                            handle_tcp_disconnect_locked();
                                            break;
                                        }
                                        mqtt_in_buf_.insert(mqtt_in_buf_.end(), io_buf, io_buf + n);
                                    } else {
                                        if (tcp_in_buf_.size() + static_cast<size_t>(n) > kMaxTcpInBuf) {
                                            handle_tcp_disconnect_locked();
                                            break;
                                        }
                                        tcp_in_buf_.append(reinterpret_cast<const char*>(io_buf), static_cast<size_t>(n));
                                    }
                                } else if (n < 0) {
                                    handle_tcp_disconnect_locked();
                                    break;
                                } else break;
                            }
                            if (tcp_sock_ != kInvalidSock) {
                                if (use_mqtt_) {
                                    process_mqtt_incoming_locked();
                                } else {
                                    size_t nl = std::string::npos;
                                    while ((nl = tcp_in_buf_.find('\n')) != std::string::npos) {
                                        std::string line = trim_str(tcp_in_buf_.substr(0, nl));
                                        tcp_in_buf_.erase(0, nl + 1);
                                        if (!line.empty()) process_signal_line_locked(line);
                                    }
                                }
                            }
                        }
                    }

                    if (udp_sock_ != kInvalidSock || udp6_sock_ != kInvalidSock) {
                        for (osf_sock_t rsock : {udp_sock_, udp6_sock_}) {
                            if (rsock == kInvalidSock) continue;
                            for (;;) {
                                sockaddr_storage src_ss{};
#if defined(_WIN32)
                                int srclen = sizeof(src_ss);
#else
                                socklen_t srclen = sizeof(src_ss);
#endif
                                int n = recvfrom(rsock, reinterpret_cast<char*>(udp_buf.data()),
                                                 static_cast<int>(udp_buf.size()), 0,
                                                 reinterpret_cast<sockaddr*>(&src_ss), &srclen);
                                if (n > 0) {
                                    osf::UdpEndpoint src_ep{};
                                    if (osf::UdpEndpoint::from_sockaddr(src_ss, srclen, src_ep)) {
                                        process_udp_packet_locked(udp_buf.data(), static_cast<size_t>(n), src_ep);
                                    }
                                } else {
                                    break;
                                }
                            }
                        }
                        if ((now - last_stun) >= std::chrono::seconds(15)) {
                            last_stun = now;
                            send_stun_probes_locked();
                        }
                        if (joined_) {
                            bool needs_fast_punch = false;
                            for (const auto& kv : peers_) {
                                if (!kv.second.has_direct && !kv.second.candidates.empty()) {
                                    needs_fast_punch = true;
                                    break;
                                }
                            }
                            if (needs_fast_punch && (now - last_fast_punch) >= std::chrono::milliseconds(400)) {
                                last_fast_punch = now;
                                send_udp_keepalive_and_punches_locked();
                            } else if ((now - last_keepalive) >= std::chrono::seconds(4)) {
                                last_keepalive = now;
                                send_udp_keepalive_and_punches_locked();
                            }
                        }
                    }

                    if (use_mqtt_ && joined_ && (now - last_mqtt_ping) >= std::chrono::seconds(8)) {
                        last_mqtt_ping = now;
                        if (mqtt_out_queue_.size() < kMaxMqttOutQueue) {
                            mqtt_out_queue_.push_back({0xC0, 0x00});
                        }
                        queue_mqtt_hello_locked(topic_all_, false);
                        auto it = peers_.begin();
                        while (it != peers_.end()) {
                            if ((now - it->second.last_seen) > std::chrono::seconds(25)) {
                                std::string expired_pid = it->first;
                                clear_peer_hs_secrets(it->second);
                                emit_peer_offline_locked(it->second);
                                it = peers_.erase(it);
                                cleanup_peer_state_locked(expired_pid);
                            } else ++it;
                        }
                    } else if (!use_mqtt_ && joined_ && tcp_sock_ != kInvalidSock &&
                               (!active_tls_ || tls_.handshake_done) &&
                               (now - last_tcp_relay_ping) >= kTcpRelayPingInterval) {
                        last_tcp_relay_ping = now;
                        queue_tcp_line_locked("{\"type\":\"ping\"}\n");
                    }
                }
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
    }

    struct PendingReliable {
        osf::UdpEndpoint addr{};
        std::vector<uint8_t> pkt;
        Clock::time_point last_sent{};
        int retries = 0;
    };
    struct ReassemblyEntry {
        uint16_t total_chunks = 0;
        uint16_t received_count = 0;
        size_t total_bytes = 0;
        std::vector<std::vector<uint8_t>> chunks;
        std::vector<uint8_t> received;
        Clock::time_point created_at{};
    };
    struct PendingSend {
        std::string peer_id;
        uint32_t msg_id = 0;
        uint16_t chunk_idx = 0;
        bool reliable = false;
        osf::UdpEndpoint addr{};
        std::vector<uint8_t> pkt;
    };
    struct PeerFifoState {
        uint32_t next_expected_msg_id = 1;
        uint64_t src_sid = 0;
        size_t holdback_bytes = 0;
        std::map<uint32_t, std::vector<uint8_t>> holdback;
        Clock::time_point last_progress = Clock::now();
    };

    static std::string make_reliable_key(const std::string& peer, uint32_t msg_id, uint16_t chunk_idx) {
        return peer + ":" + std::to_string(msg_id) + ":" + std::to_string(chunk_idx);
    }

    void drain_peer_holdback_locked(const std::string&, PeerFifoState& st) {
        while (!st.holdback.empty()) {
            auto it = st.holdback.find(st.next_expected_msg_id);
            if (it == st.holdback.end()) break;
            if (st.holdback_bytes >= it->second.size()) {
                st.holdback_bytes -= it->second.size();
            } else {
                st.holdback_bytes = 0;
            }
            push_inbound_locked(st.src_sid, std::move(it->second));
            st.holdback.erase(it);
            st.next_expected_msg_id++;
            if (st.next_expected_msg_id == 0 || (st.next_expected_msg_id & 0x80000000u) != 0) {
                st.next_expected_msg_id = 1;
            }
            st.last_progress = Clock::now();
        }
    }

    void deliver_reliable_ordered_locked(const std::string& from_peer, uint64_t src_sid, uint32_t msg_id, std::vector<uint8_t> raw) {
        auto& st = peer_fifo_[from_peer];
        if (src_sid != 0) st.src_sid = src_sid;
        if (msg_id < st.next_expected_msg_id) return;
        if (msg_id == st.next_expected_msg_id) {
            push_inbound_locked(st.src_sid, std::move(raw));
            st.next_expected_msg_id++;
            if (st.next_expected_msg_id == 0 || (st.next_expected_msg_id & 0x80000000u) != 0) st.next_expected_msg_id = 1;
            st.last_progress = Clock::now();
            drain_peer_holdback_locked(from_peer, st);
        } else {
            if (msg_id > st.next_expected_msg_id + kMaxHoldbackWindowJump) return;
            if (st.holdback.size() >= kMaxHoldbackEntries) return;
            if (st.holdback_bytes + raw.size() > kMaxHoldbackBytes) return;
            if (st.holdback.empty()) st.last_progress = Clock::now();
            const size_t sz = raw.size();
            auto res = st.holdback.emplace(msg_id, std::move(raw));
            if (res.second) st.holdback_bytes += sz;
        }
    }

    void send_queued_chunk_locked(PendingSend item, Clock::time_point now) {
        send_udp_to_locked(item.pkt.data(), item.pkt.size(), item.addr);
        if (item.reliable) {
            PendingReliable pr{item.addr, std::move(item.pkt), now, 0};
            pending_reliable_[make_reliable_key(item.peer_id, item.msg_id, item.chunk_idx)] = std::move(pr);
        }
    }

    void send_p2p_frame_locked(const WanPeer& target, const uint8_t* sealed, size_t len, uint32_t msg_id, int32_t reliable, Clock::time_point now) {
        constexpr size_t kMaxChunk = 1150;
        constexpr size_t kImmediateBurstLimit = 8;
        if (reliable == 0 && msg_id == 0 && len <= kMaxChunk) {
            std::vector<uint8_t> pkt;
            pkt.reserve(4 + len);
            pkt.insert(pkt.end(), {'O', 'S', 'F', 'E'});
            pkt.insert(pkt.end(), sealed, sealed + len);
            send_udp_to_locked(pkt.data(), pkt.size(), target.direct_addr);
            return;
        }
        size_t total_chunks_sz = (len + kMaxChunk - 1) / kMaxChunk;
        if (total_chunks_sz == 0 || total_chunks_sz > kMaxReassemblyChunks) return;
        uint16_t total_chunks = static_cast<uint16_t>(total_chunks_sz);
        for (uint16_t i = 0; i < total_chunks; ++i) {
            size_t offset = static_cast<size_t>(i) * kMaxChunk;
            size_t chunk_len = (std::min)(kMaxChunk, len - offset);
            uint8_t mac[16] = {};
            if (!osf_crypto::compute_osfr_chunk_tag_cpp(
                    target.punch_key, cfg_.room_code, my_peer_id_, target.peer_id,
                    msg_id, i, total_chunks, sealed + offset, chunk_len, mac)) {
                return;
            }
            std::vector<uint8_t> pkt;
            pkt.reserve(kMaxOsfrHeaderLen + chunk_len);
            pkt.insert(pkt.end(), my_peer_id_.begin(), my_peer_id_.end());
            pkt.insert(pkt.end(), {'O', 'S', 'F', 'R'});
            pkt.push_back(static_cast<uint8_t>((msg_id >> 24) & 0xFF));
            pkt.push_back(static_cast<uint8_t>((msg_id >> 16) & 0xFF));
            pkt.push_back(static_cast<uint8_t>((msg_id >> 8) & 0xFF));
            pkt.push_back(static_cast<uint8_t>(msg_id & 0xFF));
            pkt.push_back(static_cast<uint8_t>((i >> 8) & 0xFF));
            pkt.push_back(static_cast<uint8_t>(i & 0xFF));
            pkt.push_back(static_cast<uint8_t>((total_chunks >> 8) & 0xFF));
            pkt.push_back(static_cast<uint8_t>(total_chunks & 0xFF));
            pkt.insert(pkt.end(), mac, mac + 16);
            pkt.insert(pkt.end(), sealed + offset, sealed + offset + chunk_len);
            PendingSend item{target.peer_id, msg_id, i, reliable != 0, target.direct_addr, std::move(pkt)};
            if (i < kImmediateBurstLimit && p2p_send_queue_.empty()) send_queued_chunk_locked(std::move(item), now);
            else if (p2p_send_queue_.size() < kMaxP2pSendQueue) p2p_send_queue_.push_back(std::move(item));
        }
    }

    mutable std::mutex mu_;
    std::atomic<bool> running_{false};
    std::atomic<bool> enabled_{false};
    std::atomic<bool> auto_accept_invites_{false};
    std::atomic<bool> auto_send_invites_{false};
    std::atomic<uint32_t> auto_invite_delay_ms_{0};
    std::atomic<uint32_t> auto_invite_retry_cooldown_ms_{0};
    std::atomic<uint32_t> auto_invite_max_retries_{0};
    std::atomic<bool> allow_lan_fallback_{false};
    std::atomic<bool> config_loaded_{false};
    std::atomic<bool> room_changed_{false};
    bool wsa_started_ = false;
    bool joined_ = false;
    bool use_mqtt_ = false;
    bool active_tls_ = false;
    bool crypto_ready_ = false;
    bool has_room_key_ = false;
    bool has_udp_token_ = false;
    bool has_relay_addr_ = false;
    bool owner_verified_ = false;
    bool owner_mismatch_ = false;

    mbedtls_entropy_context entropy_{};
    mbedtls_ctr_drbg_context drbg_{};
    TlsStream tls_{};
    std::array<uint8_t, 32> local_ed25519_seed_{};
    std::array<uint8_t, 32> local_ed25519_pk_{};
    std::array<uint8_t, 16> local_hello_nonce_{};
    std::string cached_pass_room_code_;
    std::string cached_pass_value_;
    std::array<uint8_t, 32> cached_pass_key_{};
    bool cached_pass_valid_ = false;
    std::array<uint8_t, 32> room_key_{};
    std::array<uint8_t, 32> mqtt_env_key_{};
    std::array<uint8_t, 16> udp_token_{};
    uint64_t udp_relay_tx_counter_ = 1;

    std::string explicit_config_path_;
    std::string last_ini_path_;
    std::array<uint8_t, 32> last_ini_sha256_{};
    bool has_last_ini_hash_ = false;
    uint64_t transport_gen_ = 0;
    BridgeConfig cfg_;
    uint32_t app_id_ = 0;
    uint64_t client_steam_id_ = 0;
    std::string player_name_;
    std::vector<uint64_t> local_ids_;
    std::string my_peer_id_;
    std::string stun_candidate_;
    std::string stun_candidate_v6_;
    std::string local_v6_candidate_;
    std::string lan_candidate_;
    std::vector<ParsedEndpoint> mqtt_brokers_;
    size_t mqtt_broker_idx_ = 0;
    std::string topic_id_;
    std::string topic_all_;
    std::string topic_me_;

    osf_sock_t tcp_sock_ = kInvalidSock;
    osf_sock_t udp_sock_ = kInvalidSock;
    osf_sock_t udp6_sock_ = kInvalidSock;
    sockaddr_in relay_addr_{};
    std::vector<osf::UdpEndpoint> stun_addrs_;

    std::string tcp_in_buf_;
    std::deque<std::string> tcp_out_queue_;
    std::vector<uint8_t> mqtt_in_buf_;
    std::deque<std::vector<uint8_t>> mqtt_out_queue_;
    std::map<std::string, WanPeer> peers_;
    std::map<std::string, std::string> rich_presence_;
    std::unordered_map<std::string, PendingReliable> pending_reliable_;
    std::unordered_map<std::string, ReassemblyEntry> reassembly_;
    size_t reassembly_total_bytes_ = 0;
    std::set<std::array<uint8_t, 12>> mqtt_seen_nonces_;
    std::deque<std::array<uint8_t, 12>> mqtt_seen_nonce_order_;
    std::set<std::array<uint8_t, 48>> revoked_presence_nonces_;
    std::deque<std::array<uint8_t, 48>> revoked_presence_order_;
    std::set<std::array<uint8_t, 48>> seen_hs_init_nonces_;
    std::deque<std::array<uint8_t, 48>> seen_hs_init_order_;
    std::deque<PendingStunProbe> pending_stun_probes_;
    Clock::time_point tls_handshake_started_{};
    Clock::time_point last_who_reply_{};
    std::deque<PendingSend> p2p_send_queue_;
    std::unordered_map<std::string, PeerFifoState> peer_fifo_;
    std::unordered_map<std::string, uint32_t> peer_tx_msg_id_;
    uint32_t next_reliable_msg_id_ = 1;
    std::deque<InboundMessage> inbound_;
    size_t inbound_total_bytes_ = 0;
    std::deque<PeerEvent> peer_events_;
    std::thread worker_;
};

#else // !defined(OSF_HAS_MBEDTLS)

// Fail-closed stub when built without mbedTLS (e.g. CMake osf_steam_stub).
class WanBridge {
public:
    static WanBridge& instance() {
        static WanBridge inst;
        return inst;
    }
    int32_t init(const char* config_path, uint64_t, uint32_t) {
        BridgeConfig cfg = load_bridge_config(config_path, nullptr);
        if (cfg.mode != "lan" && cfg.mode != "offline" && cfg.mode != "solo" && is_valid_room_code(cfg.room_code)) {
            std::fprintf(stderr, "[OSF] WAN bridge requires mbedTLS (OSF_HAS_MBEDTLS=1); refusing plaintext WAN fallback.\n");
        }
        return 0;
    }
    void shutdown() {}
    bool is_enabled() const { return false; }
    bool consume_room_changed() { return false; }
    bool get_auto_accept_invites(const char* program_dir) const {
        return load_bridge_config(nullptr, program_dir).auto_accept_invites;
    }
    bool get_auto_send_invites(const char* program_dir) const {
        return load_bridge_config(nullptr, program_dir).auto_send_invites;
    }
    uint32_t get_auto_invite_delay_ms(const char* program_dir) const {
        return load_bridge_config(nullptr, program_dir).auto_invite_delay_ms;
    }
    uint32_t get_auto_invite_retry_cooldown_ms(const char* program_dir) const {
        return load_bridge_config(nullptr, program_dir).auto_invite_retry_cooldown_ms;
    }
    uint32_t get_auto_invite_max_retries(const char* program_dir) const {
        return load_bridge_config(nullptr, program_dir).auto_invite_max_retries;
    }
    bool get_allow_lan_fallback(const char* program_dir) const {
        return load_bridge_config(nullptr, program_dir).allow_lan_fallback;
    }
    void add_local_id(uint64_t) {}
    void set_rich_presence(const char*, const char*) {}
    void set_persona(uint64_t, const char*) {}
    bool has_peer(uint64_t) { return false; }
    bool is_peer_authenticated(uint64_t) { return false; }
    int32_t send_message(uint64_t, const uint8_t*, size_t, int32_t) { return 0; }
    size_t peek_message_size() { return 0; }
    int32_t poll_message(uint8_t*, size_t, uint64_t*) { return 0; }
    int32_t poll_peer_event(uint64_t*, uint32_t*, int32_t*) { return 0; }
};

#endif // defined(OSF_HAS_MBEDTLS)

} // namespace

extern "C" {

uint32_t osf_config_get_app_id(const char* program_dir) {
    try {
        BridgeConfig cfg = load_bridge_config(nullptr, program_dir);
        if (cfg.mode == "steam_sdr" && cfg.tunnel_app_id != 0) return cfg.tunnel_app_id;
        return cfg.real_app_id;
    } catch (...) {
        return 0;
    }
}

uint32_t osf_config_get_real_app_id(const char* program_dir) {
    try {
        BridgeConfig cfg = load_bridge_config(nullptr, program_dir);
        return cfg.real_app_id != 0 ? cfg.real_app_id : cfg.tunnel_app_id;
    } catch (...) {
        return 0;
    }
}

int32_t osf_config_is_steam_sdr_mode(const char* program_dir) {
    try {
        return load_bridge_config(nullptr, program_dir).mode == "steam_sdr" ? 1 : 0;
    } catch (...) {
        return 0;
    }
}

int32_t osf_config_get_player_name(const char* program_dir, char* out_buf, size_t out_len) {
    try {
        if (!out_buf || out_len == 0) return 0;
        BridgeConfig cfg = load_bridge_config(nullptr, program_dir);
        if (cfg.player_name.empty()) {
            out_buf[0] = '\0';
            return 0;
        }
        size_t copy_len = (std::min)(cfg.player_name.size(), out_len - 1);
        std::memcpy(out_buf, cfg.player_name.data(), copy_len);
        out_buf[copy_len] = '\0';
        return static_cast<int32_t>(copy_len);
    } catch (...) {
        if (out_buf && out_len > 0) out_buf[0] = '\0';
        return 0;
    }
}

uint64_t osf_config_get_steam_id(const char* program_dir) {
    try {
        return load_bridge_config(nullptr, program_dir).steam_id;
    } catch (...) {
        return 0;
    }
}

int32_t osf_config_get_auto_accept_invites(const char* program_dir) {
    try {
        return WanBridge::instance().get_auto_accept_invites(program_dir) ? 1 : 0;
    } catch (...) {
        return 0;
    }
}

int32_t osf_config_get_auto_send_invites(const char* program_dir) {
    try {
        return WanBridge::instance().get_auto_send_invites(program_dir) ? 1 : 0;
    } catch (...) {
        return 0;
    }
}

uint32_t osf_config_get_auto_invite_delay_ms(const char* program_dir) {
    try {
        return WanBridge::instance().get_auto_invite_delay_ms(program_dir);
    } catch (...) {
        return 0;
    }
}

uint32_t osf_config_get_auto_invite_retry_cooldown_ms(const char* program_dir) {
    try {
        return WanBridge::instance().get_auto_invite_retry_cooldown_ms(program_dir);
    } catch (...) {
        return 0;
    }
}

uint32_t osf_config_get_auto_invite_max_retries(const char* program_dir) {
    try {
        return WanBridge::instance().get_auto_invite_max_retries(program_dir);
    } catch (...) {
        return 0;
    }
}

int32_t osf_config_allow_lan_fallback(const char* program_dir) {
    try {
        return WanBridge::instance().get_allow_lan_fallback(program_dir) ? 1 : 0;
    } catch (...) {
        return 0;
    }
}

int32_t osf_config_should_enable_overlay(const char* program_dir) {
    try {
        return load_bridge_config(nullptr, program_dir).enable_overlay ? 1 : 0;
    } catch (...) {
        return 0;
    }
}

int32_t osf_bridge_init(const char* config_path, uint64_t local_steam_id, uint32_t app_id) {
    try {
        return WanBridge::instance().init(config_path, local_steam_id, app_id);
    } catch (...) {
        return 0;
    }
}

void osf_bridge_shutdown(void) {
    try {
        WanBridge::instance().shutdown();
    } catch (...) {
    }
}

int32_t osf_bridge_is_enabled(void) {
    try {
        return WanBridge::instance().is_enabled() ? 1 : 0;
    } catch (...) {
        return 0;
    }
}

int32_t osf_bridge_consume_room_changed(void) {
    try {
        return WanBridge::instance().consume_room_changed() ? 1 : 0;
    } catch (...) {
        return 0;
    }
}

void osf_bridge_add_local_id(uint64_t steam_id) {
    try {
        WanBridge::instance().add_local_id(steam_id);
    } catch (...) {
    }
}

void osf_bridge_set_persona(uint64_t client_steam_id, const char* persona_name) {
    try {
        WanBridge::instance().set_persona(client_steam_id, persona_name);
    } catch (...) {
    }
}

void osf_bridge_set_rich_presence(const char* key, const char* value) {
    try {
        WanBridge::instance().set_rich_presence(key, value);
    } catch (...) {
    }
}

int32_t osf_bridge_has_peer(uint64_t steam_id) {
    try {
        return WanBridge::instance().has_peer(steam_id) ? 1 : 0;
    } catch (...) {
        return 0;
    }
}

int32_t osf_bridge_is_peer_authenticated(uint64_t steam_id) {
    try {
        return WanBridge::instance().is_peer_authenticated(steam_id) ? 1 : 0;
    } catch (...) {
        return 0;
    }
}

int32_t osf_bridge_send_message(
    uint64_t dest_steam_id,
    const uint8_t* protobuf_bytes,
    size_t len,
    int32_t reliable
) {
    try {
        return WanBridge::instance().send_message(dest_steam_id, protobuf_bytes, len, reliable);
    } catch (...) {
        return 0;
    }
}

size_t osf_bridge_peek_message_size(void) {
    try {
        return WanBridge::instance().peek_message_size();
    } catch (...) {
        return 0;
    }
}

int32_t osf_bridge_poll_message(
    uint8_t* out_buf,
    size_t max_len,
    uint64_t* out_source_steam_id
) {
    try {
        return WanBridge::instance().poll_message(out_buf, max_len, out_source_steam_id);
    } catch (...) {
        return 0;
    }
}

int32_t osf_bridge_poll_peer_event(
    uint64_t* out_steam_id,
    uint32_t* out_app_id,
    int32_t* out_online
) {
    try {
        return WanBridge::instance().poll_peer_event(out_steam_id, out_app_id, out_online);
    } catch (...) {
        return 0;
    }
}

} // extern "C"

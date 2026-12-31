#include "osf_wrapper.hpp"

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <cstdlib>
#include <fstream>
#include <sstream>

namespace osf {

namespace {
std::string trim(const std::string& s) {
    size_t start = 0;
    while (start < s.size() && std::isspace(static_cast<unsigned char>(s[start]))) {
        ++start;
    }
    size_t end = s.size();
    while (end > start && std::isspace(static_cast<unsigned char>(s[end - 1]))) {
        --end;
    }
    return s.substr(start, end - start);
}

std::string to_lower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return s;
}

TransportMode parse_mode(const std::string& raw) {
    const auto v = to_lower(trim(raw));
    if (v == "p2p_only" || v == "p2p") return TransportMode::P2pOnly;
    if (v == "relay_only" || v == "relay") return TransportMode::RelayOnly;
    if (v == "steam_sdr" || v == "spacewar") return TransportMode::SteamSdr;
    if (v == "lan") return TransportMode::Lan;
    return TransportMode::Auto;
}
} // namespace

DualAppIdContext& DualAppIdContext::instance() {
    static DualAppIdContext ctx;
    return ctx;
}

void DualAppIdContext::load_from_ini(const std::string& path) {
    std::ifstream file(path);
    if (!file.is_open()) {
        return;
    }

    std::string line;
    std::string section;
    while (std::getline(file, line)) {
        const auto comment_pos = line.find_first_of("#;");
        if (comment_pos != std::string::npos) {
            line = line.substr(0, comment_pos);
        }
        line = trim(line);
        if (line.empty()) continue;

        if (line.front() == '[' && line.back() == ']') {
            section = to_lower(trim(line.substr(1, line.size() - 2)));
            continue;
        }
        const auto eq = line.find('=');
        if (eq == std::string::npos) continue;

        const auto key = to_lower(trim(line.substr(0, eq)));
        const auto val = trim(line.substr(eq + 1));

        auto parse_u32_strict = [](const std::string& s, uint32_t& out) -> bool {
            if (s.empty() || s[0] == '-' || s[0] == '+') return false;
            errno = 0;
            char* end = nullptr;
            unsigned long long v = std::strtoull(s.c_str(), &end, 10);
            if (errno == ERANGE || end == s.c_str() || *end != '\0' || v > 0xFFFFFFFFULL) {
                return false;
            }
            out = static_cast<uint32_t>(v);
            return true;
        };

        if (section == "game" && key == "realappid") {
            uint32_t parsed = 0;
            if (parse_u32_strict(val, parsed)) config_.real_app_id = parsed;
        } else if (section == "networking" && key == "tunnelappid") {
            uint32_t parsed = 0;
            if (parse_u32_strict(val, parsed)) config_.tunnel_app_id = parsed;
        } else if (section == "networking" && key == "mode") {
            config_.mode = parse_mode(val);
        } else if (section == "networking" && key == "signalingserver") {
            config_.signaling_server = val;
        } else if (section == "networking" && key == "relayserver") {
            config_.relay_server = val;
        }
    }
}

uint32_t DualAppIdContext::app_id_for_game() const {
    return config_.real_app_id != 0 ? config_.real_app_id : config_.tunnel_app_id;
}

uint32_t DualAppIdContext::app_id_for_steam() const {
    if (config_.mode == TransportMode::SteamSdr) {
        return config_.tunnel_app_id;
    }
    return app_id_for_game();
}

} // namespace osf

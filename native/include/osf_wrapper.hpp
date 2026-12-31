#pragma once

#include <cstdint>
#include <string>
#include <vector>

#if defined(_WIN32)
  #define OSF_API extern "C" __declspec(dllexport)
#else
  #define OSF_API extern "C" __attribute__((visibility("default")))
#endif

namespace osf {

enum class TransportMode {
    Auto,
    P2pOnly,
    RelayOnly,
    SteamSdr,
    Lan
};

enum class ActiveTransport {
    None,
    LanBroadcast,
    GnsDirectP2p,
    RelayFallback,
    SteamSdrTunnel
};

struct WrapperConfig {
    uint32_t real_app_id = 0;
    uint32_t tunnel_app_id = 480;
    TransportMode mode = TransportMode::Auto;
    std::string signaling_server = "127.0.0.1:39660";
    std::string relay_server = "127.0.0.1:39661";
    std::vector<uint32_t> dlc_list;
};

class DualAppIdContext {
public:
    static DualAppIdContext& instance();

    void load_from_ini(const std::string& path);
    const WrapperConfig& config() const { return config_; }

    /// AppID exposed back to the game executable.
    uint32_t app_id_for_game() const;

    /// AppID exposed to Steamworks internals (used when mode == SteamSdr).
    uint32_t app_id_for_steam() const;

private:
    DualAppIdContext() = default;
    WrapperConfig config_;
};

class TransportRouter {
public:
    static TransportRouter& instance();

    bool initialize(const WrapperConfig& cfg);
    void shutdown();
    void poll_callbacks();
    ActiveTransport active_transport() const { return active_; }
    const char* active_transport_name() const;

private:
    TransportRouter() = default;
    ActiveTransport active_ = ActiveTransport::None;
    bool initialized_ = false;
};

} // namespace osf

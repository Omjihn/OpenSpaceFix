#include "osf_wrapper.hpp"

namespace osf {

TransportRouter& TransportRouter::instance() {
    static TransportRouter router;
    return router;
}

bool TransportRouter::initialize(const WrapperConfig& cfg) {
    if (initialized_) {
        return true;
    }

    switch (cfg.mode) {
        case TransportMode::Lan:
            active_ = ActiveTransport::LanBroadcast;
            break;
        case TransportMode::P2pOnly:
            active_ = ActiveTransport::GnsDirectP2p;
            break;
        case TransportMode::RelayOnly:
            active_ = ActiveTransport::RelayFallback;
            break;
        case TransportMode::SteamSdr:
            active_ = ActiveTransport::SteamSdrTunnel;
            break;
        case TransportMode::Auto:
        default:
            // Auto-negotiation prefers standalone GNS P2P with relay fallback.
            active_ = ActiveTransport::GnsDirectP2p;
            break;
    }

    // Hook point for GameNetworkingSockets_Init() when OSF_HAS_GNS is enabled.
    initialized_ = true;
    return true;
}

void TransportRouter::shutdown() {
    if (!initialized_) {
        return;
    }
    // Hook point for GameNetworkingSockets_Kill() when OSF_HAS_GNS is enabled.
    active_ = ActiveTransport::None;
    initialized_ = false;
}

void TransportRouter::poll_callbacks() {
    if (!initialized_) {
        return;
    }
    // Poll GNS callbacks / signaling events / gbe_fork state ticks here.
}

const char* TransportRouter::active_transport_name() const {
    switch (active_) {
        case ActiveTransport::LanBroadcast: return "LAN Broadcast";
        case ActiveTransport::GnsDirectP2p: return "GNS Direct P2P (STUN/ICE)";
        case ActiveTransport::RelayFallback: return "osf-relay UDP Fallback";
        case ActiveTransport::SteamSdrTunnel: return "Steam SDR Tunnel";
        case ActiveTransport::None:
        default: return "Uninitialized";
    }
}

} // namespace osf

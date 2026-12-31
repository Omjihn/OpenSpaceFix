#include "osf_wrapper.hpp"

#include <cstdlib>
#include <cstring>

namespace {
constexpr const char* kConfigFilename = "openspacefix.ini";
}

OSF_API bool SteamAPI_Init() {
    try {
        auto& ctx = osf::DualAppIdContext::instance();
        const char* env_cfg = std::getenv("OSF_CONFIG");
        ctx.load_from_ini(env_cfg ? env_cfg : kConfigFilename);
        return osf::TransportRouter::instance().initialize(ctx.config());
    } catch (...) {
        return false;
    }
}

OSF_API void SteamAPI_Shutdown() {
    try {
        osf::TransportRouter::instance().shutdown();
    } catch (...) {
    }
}

OSF_API void SteamAPI_RunCallbacks() {
    try {
        osf::TransportRouter::instance().poll_callbacks();
    } catch (...) {
    }
}

OSF_API bool SteamAPI_RestartAppIfNecessary(uint32_t /*unOwnAppID*/) {
    // Always return false so the game runs standalone without restarting via Steam.
    return false;
}

OSF_API bool SteamAPI_IsSteamRunning() {
    return true;
}

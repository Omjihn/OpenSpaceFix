#include "osf_wrapper.hpp"

#include <cstring>

// Minimal interface registry scaffold.
// Once gbe_fork and GameNetworkingSockets submodules are linked, each versioned
// interface string (e.g. SteamMatchmaking009, SteamNetworkingSockets012) maps
// to its corresponding gbe_fork or GNS-backed implementation.

OSF_API void* SteamInternal_CreateInterface(const char* ver) {
    if (!ver) {
        return nullptr;
    }
    if (std::strncmp(ver, "SteamNetworkingSockets", 22) == 0) {
        return &osf::TransportRouter::instance();
    }
    return nullptr;
}

OSF_API void* SteamInternal_FindOrCreateUserInterface(int32_t /*hSteamUser*/, const char* pszVersion) {
    return SteamInternal_CreateInterface(pszVersion);
}

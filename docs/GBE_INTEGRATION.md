# gbe_fork Integration Guide

`Detanup01/gbe_fork` is mounted as a Git submodule at `native/third_party/gbe_fork`.

## Why `gbe_fork` Fits Cleanly

Inside `gbe_fork`, every Steamworks multiplayer interface (`ISteamMatchmaking`, `ISteamFriends`, `ISteamNetworking`, `ISteamNetworkingSockets`, `ISteamNetworkingMessages`, `ISteamGameServer`) serializes messages into a single `Common_Message` protobuf and sends/receives them through `Networking` (`dll/network.cpp` + `dll/dll/network.h`).

That means we only need **3 minimal hook points** in `gbe_fork/dll/network.cpp` (via `native/include/gbe_network_bridge.hpp`) to route all Steamworks multiplayer traffic over OpenSpaceFix's WAN transport (`osf-relay` / GNS P2P) while preserving `gbe_fork`'s LAN broadcast fallback:

1. **`Networking::Networking(...)` / `Networking::~Networking()`** — call `osf_bridge_init(...)` and `osf_bridge_shutdown()`.
2. **`Networking::sendTo(...)` & `Networking::sendToAllIndividuals(...)`** — serialize `Common_Message` and pass bytes to `osf_bridge_send_message(dest_id, bytes, size, reliable)`. If it returns `0` (not connected / LAN mode), fall back to `gbe_fork`'s native LAN TCP/UDP sockets.
3. **`Networking::Run()`** — drain `osf_bridge_poll_message(...)`, call `msg.ParseFromArray(...)`, and dispatch into `do_callbacks_message(&msg)` (or `handle_announce` / `handle_low_level_udp`).

---

## Building `gbe_fork` on Windows (VS 2022)

`gbe_fork`'s upstream `build_win_premake.bat` defaults to `vs2026`. Use `tools/build_gbe.py` to build with **Visual Studio 2022** (`vs2022`) and MSBuild 17.x:

```powershell
# 1. Dry-run check (verifies premake5, vswhere, MSBuild, and CMake)
python tools/build_gbe.py --check

# 2. Build gbe_fork third-party dependencies (one-time, x64)
python tools/build_gbe.py --deps --arch x64

# 3. Build gbe_fork regular steam_api64.dll (Release x64)
python tools/build_gbe.py --arch x64 --config release
```

Outputs are written under `native/third_party/gbe_fork/build/win/vs2022/release/x64/`.

# Architecture

## 1. High-Level Overview

OpenSpaceFix sits at the Steamworks DLL/SO boundary. The game remains unmodified; the wrapper intercepts Steamworks API calls and routes them through a **Transport Router** that picks the best available connection path.

```mermaid
flowchart LR
    Game["Game.exe / Game Binary"] --> Wrapper["OpenSpaceFix Wrapper\n(C++17: steam_api64.dll / .so)"]
    Wrapper --> Router["Transport Router"]

    Router -->|"1. Same Network"| LAN["LAN Broadcast\n(Zero infra)"]
    Router -->|"2. Direct Internet (~80%)"| P2P["GNS Standalone\n(STUN / ICE Hole Punch)"]
    Router -->|"3. Strict NAT / 5G (~20%)"| Relay["Rust Relay Server\n(Self-hosted / Community)"]
    Router -->|"4. Optional Steam Mode"| SDR["Steam SDR\n(Configurable TunnelAppID)"]
```

---

## 2. Layered Transport Priority

The wrapper negotiates connections automatically in order of preference (configurable per game or globally in `openspacefix.ini`):

| Priority | Mode | Infrastructure Needed | IP Privacy | Latency |
|---|---|---|---|---|
| 1 | **LAN Broadcast** | None | Local only | < 1 ms |
| 2 | **GNS Direct P2P** | Free public STUN + Signaling | Peers see each other's IP | Optimal |
| 3 | **Rust UDP / TURN Relay** | Self-hosted or community VPS | Hidden behind relay | +5–20 ms |
| 4 | **Steam SDR (Optional)** | Running Steam client | Hidden behind Valve SDR | +5–10 ms |

---

## 3. Steamworks API Interception (C++17)

Built by forking `gbe_fork` (Goldberg Steam Emulator) and integrating Valve's BSD-licensed `GameNetworkingSockets` (GNS) in standalone mode:

- **Kept from `gbe_fork`:** Interface version mapping (`SteamMatchmaking005`, `SteamNetworkingSockets009`, etc.), `ISteamApps` ownership/DLC spoofing, `ISteamUserStats` local achievements, `ISteamRemoteStorage` local saves.
- **Replaced/Extended:**
  - `ISteamNetworkingSockets` / `ISteamNetworkingMessages` → Routed to GNS standalone (`ConnectP2PCustomSignaling`) or Steam SDR.
  - `ISteamMatchmaking` / `ISteamFriends` → Backed by the Rust signaling server (room codes & lobby state) instead of LAN-only broadcast.
  - `ISteamUtils::GetAppID()` → Dual-AppID support when using Steam SDR mode (returns real AppID to the game, `TunnelAppID` to Steam).

---

## 4. Network & NAT Diagnostics (Rust Core)

Before or during connection, the Rust diagnostics module runs lightweight STUN checks to classify the user's network and surface actionable feedback:

- **NAT Type Detection:** Queries two STUN servers to distinguish Full/Restricted Cone (punchable) from Symmetric NAT (requires relay).
- **CGNAT / Mobile Detection:** Compares local gateway WAN IP against STUN-mapped public IP and checks ASN/carrier heuristics.
- **Auto-Fallback Messaging:**
  - *Example:* `"Symmetric NAT / Mobile CGNAT detected — direct P2P failed. Falling back to community relay (+14ms)."`

---

## 5. Linux, Proton & Heroic Support

OpenSpaceFix targets both Windows and Linux from day one:

1. **Windows Games on Linux (Proton / Wine):**
   - Cross-compile `steam_api64.dll` / `steam_api.dll` via MinGW.
   - Launch with `WINEDLLOVERRIDES="steam_api64=n,b"` so Wine loads the dropped-in wrapper instead of its built-in stub.
   - Provide wrapper scripts and integration guides for **Heroic Games Launcher**, **Lutris**, and **UMU** (Unified Linux Wine/Proton Launcher).
2. **Native Linux Games:**
   - Compile `libsteam_api.so` natively with GCC/Clang against GNS Linux builds.

---

## 6. File Integrity Verification (Companion Repo)

File verification lives in a **separate repository** (`OpenGameVerify`) so hash databases stay decoupled from the networking codebase:

- **Purpose:** Protect users downloading preserved/archived games from unknown sources by checking `.exe` and `.dll` SHA-256/SHA-1 hashes against known-good Steam depot manifests and whitelisted mods (e.g., ReShade, Special K).
- **Integration:** The OpenSpaceFix Rust CLI / Python tooling can invoke `OpenGameVerify` (via CLI, submodule, or JSON manifest fetch) as an optional pre-patch check:
  - `openspacefix verify <game_dir>` → queries `OpenGameVerify` → flags unknown/modified binaries before patching.

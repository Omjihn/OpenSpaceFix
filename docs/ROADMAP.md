# OpenSpaceFix Roadmap

> *"When Steam dies, your multiplayer doesn't have to."*

**Current status:** Preparing **`v0.9.0` (Pre-release)** — core networking, `osf-vlan`, the portable desktop launcher (`osf-gui`), and security hardening are complete. The focus for `v0.9.x` is real-world community testing, polish, and preparing for **`v1.0.0`**.

---

## Status at a Glance

| Area | Status | Notes |
|---|---|---|
| **Steamworks Wrapper & P2P Transport** | ✅ Ready | LAN, STUN direct P2P, `osf-relay`, and optional Steam SDR tunnel |
| **Virtual LAN (`osf-vlan`)** | ✅ Ready | Zero-account TUN/TAP mesh, presets, E2EE, firewall rules |
| **Desktop GUI (`osf-gui`)** | ✅ Ready | Portable `egui` app, multi-room, file transfer, updater |
| **Self-Hosted Relay (`osf-relay`)** | ✅ Ready | Docker + systemd deployment, room ownership & rate limiting |
| **Linux / Proton Support** | ✅ Ready | Heroic/Lutris/UMU exports, bundled Windows DLLs for Proton |
| **Security & Room Access** | ✅ Ready | Ed25519 identities, E2EE, manual peer approval, co-hosts |
| **IPv6, Split-Tunnel & Always-On VLAN** | 🧪 Testing | Implemented and seeking wider community feedback |
| **Standalone Module Releases** | 🗺️ Planned | Separate lightweight binaries for `osf-vlan`, `osf-relay`, etc. |
| **Epic Online Services (`EOSSDK`)** | ⏸️ On Hold | Waiting on mature open-source alternatives |

---

## What's Already Built

### Core Networking & Steamworks Wrapper
- Drop-in `steam_api64.dll`, `steam_api.dll` (32-bit), and `libsteam_api.so` built on `gbe_fork` + standalone `GameNetworkingSockets`
- Automatic transport negotiation: `LAN` → `Direct STUN P2P` → `osf-relay` / serverless MQTT fallback
- Reliable chunked P2P framing with burst pacing, per-peer FIFO ordering, and live `openspacefix.ini` hot-reload
- Optional Steam SDR tunnel mode with configurable `TunnelAppID` (default `480`) and dual-AppID isolation
- Built-in STUN / NAT / CGNAT / mobile diagnostics (`openspacefix diagnose`) and latency/throughput benchmarking (`openspacefix benchmark`)
- Steam Rich Presence, room text chat, custom avatars, optional `AutoAcceptInvites`, and `Mode=offline` solo patching
- Pre-patch detector for `EOSSDK`, EasyAntiCheat, BattlEye, and DRM markers, plus smart unpatch and safe re-patch

### Virtual LAN (`osf-vlan`)
- Cross-platform TUN/TAP virtual LAN (`10.66.0.0/24`) with `Auto`, `P2pOnly`, and `RelayOnly` modes
- Built-in port presets (*General*, *Minecraft LAN* multicast bridging, *Ollama*, *Dedicated Server*, *Custom*)
- Unprivileged desktop workflow: optional on-demand Windows Service (`OpenSpaceFixVlan`) and Linux `CAP_NET_ADMIN` helper, with 1-click removal
- Automatic Windows Defender Firewall rule scoping and clean teardown
- E2EE file & folder transfer over `osf-vlan` with SHA-256 verification, ETA, drag-and-drop, and incremental folder diff sync
- Optional TUN-less / VLAN-free E2EE file & folder transfer mode

### Desktop Launcher (`osf-gui`)
- Single portable binary with zero installer required
- Host/Join start screen with 1-click Quick Rooms, saved Permanent Rooms, multi-room tabs, and `[PASTE & JOIN]` / `osf://join/<code>` invite links
- Compact room status view with deduplicated `PEERS` list, Rich Presence, signed room chat, and friend nicknames (keyed by Ed25519 public key)
- Game library auto-discovery for **Steam**, **Epic / Heroic / Legendary**, and **custom standalone folders**
- ProtonDB-style compatibility badges, `[REPORT]` GitHub Issue pre-fill, `[CUSTOM PATCH]` overrides, `[IMPORT STEAM SAVE]`, and `[REVERT ALL]`
- In-app self-updater with SHA-256 verification, wrapper cache with automatic download/check, system tray, desktop notifications, and first-run setup checklist

### Linux & Proton
- `openspacefix export-heroic` and `openspacefix export-lutris` with `WINEDLLOVERRIDES` and `openspacefix-heroic.sh`
- Windows regular + experimental DLLs bundled with Linux releases for out-of-the-box Proton patching
- Dynamic handler tokens (`{{LOCAL_VLAN_IP}}`, `{{HOST_VLAN_IP}}`, `{{PLAYER_NAME}}`) with VLAN-required launch guards
- Verified native `.so` support on Linux (Windows + Proton remains the recommended default)

### Security & Room Access
- Persistent Ed25519 identities with end-to-end encryption (ChaCha20-Poly1305)
- Mandatory manual peer approval in open rooms (optional with passphrase/allowlist), keyed by Ed25519 public key
- Multi-host / co-host priority list and `owner_pubkey` binding to prevent room hijacking on reconnect
- Configurable room code lengths (6-char quick rooms up to 16–32 chars for private permanent rooms)
- Signed room chat, presence, rosters, and file transfer authentication
- Hardened `osf-relay` signaling and UDP forwarding (rate limiting, replay protection, anti-amplification)
- Encrypted/restricted credential storage and `openspacefix.ini` sync hooks on trust/revocation changes

### Relay & Self-Hosting
- Self-hostable `osf-relay` with Docker and systemd templates (`deploy/` and [RELAY_HOSTING.md](./RELAY_HOSTING.md))
- Local-only user-supplied `<appid>.json` handler support with explicit unverified-handler warnings

---

## 🧪 Needs Community Testing (`v0.9.x`)

These features are implemented and ready for broader real-world testing:

- **Per-Room Firewall / Port Rules UI** — Visual rule editor, saved custom profiles, and built-in game/service templates (*Minecraft*, *Terraria*, *Factorio*, *Valheim*, *Ollama*, *SSH/RDP*, *Jellyfin*, *File Transfer Only*)
- **Auto-Invite Early-Session Timing** — `AutoInviteDelayMs`, `AutoInviteRetryCooldownMs`, and `AutoInviteMaxRetries` for lobby-based co-op games (e.g., *Ale & Tale Tavern*)
- **Split-Tunnel / Host-to-LAN Bridge** — Expose explicitly allowlisted local LAN targets (e.g., a home NAS or Jellyfin) over `osf-vlan` with encrypted route announcements and automatic OS route cleanup
- **Always-On Headless VLAN Mode** — `osf-vlan --daemon` / Windows Service / Linux `systemd` / tray autostart for home-server and persistent rooms
- **IPv6 Direct P2P** — IPv6 STUN and candidate exchange for peers behind IPv4 CGNAT with public IPv6
- **End-to-End Game Validation** — Testing more P2P co-op games on Windows and Proton (e.g., *Lethal Company*, *Bellwright*, *Gamble With Your Friends*)
- **Release Pipeline Verification** — Live testing of `download-wrappers`, in-app `[CHECK FOR UPDATES]`, and service fingerprint continuity across updates

---

## 🗺️ Short-Term (`v0.9.x` → `v1.0.0`)

- **Automatic Per-Game Quirk Defaults** — Automatically apply known per-game networking/timing variables during patching (e.g., `AutoInviteDelayMs`, `AutoInviteRetryCooldownMs`, `AutoInviteMaxRetries` for slow-initializing lobbies like *Ale & Tale Tavern*) from `compat_db.json` / built-in profiles, while still letting users override them in `[CUSTOM]`
- **Version-Matched Wrapper Checks** — Default wrapper downloads to the matching release tag and warn on stale local DLLs before patching
- **Code Signing / SmartScreen Mitigation** — Evaluate open-source code signing (e.g., SignPath Foundation) for Windows binaries and document checksum verification in the meantime
- **Focused Use-Case Guides** — Step-by-step docs for *Minecraft LAN over the internet* and *Sharing a local Ollama instance over P2P*
- **UX Polish Pass & `v1.0.0` Tag** — Smooth out rough flows, wording, and onboarding based on `v0.9.x` feedback

---

## 🔭 Long-Term / Exploring

- **Temporary Guest Invite Tokens** — Expiring, max-use invite links (`osf://join/<CODE>?t=<token>`) for session-scoped access without permanent allowlisting
- **Single-Package Handler Bundles** — Optional self-contained package format bundling a game handler manifest together with its required files/configs to make importing and patching simpler (with clear integrity and unverified-source warnings)
- **Event-Driven Config Watcher** — Replace polling for `openspacefix.ini` with OS file watchers (`ReadDirectoryChangesW` / `inotify`)
- **Standalone Module Releases** — Lightweight, grab-what-you-need distributions:
  - `osf-vlan` (standalone Virtual LAN / VPN)
  - `osf-relay` (standalone signaling & UDP relay server, x86_64 + ARM64)
  - `openspacefix` (Steamworks wrapper & CLI)
  - `openspacefix-gui` (unified desktop launcher)
- **Steam Linux Runtime Wrapping** — Native Linux game launch wrapping for `SteamLinuxRuntime_sniper` / `soldier`
- **Userspace Socket Hooking (Option B)** — Winsock / `LD_PRELOAD` tunneling with zero admin privileges
- **Mobile `osf-vlan` Clients** — Evaluate Android (`VpnService`) and iOS (`NEPacketTunnelProvider`) clients

---

## ⏸️ On Hold / Ideas

- **Epic Online Services (`EOSSDK`) Native Integration** — On hold while waiting for mature, purely open-source alternatives (e.g., `EOS-Reimagined`). OpenSpaceFix will not bundle closed-source third-party binaries. Today, users can supply their own emulator via a local handler and play over `osf-vlan`.
- **`OpenGameVerify` Companion Repo** — Idea for a separate manifest repository and game-file / Authenticode / proxy-DLL verifier.
- **In-Room Voice Chat** — Idea for push-to-talk E2EE Opus voice over existing peer transport (adds significant audio/UI complexity; not currently planned).

---

## Open Design Decisions

| Topic | Current Direction | Notes |
|---|---|---|
| **GUI Framework** | `egui` (`eframe`) | Single portable binary with zero installer or WebView runtime |
| **C++ ↔ Rust Bridge** | IPC / file config | Keeps crash boundaries isolated; C FFI remains an option if needed |
| **License Alignment** | LGPL-3.0-or-later | Aligned with `gbe_fork` (LGPL-3.0) and compatible with Apache-2.0 / GNS (BSD-3) |

---

## How to Contribute

- **Test & report bugs or game compatibility:** Use the `[REPORT]` button in `osf-gui` or open a GitHub Issue.
- **Read the docs:** Start with [docs/README.md](./README.md), [PATCHING.md](./PATCHING.md), [VIRTUAL_LAN.md](./VIRTUAL_LAN.md), and [RELAY_HOSTING.md](./RELAY_HOSTING.md).
- **Run your own relay:** Share feedback on Docker/systemd deployment and real-world NAT traversal results.

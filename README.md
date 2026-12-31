<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./site/logo.svg" />
    <source media="(prefers-color-scheme: light)" srcset="./site/favicon.svg" />
    <img src="./site/favicon.svg" alt="OpenSpaceFix Logo" width="96" height="96" />
  </picture>
</p>

<h1 align="center">OpenSpaceFix</h1>

<p align="center">
  <em>"When Steam dies, your multiplayer doesn't have to."</em>
</p>

<p align="center">
  <a href="https://github.com/Omjihn/OpenSpaceFix/releases"><img src="https://img.shields.io/github/v/release/Omjihn/OpenSpaceFix?include_prereleases&style=flat-square&color=111111" alt="Latest Release" /></a>
  <a href="https://github.com/Omjihn/OpenSpaceFix/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/Omjihn/OpenSpaceFix/ci.yml?style=flat-square&label=CI" alt="CI Status" /></a>
  <img src="https://img.shields.io/badge/platforms-Windows%20%7C%20Linux-111111?style=flat-square" alt="Platforms: Windows | Linux" />
  <a href="./LICENSE"><img src="https://img.shields.io/badge/license-LGPL--3.0%2B-111111?style=flat-square" alt="License: LGPL-3.0+" /></a>
</p>

<p align="center">
  <a href="./docs/GETTING_STARTED.md"><strong>🚀 Getting Started Guide</strong></a> &nbsp;·&nbsp;
  <a href="#screenshots"><strong>🖥️ GUI Screenshots</strong></a> &nbsp;·&nbsp;
  <a href="#how-it-compares"><strong>📊 Feature Comparison</strong></a> &nbsp;·&nbsp;
  <a href="./docs/TROUBLESHOOTING.md"><strong>🛠️ Troubleshooting</strong></a> &nbsp;·&nbsp;
  <a href="./docs/README.md"><strong>📚 Full Docs</strong></a>
</p>

> [!TIP]
> **New here? Start with the [Getting Started Guide](./docs/GETTING_STARTED.md)** — plain-English walkthroughs for:
> - **[Steam Co-op Games](./docs/GETTING_STARTED.md#1-play-steam-co-op-games-with-friends)** (patch, share a room code, play)
> - **[Minecraft "Open to LAN" & LAN Games](./docs/GETTING_STARTED.md#2-play-minecraft-open-to-lan-or-lan-only-games-online)** (zero port forwarding)
> - **[Direct E2EE File & Modpack Sharing](./docs/GETTING_STARTED.md#3-send-large-files-or-modpacks-to-friends-no-admin-needed)** (no Admin / no TUN needed)
> - **[Sharing Local Ollama, Jellyfin, or Home NAS](./docs/GETTING_STARTED.md#4-share-local-ollama-jellyfin-or-a-home-nas-with-friends)** (Host-to-LAN Bridge)
> - **[Permanent Private Friend-Group Rooms](./docs/GETTING_STARTED.md#5-set-up-a-permanent-private-room-for-your-friend-group)** (E2EE + Ed25519 allowlist)

**OpenSpaceFix** is an open-source multiplayer preservation and peer-to-peer networking layer for Steamworks games, paired with **`osf-vlan`** — a zero-account, self-hostable Virtual TUN/TAP LAN (an open-source alternative to Hamachi/Radmin VPN) for LAN-only games, dedicated servers, and local services. It provides a drop-in replacement for `steam_api64.dll` / `steam_api.dll` (and `libsteam_api.so` on Linux) so P2P and co-op games can run over LAN, direct NAT-punched P2P (`GameNetworkingSockets`), a self-hosted relay (`osf-relay`), or an optional configurable Steam AppID tunnel.

---

## Screenshots

<!-- Drop your GUI screenshots into docs/assets/ with these filenames (or update the paths below) -->

| Rooms & Virtual LAN | Game Library & Patcher |
| :---: | :---: |
| ![Room & Virtual LAN](./docs/assets/gui-room.png) | ![Games Library & Patcher](./docs/assets/gui-games.png) |
| **Network Diagnostics (NAT / IPv6 / STUN)** | **Settings & VLAN Service** |
| ![Network Diagnostics](./docs/assets/gui-net.png) | ![Config & Service](./docs/assets/gui-config.png) |

---

## How It Compares

| Feature | OpenSpaceFix / `osf-vlan` | ZeroTier | Tailscale | Hamachi | Radmin VPN |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Open Source** | **Yes (LGPL-3.0+)** | Partial (BSL) | Client only | No | No |
| **Portable (No Installer)** | **Yes (single binary)** | Installer / daemon | Installer / daemon | Installer / daemon | Installer / daemon |
| **Account Required** | **No (room code)** | Yes | Yes | Yes | No |
| **Self-Hosted Relay** | **Yes (`osf-relay`)** | Moon / Custom | Headscale | No | No |
| **IPv6 Direct P2P (CGNAT Bypass)** | **Yes (v6+v4 race)** | Yes | Yes | Limited | No |
| **Host-to-LAN Bridge** | **Yes (zero OS NAT)** | Subnet router | Subnet router | Gateway | No |
| **Per-Room Firewall Rules** | **Yes (8 templates + live)** | Flow rules | ACLs | No | No |
| **Headless Daemon + Hot-Reload** | **Yes (`systemd` / Win SCM)** | Yes | Yes | Service | No |
| **LAN Broadcast / Multicast** | **Yes (Minecraft LAN, etc.)** | Yes | No | Yes | Yes |
| **Steamworks DLL Wrapper** | **Yes (built-in)** | No | No | No | No |
| **Built-In E2EE File Transfer** | **Yes (NO-TUN + diff sync)** | No | Taildrop | No | No |

---

## Architecture

- **`crates/osf-core`** (Rust) — Config parser (`openspacefix.ini`), STUN/NAT/CGNAT network diagnostics, safe DLL patch/unpatch engine, and `OpenGameVerify` hash verification bridge.
- **`crates/osf-cli`** (Rust) — `openspacefix` CLI (`patch`, `unpatch`, `verify`, `diagnose`, `init-config`).
- **`crates/osf-relay`** (Rust) — Lightweight Tokio-based signaling server (room codes + ICE exchange) and UDP packet relay fallback.
- **`crates/osf-vlan`** (Rust) — Cross-platform Virtual TUN/TAP LAN (`10.66.0.0/24`) with Host-to-LAN Bridge, Per-Room Firewall Rules, classic game/service presets (Minecraft LAN, Ollama, Dedicated Server), and always-on headless daemon with hot-reload.
- **`crates/osf-gui`** (Rust) — Portable `egui` desktop launcher for patching, room management, E2EE file transfers, and Virtual LAN toggling.
- **`native/`** (C++17 / CMake) — Steamworks ABI wrapper (`steam_api64.dll` / `steam_api.dll` / `libsteam_api.so`), dual-AppID isolation, and layered transport router (`gbe_fork` + `GameNetworkingSockets`).
- **`tools/`** (Python) — Build orchestration (`build_all.py`), interface stub generation (`gen_interfaces.py`), verification DB helpers, and Linux/Heroic/Proton wrapper scripts.

See [`docs/README.md`](./docs/README.md) for the full design documentation.

---

## Building

### Prerequisites
- **Rust** (stable, `cargo`)
- **CMake** (>= 3.20) & a **C++17 compiler** (MSVC / MinGW-w64 / GCC / Clang)
- **Python** (>= 3.10) for build orchestration and tooling

### Quick Build

```bash
# Pull submodules (gbe_fork) if not cloned with --recurse-submodules
git submodule update --init --recursive

# Build Rust backend, CLI, and relay
cargo build --workspace --release

# Run Rust unit tests
cargo test --workspace

# Build native C++ wrapper (or run both via Python orchestrator)
python tools/build_all.py
```

---

## CLI Quick Usage

For GUI step-by-step guides, see **[Getting Started](./docs/GETTING_STARTED.md)**. For CLI automation:

```bash
# 1. Diagnose your NAT / CGNAT / IPv6 readiness
openspacefix diagnose

# 2. Verify game files against OpenGameVerify manifests (optional)
openspacefix verify "C:\Games\MyCoopGame" --manifest ./verify-manifest.json

# 3. Run a self-hosted signaling + UDP relay server
osf-relay --bind 0.0.0.0 --signal-port 39660 --relay-port 39661

# 4. Patch a game directory (supports nested Unity Plugins/x86_64/steam_api64.dll)
openspacefix patch "C:\Games\MyCoopGame" --appid 1966720 --name "Lethal Company" --player-name Alice --mode auto

# 5. Create or join a room code (peers in the room appear in your in-game Steam Friends list)
openspacefix create-room --game-dir "C:\Games\MyCoopGame" --signal 127.0.0.1:39660 --relay 127.0.0.1:39661
openspacefix join-room A3F91C --game-dir "C:\Games\MyCoopGame" --signal 127.0.0.1:39660 --relay 127.0.0.1:39661
openspacefix friends --game-dir "C:\Games\MyCoopGame"

# 6. Restore original game files
openspacefix unpatch "C:\Games\MyCoopGame"

# 7. (Optional) Start standalone Virtual TUN/TAP LAN (Minecraft LAN, Ollama, dedicated servers)
osf-vlan --room A3F91C --signal public --preset minecraft
```

See [`docs/VIRTUAL_LAN.md`](./docs/VIRTUAL_LAN.md) for Minecraft LAN, Ollama sharing, Host-to-LAN Bridge, and custom port-range examples.

---

## Unprivileged GUI & Opt-In `osf-vlan` Service

`openspacefix-gui` runs as a **normal unprivileged user** (never as Administrator or root). Virtual LAN (`osf-vlan`) only requests elevation when you opt in from the GUI consent dialog or CLI:

- **Windows:** Installs an optional on-demand Windows Service (`OpenSpaceFixVlan`, `Manual` startup) into `%ProgramFiles%\OpenSpaceFix\service\` (`osf-vlan.exe` + `wintun.dll`) listening on a local Named Pipe (`\\.\pipe\OpenSpaceFix-VLAN-v1`, restricted to logged-on interactive users). It does **not** run at boot or stay running when OpenSpaceFix is closed — it wakes silently with zero UAC when you click **START VLAN** and automatically stops itself ~5s after Virtual LAN stops or OSF exits.
- **Linux:** Grants `CAP_NET_ADMIN` (`setcap cap_net_admin+ep`) to the sibling `osf-vlan` helper binary. No background daemon runs at boot; `openspacefix-gui` spawns `osf-vlan --ipc-stdio` on demand, and deleting the binary removes the capability automatically.
- **System Tray & Login Startup:** In **Config → Window & Alerts**, you can enable **Close to System Tray** (keeps rooms and Virtual LAN running when closing the window), **Start Minimized to Tray** (or launch `openspacefix-gui --tray`), and unprivileged **Launch on OS Startup**.

```bash
# Check status, opt-in install, or 1-command removal
openspacefix service-status
openspacefix install-service
openspacefix uninstall-service
```

### Standalone Removal (Works Even After Deleting OpenSpaceFix)

You can always remove the service from **Config → VLAN Service → `REMOVE SERVICE`**, via `openspacefix uninstall-service`, or with these standalone commands even if all OpenSpaceFix files have already been deleted:

- **Windows (Administrator PowerShell)** — or run [`deploy/uninstall-osf-vlan-service.ps1`](./deploy/uninstall-osf-vlan-service.ps1):
  ```powershell
  sc.exe stop OpenSpaceFixVlan; sc.exe delete OpenSpaceFixVlan; schtasks /Delete /TN OpenSpaceFix-VLAN /F 2>$null; Remove-NetFirewallRule -Group 'OpenSpaceFix' -ErrorAction SilentlyContinue; Remove-Item -Recurse -Force "$env:ProgramFiles\OpenSpaceFix" -ErrorAction SilentlyContinue
  ```
- **Windows (Administrator Command Prompt):**
  ```cmd
  sc stop OpenSpaceFixVlan & sc delete OpenSpaceFixVlan & schtasks /Delete /TN OpenSpaceFix-VLAN /F 2>nul & netsh advfirewall firewall delete rule name=all group="OpenSpaceFix" & rmdir /s /q "%ProgramFiles%\OpenSpaceFix" 2>nul
  ```
- **Linux (bash):**
  ```bash
  sudo setcap -r /usr/local/bin/osf-vlan 2>/dev/null || true
  sudo systemctl disable --now osf-vlan 2>/dev/null || true
  sudo rm -f /etc/systemd/system/osf-vlan.service /run/openspacefix/vlan.sock
  ```

---

## Contributing & Security

- **Contributing:** Contributions of all kinds are welcome — from reporting game compatibility (no coding required!) to Rust, C++, and docs PRs. See [`CONTRIBUTING.md`](./CONTRIBUTING.md).
- **Troubleshooting:** Running into NAT, antivirus, slow-host lobby, or Virtual LAN issues? Check [`docs/TROUBLESHOOTING.md`](./docs/TROUBLESHOOTING.md).
- **Security:** Please report vulnerabilities privately rather than opening a public issue. See [`SECURITY.md`](./SECURITY.md).

---

## Acknowledgments

OpenSpaceFix builds on the work of the open-source community, and would not be possible without:

- **[Mr_Goldberg](https://gitlab.com/Mr_Goldberg/goldberg_emulator)** — creator of the original **Goldberg Steam Emulator**, which laid the foundation for open-source Steamworks emulation.
- **[Detanup01](https://github.com/Detanup01/gbe_fork)** and all **`gbe_fork`** contributors — for maintaining and extending the Goldberg Steam Emulator fork that powers OpenSpaceFix's Steamworks layer.
- **[ValveSoftware/GameNetworkingSockets](https://github.com/ValveSoftware/GameNetworkingSockets)** — for the BSD-licensed P2P transport layer.

> **Note:** OpenSpaceFix is developed with AI assistance.

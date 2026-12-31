# Virtual TUN/TAP LAN (`osf-vlan`) Guide

`osf-vlan` creates a private virtual IPv4 subnet (`10.66.0.0/24`) for everyone in an OpenSpaceFix room—allowing **LAN-only games**, **dedicated servers behind CGNAT**, and **local TCP/UDP services** (like Ollama) to communicate over the internet without port forwarding or accounts.

---

## Prerequisites
- **Windows:**
  - **Recommended (Unprivileged GUI):** Run `openspacefix-gui.exe` as a standard user with `wintun.dll` next to `osf-vlan.exe`, and accept the opt-in **Virtual LAN Service** prompt once (or run `openspacefix install-service`).
  - **Direct / Zero-Install:** Run `osf-vlan.exe` or `openspacefix-gui.exe` as **Administrator** with `wintun.dll` next to the executable.
  - While a session is active, `osf-vlan` automatically installs a scoped Windows Defender Firewall inbound rule (`OpenSpaceFix-VLAN-<adapter>`) for the virtual subnet and removes it on exit.
- **Linux:**
  - **Recommended (Unprivileged GUI):** Grant `CAP_NET_ADMIN` to the sibling helper (`sudo setcap cap_net_admin+ep ./osf-vlan` or click **[SETUP SERVICE...]** in `openspacefix-gui`) with `/dev/net/tun` available.
  - **Direct / Zero-Install:** Run `osf-vlan` with `sudo` (or `CAP_NET_ADMIN`).
- **Logging:** `osf-vlan` logs connection, IP assignment, and P2P establishment events at `INFO` level by default (override with `RUST_LOG=debug` or `RUST_LOG=warn`). In `--ipc-stdio` mode, logs are written exclusively to `stderr` so `stdout` JSON framing stays clean.

---

## Signaling & Transport Modes (`--signal`, `--mode`)
- **Serverless MQTT + STUN P2P (`--signal public` / `mqtt://...`, default in `openspacefix-gui`):**
  - Requires **no self-hosted `osf-relay`**. Peers exchange E2EE handshakes over MQTT (`osf/v1/vlan/<ROOM>/...`) and connect directly via STUN NAT hole-punching (`OSFPv2` + `OSFE`).
  - Open rooms use **mutual peer approval** (both sides click **[ACCEPT]**), while rooms with a passphrase or Ed25519 allowlist connect with zero prompts.
  - Because no UDP relay is configured, traffic requires direct P2P (`p2p_only` behavior).
- **Self-Hosted `osf-relay` (`--signal <RELAY_IP>:39660 --relay <RELAY_IP>:39661`):**
  - Adds automatic **UDP fallback relay** (for Symmetric NAT / CGNAT), host-assigned roster vouchers, and **co-host priority failover**.
- **`--mode`:**
  - **`auto` (default):** Attempts STUN NAT hole-punching for direct P2P and falls back to `osf-relay` automatically (when a relay is configured).
  - **`p2p_only`:** Forces direct P2P only (never sends or accepts relayed UDP data).
  - **`relay_only`:** Routes all virtual LAN traffic through `osf-relay` without STUN or NAT hole-punching (requires a self-hosted `osf-relay`).

*(In `openspacefix-gui`, **Config -> MODE** (`auto`, `p2p_only`, `relay_only`) controls the Virtual LAN transport mode as well.)*

### IPv6 Direct P2P (Dual-Stack CGNAT Bypass)
By default (`enable_ipv6 = true`), `osf-vlan` and the Steamworks bridge open a dedicated IPv6 UDP socket (`IPV6_V6ONLY`) alongside IPv4, discover global IPv6 + IPv6 STUN candidates, and race authenticated `OSFPv2` punch probes across both families per peer:
- Dual-stack peers stuck behind **IPv4 CGNAT / 5G / fiber** connect directly over IPv6 with zero relay.
- Mixed rooms work transparently: IPv4-only peers still connect over IPv4 or `osf-relay` fallback.
- A fresh direct IPv6 route stays sticky over IPv4 replies (no flapping) unless IPv6 goes stale (`≥ 6s`).
- Special/mapped ranges (`::`, `::1`, `fe80::/10`, `ff00::/8`, `::ffff:0:0/96`, `::/96`) are always rejected.
- To opt out and force IPv4 only: uncheck **Enable IPv6 Direct P2P** in **Config → General / Network**, set `enable_ipv6 = false` in `osf-vlan.ini` (`EnableIpv6=false` in `openspacefix.ini`), or pass `--disable-ipv6` to `osf-vlan`.

---

## Presets & Custom Filtering

| Preset | `--preset` | What it allows |
|---|---|---|
| **General LAN** | `general` | All unicast traffic on `10.66.0.0/24` + standard LAN broadcasts (`255.255.255.255`, `10.66.0.255`) |
| **Minecraft LAN** | `minecraft` | Minecraft "Open to LAN" multicast (`224.0.2.60:4445`) + subnet unicast |
| **Ollama** | `ollama` | Local Ollama API (`TCP 11434`) over `10.66.0.0/24` |
| **Dedicated Server** | `dedicated` | Unicast + broadcast for dedicated game servers |
| **Custom** | `custom` | User-defined `--target-ip` (optional) and `--port-range <START-END>` |

---

## Example 1: Minecraft "Open to LAN" Over the Internet
1. **Both players** start `osf-vlan` (or toggle **VIRTUAL_LAN** in `openspacefix-gui` with preset **Minecraft LAN**):
   ```bash
   osf-vlan --room A3F91C --signal <RELAY_IP>:39660 --relay <RELAY_IP>:39661 --preset minecraft
   ```
2. **Host** opens a singleplayer world and clicks **Open to LAN**.
3. **Friend** opens **Multiplayer**—the LAN world appears automatically (or connect directly to `<HOST_VIRTUAL_IP>:<PORT>`).

---

## Example 2: Sharing a Local Ollama LLM Instance
1. **Host** binds Ollama to all interfaces (`0.0.0.0:11434`):
   ```bash
   OLLAMA_HOST=0.0.0.0:11434 ollama serve
   ```
2. **Both peers** start `osf-vlan` with `--preset ollama`:
   ```bash
   osf-vlan --room A3F91C --signal <RELAY_IP>:39660 --relay <RELAY_IP>:39661 --preset ollama
   ```
3. **Peer** queries the host's virtual IP (`10.66.0.x`, shown in the `osf-vlan` log or `openspacefix-gui` Room tab):
   ```bash
   curl http://10.66.0.x:11434/api/tags
   ```

---

## Example 3: Custom IP & Port Range
To restrict traffic to a specific port range (e.g. `25565-25575`):
```bash
osf-vlan --room A3F91C --signal <RELAY_IP>:39660 --relay <RELAY_IP>:39661 --preset custom --port-range 25565-25575
```

---

## Unprivileged GUI & Opt-In Service Security Model

`openspacefix-gui` and `openspacefix` CLI never elevate themselves permanently:
- **Windows (`OpenSpaceFixVlan`):** Installing the opt-in service copies `osf-vlan.exe` and `wintun.dll` into the admin-owned `%ProgramFiles%\OpenSpaceFix\service\` directory with `Manual` (`DEMAND_START`) startup and an SCM DACL granting interactive users (`IU`) start/stop rights. It exposes a local Named Pipe (`\\.\pipe\OpenSpaceFix-VLAN-v1`) with an explicit SDDL (`SYSTEM` + `Administrators` full access, `Interactive Users` read/write, remote clients rejected). When no VLAN session is active (e.g. after stopping VLAN or closing `openspacefix-gui`), the service automatically stops itself after ~5s and wakes silently on the next `[START VLAN]` with zero UAC prompts.
- **Linux (`CAP_NET_ADMIN` helper):** `openspacefix-gui` stays unprivileged and spawns `osf-vlan --ipc-stdio` on demand when a room starts Virtual LAN.
- **In-Memory Identity & Input Validation:** The privileged helper never reads arbitrary client filesystem paths (`identity_path` is stripped); the client passes its Ed25519 seed in memory (zeroized on drop), and the helper validates adapter names, MTU (`576..=9000`), and RFC1918 `/24` subnets before creating any TUN adapter.
- **Automatic Teardown:** If the GUI closes or crashes, pipe/`stdin` EOF immediately stops every session owned by that connection and removes the TUN adapter and scoped firewall rule.

### Implementation Notes & Pitfalls (Windows IPC & Session Lifecycle)
- **Do not reuse a parked `current_thread` Tokio runtime for Windows Named Pipe pings (`crates/osf-vlan/src/service.rs`):** After reading a `Pong` response, `mio`'s Windows `NamedPipe` immediately schedules a read-ahead overlapped `ReadFile` `Op` holding `Arc<Inner>` (and the OS pipe `HANDLE`). Dropping `NamedPipeClient` calls `CancelIoEx`, but the handle is only released when IOCP drains that cancellation completion. If `ping_blocking()` runs on a long-lived `static` `current_thread` runtime that parks between calls, IOCP never turns, the pipe handle stays open until the client process exits, and `OpenSpaceFixVlan` never sees `active_connections == 0` to trigger its 5s idle auto-shutdown. `ping_blocking()` therefore creates and drops a per-call `current_thread` runtime (0 extra threads) so `SelectorInner::drop` synchronously drains IOCP and closes the handle before returning (guarded by `ping_blocking_releases_named_pipe_handle_so_server_idle_auto_stops` and `windows_named_pipe_idle_auto_shutdown`).
- **Clear per-session endpoints & gate `vlan_stopping` during teardown (`crates/osf-vlan/src/engine.rs`, `ipc.rs`, `transfer.rs`, `crates/osf-gui/src/app.rs`):**
  - `VlanStats::clear_session_endpoints()` clears `local_ip`, `host_ip`, `peer_id`, `public_addr`, and peer lists at both session start and stop so switching between **File Share (NO TUN)** and **Virtual LAN (SERVICE IPC)** never surfaces a previous session's IP.
  - `ensure_transfer_listeners()` and `active_vlan_state()` ignore rooms with `vlan_stopping == true` so stopping a session cannot re-spawn a duplicate TCP listener on `OSF_FILE_TRANSFER_PORT` while the previous listener is still closing (`WSAEADDRINUSE` / `os error 10048`), and `bind_listener_with_retry()` briefly retries transient `AddrInUse` while checking `stop`.
  - `WorkerEvent::VlanStopped` carries `userspace_only: bool` explicitly so stopping a NO-TUN session logs `FILE SHARE (NO TUN) STOPPED` and skips unnecessary Windows service status refreshes (guarded by `stopping_vlan_does_not_respawn_transfer_listener_or_publish_stale_ip` and `stopping_userspace_file_share_logs_no_tun_and_skips_service_refresh`).

### Managing or Removing the Service
- **GUI:** **Config → Virtual LAN Service → `[SETUP SERVICE...]` / `[REMOVE SERVICE]`** (or **`[REVOKE CAP_NET_ADMIN]`** on Linux).
- **CLI:** `openspacefix service-status`, `openspacefix install-service`, `openspacefix uninstall-service`.
- **Standalone Windows removal (even after OpenSpaceFix is deleted):** Run [`deploy/uninstall-osf-vlan-service.ps1`](../deploy/uninstall-osf-vlan-service.ps1) as Administrator or:
  ```powershell
  sc.exe stop OpenSpaceFixVlan; sc.exe delete OpenSpaceFixVlan; schtasks /Delete /TN OpenSpaceFix-VLAN /F 2>$null; Remove-NetFirewallRule -Group 'OpenSpaceFix' -ErrorAction SilentlyContinue; Remove-Item -Recurse -Force "$env:ProgramFiles\OpenSpaceFix" -ErrorAction SilentlyContinue
  ```
- **Standalone Linux removal:**
  ```bash
  sudo setcap -r /usr/local/bin/osf-vlan 2>/dev/null || true
  sudo systemctl disable --now osf-vlan 2>/dev/null || true
  sudo rm -f /etc/systemd/system/osf-vlan.service /run/openspacefix/vlan.sock
  ```

---

## Running on Startup (Always-On Tray Autostart & Headless Service)

### Option A — Desktop Tray Autostart (Unprivileged GUI)
Keep your desktop running `openspacefix-gui` silently in the system tray and auto-connecting selected Permanent Rooms on login:
1. Open a Permanent Room (**Edit** → **`AUTO-CONNECT VIRTUAL LAN ON STARTUP (ALWAYS-ON / TRAY)`**) or toggle rooms under **Config → Window & Startup → Always-On Permanent Rooms**.
2. Enable **Launch on OS startup** and **Start minimized to tray** (or click the inline **`[ENABLE OS STARTUP + TRAY]`** button).
3. On login, `openspacefix-gui --tray` automatically wakes the on-demand `OpenSpaceFixVlan` Windows service (or Linux `CAP_NET_ADMIN` helper) with zero UAC/`sudo` prompts, connects marked rooms, and automatically retries on transient network/`osf-relay` drops. Explicit **[STOP VLAN]** / tray **Stop All VLANs** pauses auto-reconnect until restarted; ownership mismatches pause immediately and raise an alert.

### Option B — Headless Server Multi-Room Daemon (`osf-vlan --daemon` / `--service`)
For home servers, Raspberry Pi / ARM64 boxes, or boot-before-login operation with zero GUI and **live `.ini` hot-reload**:

1. **Generate or export a config file:**
   - Run `osf-vlan --write-config osf-vlan.ini`, **or**
   - In `openspacefix-gui`, open a Permanent Room and click **`[EXPORT HEADLESS .INI...]`** (passphrase is omitted by default for cross-OS portability since Windows DPAPI secrets are bound to the local user).
   - Edit `osf-vlan.ini` (see [`deploy/osf-vlan.ini.example`](../deploy/osf-vlan.ini.example)) with your `room`, `signal`, `relay`, `[security]`, and optional `[bridge]` sections.
2. **Run interactively (single or multi-room, max 8 rooms):**
   ```bash
   # Single room with live .ini hot-reload:
   osf-vlan --daemon --config /etc/openspacefix/osf-vlan.ini

   # Multi-room directory (auto-allocates unique subnets & adapters; drop/delete *.ini live):
   osf-vlan --daemon --config-dir /etc/openspacefix/rooms.d
   ```
   *(Running `osf-vlan --daemon` with no `--config`, `--config-dir`, or `--room` keeps its local IPC server mode for `openspacefix-gui`.)*
3. **Linux (`systemd` service with `SIGHUP` reload & persistent identity):**
   ```bash
   sudo cp osf-vlan /usr/local/bin/
   sudo mkdir -p /etc/openspacefix && sudo cp osf-vlan.ini /etc/openspacefix/
   sudo cp deploy/osf-vlan.service /etc/systemd/system/
   sudo systemctl enable --now osf-vlan
   # Trigger immediate reload after editing .ini (also auto-polled every 2s):
   sudo systemctl reload osf-vlan
   ```
   `deploy/osf-vlan.service` sets `StateDirectory=openspacefix` so `identity_file = /var/lib/openspacefix/identity.key` persists cleanly across restarts under `ProtectSystem=strict`.
4. **Windows (native SCM service — Administrator PowerShell):**
   ```powershell
   # Single config file:
   .\deploy\install-osf-vlan-service.ps1 -BinPath .\osf-vlan.exe -ConfigPath .\osf-vlan.ini

   # Or multi-room hot-reload directory:
   .\deploy\install-osf-vlan-service.ps1 -BinPath .\osf-vlan.exe -ConfigDir C:\ProgramData\OpenSpaceFix\rooms.d
   ```
   *(Runs `osf-vlan.exe --service --config ...` / `--config-dir ...` directly under Windows Service Control Manager with `start= auto`.)*

### Dynamic Settings Hot-Reload (Zero Downtime)
In headless `--daemon` / `--service` mode, `.ini` files are watched every ~2s (and immediately on `SIGHUP` / `systemctl reload osf-vlan`):
- **Live apply (no disconnect):** firewall rules (`preset` / `firewall_ruleset_json`), Host-to-LAN Bridge rules (`bridge_enabled` / `bridge_rule`), accepted split-tunnel routes (`accepted_bridge_route`), allowlisted/approved pubkeys (within non-empty ↔ non-empty), and `co_hosts`.
- **Scoped restart (only that room):** room code, passphrase, signaling/relay server, subnet, adapter name, MTU, transport mode, or empty ↔ non-empty `allowed_pubkeys` transitions.
- **Add / remove rooms live:** adding or removing `.ini` files in `--config-dir` starts or stops only those rooms.
- **Safe validation:** invalid edits are logged and rejected while keeping the last valid configuration running.

---

## Linux Distros & ARM64 (`aarch64`)
Prebuilt headless binaries (`osf-vlan`, `osf-relay`, `openspacefix` CLI) are published in GitHub Releases for both **`linux-x86_64`** and **`linux-aarch64`** (Raspberry Pi, Oracle Cloud Ampere, ARM VPS).

To build from source on major distros:
- **Arch Linux:** Use [`deploy/arch/PKGBUILD`](../deploy/arch/PKGBUILD) (`makepkg -si`) or install `rust` and run `cargo build --release -p osf-vlan -p osf-relay`.
- **Ubuntu / Debian / Raspberry Pi (`aarch64`):** `sudo apt install build-essential` + Rust (`rustup update stable`), then build headless crates directly (avoids GUI dependencies on older/headless systems):
  ```bash
  cargo build --release -p osf-relay -p osf-vlan -p osf-cli
  ```
- **Fedora / RHEL:** `sudo dnf install gcc` + Rust (`rustup`), then `cargo build --release -p osf-vlan -p osf-relay`.

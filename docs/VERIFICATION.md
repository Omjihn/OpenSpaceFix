# OpenSpaceFix Verification Checklist

## Recent Commits Covered
- `d53d4b4` — `feat(gui): start on a Host/Join Room screen instead of auto-connecting`
- `12a5cab` — `fix(gui): deduplicate Room PEERS list and lay out PEERS + ROOM CHAT side-by-side`
- `94d80d7` — `feat(vlan): bridge Minecraft LAN multicast (224.0.2.60:4445) across virtual TUN peers`
- `bf2bf26` — `feat(vlan,gui): add serverless MQTT P2P signaling, transport modes, bidirectional port filters, and Windows firewall guard`
- `3f641f7` — `feat(handler): add local-only user-supplied <appid>.json handlers with rollback and unverified-risk warnings`
- `813812d` — `feat(vlan,relay,gui): add multi-host / co-host priority list`
- `0ff86cc` — `Added "#[allow(dead_code)]" into rooms.rs test function`
- `fb9745d` — `feat(cli,gui,docs): add configurable room code length to CLI and Config tab, complete Security & Room Access roadmap`
- `f9e0ddb` — `feat(gui,native): add multi-room support, Quick vs. Permanent rooms, host approval UI, and 6-32 char bridge codes`
- `b2f41a1` — `feat(security): add E2EE, strong room auth, mandatory host approval, and 6-32 char room codes`
- `9f73a80` / `4bff069` — `build_gbe.py` Win32 `protoc.exe` + `zlib` fix
- `4f6db3b` — `feat(vlan,gui,ci): add osf-vlan P2P virtual LAN, GUI rework, Linux exports, and parallel CI`

---

## 3-Device Lab Topology

| Device | OS / Arch | Role in Verification | Binaries / Artifacts Used |
|---|---|---|---|
| **Desktop** | Windows (`x86_64`) | Primary Host (`openspacefix-gui.exe`), Steamworks P2P host, `osf-vlan.exe` + `wintun.dll` | `openspacefix-windows-x86_64.zip` (or local `target/release`) |
| **Laptop** | Ubuntu (`x86_64`) | **Co-Host #1**, secondary GUI/CLI node, Heroic/Lutris/Proton gaming peer, Ollama / Minecraft LAN peer | `openspacefix-linux-x86_64.tar.gz` (or native build) |
| **Raspberry Pi 5** | Linux (`aarch64` / ARM64) | Dedicated `osf-relay` server (`systemd`) + headless **Co-Host #2** / Always-On Permanent Room node (`osf-vlan.ini` + `systemd`) | `osf-relay-linux-aarch64.tar.gz`, `osf-vlan-linux-aarch64.tar.gz`, `openspacefix-cli-linux-aarch64.tar.gz` |

---

## 1. Automated Verification
- [x] `cargo test --workspace` — **110 passed, 0 failed** (`osf-cli`: 6, `osf-core`: 42, `osf-gui`: 10, `osf-relay`: 15 [7 unit + 8 `e2e_relay`], `osf-vlan`: 37 [33 lib + 1 bin + 3 `e2e_security`])
- [x] `cargo check --workspace --all-targets` — **0 warnings, 0 errors**
- [x] `python -m unittest discover -s tools/tests -v` — **7 passed, 0 failed**

---

## 2. Live 3-Device `osf-vlan` & `osf-relay` Tests (Windows Desktop + Ubuntu Laptop + Raspberry Pi 5)
1. **Relay startup on Raspberry Pi 5 (`aarch64`):**
   - [x] Deploy `osf-relay` (`cargo build --release -p osf-relay -p osf-vlan -p osf-cli` after `rustup update stable`) on Raspberry Pi 5 (`192.168.1.39`) and start `osf-relay --bind 0.0.0.0 --signal-port 39660 --relay-port 39661` (TCP `39660` + UDP `39661` reachable from Desktop & Laptop).
2. **3-node TUN adapter bring-up (`10.66.0.x`):**
   - [x] **Desktop (Admin terminal, `wintun.dll` next to `osf-vlan.exe`):** `osf-vlan --room TEST01 --signal 192.168.1.39:39660 --relay 192.168.1.39:39661 --preset general --name Desktop` (`10.66.0.236`).
   - [x] **Laptop (Ubuntu, `sudo`):** `sudo ./target/release/osf-vlan --room TEST01 --signal 192.168.1.39:39660 --relay 192.168.1.39:39661 --preset general --name Laptop` (`10.66.0.29`, fixed after shortening default adapter name from `OpenSpaceFix-VLAN` to `OSF-VLAN` for Linux 15-char `IFNAMSIZ`).
   - [x] **Raspberry Pi 5 (`aarch64`, `sudo`):** `sudo ./target/release/osf-vlan --room TEST01 --signal 192.168.1.39:39660 --relay 192.168.1.39:39661 --preset general --name RPi5` (`10.66.0.30`).
3. **STUN NAT-punch & RPi5 relay fallback:**
   - [x] Confirm direct P2P across all 3 peers in CLI (`peers` -> `Approved peers: 2 (direct: 2)`). *(GUI `P2P 2/2 | TX (D:>0 R:0)` not verified.)*
   - [ ] **Inconclusive:** Block direct UDP port between peers via `iptables` on Laptop against `192.168.1.91` — Desktop `peers` still reported `direct: 2` (likely `<25s` timeout or router STUN hairpin NAT).
4. **Workloads across `10.66.0.x` (3 devices):**
   - [x] **ICMP:** `ping` succeeded across Desktop (`10.66.0.236`) <-> Laptop (`10.66.0.29`) <-> RPi5 (`10.66.0.30`) **only after** manually adding a Windows Defender Firewall inbound ICMPv4 rule on Desktop.
   - [ ] **FAILED (UX/Logic Blocker) — Ollama (`--preset ollama` via GUI):** Tested with `openspacefix-gui` (`Mode=p2ponly`, default `public`/`auto` signaling/relay); both showed VLAN running, but `curl.exe -I http://10.66.0.109:11434` timed out after 21s.
   - [x] **Minecraft LAN (`Minecraft LAN (224.0.2.60:4445)` via GUI):** Verified working between Windows Desktop and Ubuntu Laptop in serverless `P2P_ONLY` (MQTT + STUN direct P2P) mode; LAN world discovery and joining succeeded over `OSF-VLAN`.
   - [ ] **Not tested — Custom filter (`--preset custom --port-range 25565-25575`):** Stopped testing here.
5. **Startup service + INI config on all 3 OSes:**
   - [ ] **Not tested:** Stopped before Section 2.5.

---

## Findings & UX/Logic Issues to Fix (2026-12-15)
- **GUI Signaling / Relay defaults silently break VLAN:** `openspacefix-gui` defaults `Signal Server` to `public` (MQTT) and `Relay Server` to `auto`. Starting VLAN with `public` silently sets `signal_addr = None` (headless mode) and displays `UP (READY)`, giving the false impression that VLAN is connected when peers cannot discover or handshake with each other.
- **GUI `Mode` vs. VLAN disconnect:** `Mode` (`Auto`, `P2P Only`, `Relay Only`, `Steam SDR`, `LAN`) only writes `openspacefix.ini` for Steamworks games and has no effect on `osf-vlan`, confusing users trying to test `P2P Only` or `Relay Only` in VLAN.
- **Windows Firewall blocks `OSF-VLAN` inbound traffic:** Windows classifies newly created Wintun adapters as Public/Unidentified networks and blocks inbound `ping` and service ports until the user manually runs elevated `New-NetFirewallRule` / `Set-NetConnectionProfile` commands.
- **Silent CLI logging in `osf-vlan`:** `tracing_subscriber::fmt::init()` defaults to `ERROR`, hiding the local `10.66.0.x` virtual IP, `host=true/false`, and `Authenticated Direct P2P established` messages unless `RUST_LOG=info` is explicitly set.
- **RPi5 Rust version note:** `cargo build --workspace` fails on `rustc 1.85.1` due to `osf-gui` dependencies; headless builds on RPi5 require `rustup update stable` and `-p osf-relay -p osf-vlan -p osf-cli`.

---

## 3. Security, Room Access, Multi-Room & Co-Host Failover Tests (3 Devices)
1. **Mandatory manual approval & reject isolation (open rooms):**
   - [ ] Desktop creates an open room (no passphrase, no pubkey allowlist). Laptop and RPi5 join; verify both stay `pending` and receive **no** `IP:port` until Desktop clicks **Accept** on Laptop.
   - [ ] Desktop clicks **Reject** on RPi5 and verifies RPi5 remains isolated (no session, no endpoints, packets dropped).
   - [ ] Also verify revoking an already-approved peer (rejecting Laptop mid-session) tears down its E2EE session on Desktop and RPi5.
2. **Passphrase & pubkey allowlist (E2EE Permanent Room on RPi5):**
   - [ ] Configure an always-on Permanent Room on Raspberry Pi 5 (`osf-vlan.ini` with 24-char room code + passphrase + Desktop/Laptop Ed25519 pubkeys via `osf-vlan --print-pubkey`).
   - [ ] Verify Desktop and Laptop auto-connect to RPi5 with zero approval prompts (`ChaCha20-Poly1305` / `OSFE`), wrong passphrase is rejected, and SSH/HTTP to RPi5's virtual IP succeeds.
3. **Configurable room code length (6–32 chars):**
   - [ ] Generate and join both a 6-char Quick Room and a 16–32 char Permanent Room via CLI (`openspacefix create-room --length 16`) and GUI (`Config` -> Permanent Room code length).
4. **Quick vs. Permanent rooms persistence:**
   - [ ] Restart `openspacefix-gui` on Desktop and Laptop; verify Quick Rooms are **not** persisted, while Permanent Rooms **are** restored from `profile.json`.
5. **Multi-room & non-overlapping subnets:**
   - [ ] Connect Desktop simultaneously to a Quick Room (with Laptop) and a Permanent Room (with RPi5); verify each gets a distinct virtual subnet (`10.66.0.0/24` vs `10.x.y.0/24`) and distinct TUN adapter name (`OSF-VLAN` vs `OSF-...`) without collisions.
6. **3-device multi-host / co-host priority failover (`Desktop -> Laptop -> RPi5`):**
   - [ ] Configure co-host priority list `[Laptop_pubkey, RPi5_pubkey]` with Desktop as initial host.
   - [ ] Disconnect Desktop -> verify **Laptop** (priority #1) is promoted to host immediately and can approve a newly joining/pending peer.
   - [ ] Disconnect Laptop -> verify **Raspberry Pi 5** (priority #2) is promoted to host.
7. **Room Ownership & Safe Reconnect (`owner_pubkey` verification):**
   - [ ] Start `osf-relay --ownership-store /var/lib/osf-relay/ownership.json` on Raspberry Pi 5; Desktop creates a Permanent Room bound to Desktop's `owner_pubkey`, then disconnects and restarts `osf-relay` to confirm persistence across restarts.
   - [ ] Have an unauthorized peer occupy the same room code on `osf-relay` and in serverless MQTT (`public`) mode; reconnect Laptop with Desktop's `owner_pubkey` configured and verify Laptop shows `ROOM OWNERSHIP MISMATCH — CONNECTION BLOCKED` (`OWNER MISMATCH`) without sending `vlan_endpoints` (`IP:port`).
   - [ ] Reconnect Desktop (legitimate owner) -> verify Desktop reclaims host on `osf-relay`, passes the Ed25519 challenge-response, and Laptop connects cleanly over E2EE.

---

## 4. Local-Only `<appid>.json` Handlers & Rollback
1. **CLI (Desktop & Ubuntu Laptop):**
   - [ ] Run `openspacefix patch <game_dir> --handler <path/to/appid.json>` without `--allow-unverified-handler` and verify it refuses with the unverified-risk warning.
   - [ ] Re-run with `--allow-unverified-handler` and verify mod file copies, config tweaks, and `gbe_fork` patch succeed.
   - [ ] Run `openspacefix unpatch <game_dir>` and verify all handler-copied files and modified configs are cleanly rolled back.
2. **GUI (Desktop & Ubuntu Laptop):**
   - [ ] Patch a game with a local handler under `%APPDATA%\OpenSpaceFix\handlers\<appid>.json` (Windows) or `~/.config/OpenSpaceFix/handlers/<appid>.json` (Ubuntu); verify the `Pre-Patch Warning` modal lists every file copy/edit and the handler SHA-256 before applying, and `[UNPATCH]` restores the original directory state.

---

## 5. `osf-gui`, Steamworks, Linux/Proton & Release Verification
1. **GUI tabs & modals (Desktop & Ubuntu Laptop):**
   - [ ] `Games`: `[PATCH]`, `[CUSTOM PATCH]`, `[UNPATCH]`, `[IMPORT STEAM SAVE]`, `[LINUX LAUNCH]`.
   - [ ] `Config` -> `[DOWNLOAD WRAPPERS]`: verify viewport fit, `[BROWSE]`, file sizes, `[CLEAR FILES]`, and repo/tag inputs.
   - [ ] `Net`: `[DIAGNOSE NAT]`, `[BENCHMARK]`.
2. **Steamworks P2P (Desktop <-> Ubuntu Laptop):**
   - [ ] Test 2 co-op games (e.g., *Lethal Company*, *Bellwright*) between Windows Desktop and Ubuntu Laptop (Proton) with `Mode=auto` and `Mode=steam_sdr` using RPi5 `osf-relay`.
3. **Linux / Proton on Ubuntu Laptop (`export-heroic` / `export-lutris`):**
   - [ ] Run `openspacefix export-heroic` & `openspacefix export-lutris` (CLI and GUI 1-click buttons) and launch a patched Windows game via Heroic/Lutris (`WINEDLLOVERRIDES=steam_api,steam_api64=n,b`).
4. **GitHub Actions release pipeline & ARM64 verification:**
   - [ ] Verify all jobs (`build-windows-x64`, `build-windows-win32`, `package-windows`, `build-linux`, `package-linux`, `build-linux-arm64`, `publish-release`) pass and publish `wrappers.sha256` + all archives.
   - [ ] Verify the published `osf-vlan-linux-aarch64.tar.gz`, `osf-relay-linux-aarch64.tar.gz`, and `openspacefix-cli-linux-aarch64.tar.gz` binaries execute cleanly on the Raspberry Pi 5.

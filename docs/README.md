# OpenSpaceFix — Project Documentation

> *"When Steam dies, your multiplayer doesn't have to."*

**OpenSpaceFix** is an open-source multiplayer preservation and peer-to-peer networking layer for Steamworks games, paired with **`osf-vlan`** — a zero-account, self-hostable Virtual TUN/TAP LAN for LAN-only games, dedicated servers, and local services.

---

## Core Goals

1. **Steam-Free Preservation:** Let Steamworks P2P/co-op games run indefinitely via direct NAT hole punching (IPv6 + IPv4 STUN), self-hosted relays (`osf-relay`), or an optional configurable Steam AppID tunnel.
2. **Zero-Account Virtual LAN (`osf-vlan`):** Portable `10.66.0.0/24` TUN/TAP mesh with LAN broadcast/multicast, Host-to-LAN Bridge, Per-Room Firewall Rules, and built-in E2EE file transfer (including **NO-TUN** userspace mode).
3. **Transparent Diagnostics:** Detect Symmetric NAT, CGNAT, and IPv6 availability so users immediately know whether direct P2P works or a relay is needed.
4. **Cross-Platform (Windows & Linux):** First-class support for Windows, Linux native (`.so`), Steam Deck, and Proton/Wine launchers (Heroic, Lutris).
5. **Security via Separation:** Pair with `OpenGameVerify` manifests to verify game binary SHA-256 hashes before patching, and keep `openspacefix-gui` strictly unprivileged.

---

## Tech Stack

| Layer | Language | Role |
| :--- | :--- | :--- |
| **Desktop GUI (`crates/osf-gui`)** | Rust (`eframe` / `egui`) | Portable launcher for rooms, game patching, Virtual LAN, E2EE file transfers, and NAT diagnostics |
| **Core Backend & CLI (`crates/osf-core`, `osf-cli`)** | Rust | Config parser (`openspacefix.ini`), STUN/NAT diagnostics, safe DLL patch/unpatch engine, updater |
| **Virtual LAN (`crates/osf-vlan`)** | Rust (`tokio`, `smoltcp`, `wintun`/TUN) | Encrypted TUN/TAP Virtual LAN, Host-to-LAN Bridge, per-room firewall, always-on headless daemon |
| **Signaling & Relay (`crates/osf-relay`)** | Rust (`tokio`) | Self-hostable TLS signaling server + UDP packet relay fallback |
| **Steamworks Wrapper (`native/`)** | C++17 / CMake | ABI-compatible `steam_api64.dll` / `steam_api.dll` / `libsteam_api.so` (`gbe_fork` + `GameNetworkingSockets`) |
| **Tooling & Automation (`tools/`)** | Python | Build orchestration, SDK interface stub generation, Linux/Heroic/Proton helpers |

---

## Documentation Index

### Getting Started & Support
- **[GETTING_STARTED.md](./GETTING_STARTED.md)** — Plain-English walkthroughs for Steam co-op, Minecraft LAN, NO-TUN file sharing, Ollama/NAS bridging, and permanent rooms
- **[TROUBLESHOOTING.md](./TROUBLESHOOTING.md)** — FAQ & fixes for NAT/CGNAT, antivirus alerts, slow-host lobbies, Virtual LAN, and Steam updates

### Core Guides
- **[VIRTUAL_LAN.md](./VIRTUAL_LAN.md)** — `osf-vlan` setup, presets, Host-to-LAN Bridge, per-room firewall rules, and headless daemon
- **[PATCHING.md](./PATCHING.md)** — Patch manifest, health detection, smart unpatch, safe re-patch, and Steam update handling
- **[RELAY_HOSTING.md](./RELAY_HOSTING.md)** — Deploying your own `osf-relay` on a Linux VPS with Docker Compose & TLS pinning
- **[VERIFICATION.md](./VERIFICATION.md)** — `OpenGameVerify` SHA-256 hash verification workflow

### Architecture & Internals
- **[ARCHITECTURE.md](./ARCHITECTURE.md)** — System design, layered transport routing, NAT diagnostics, and Linux/Proton support
- **[RELAY_AND_SIGNALING.md](./RELAY_AND_SIGNALING.md)** — Signaling + UDP relay protocol, packet framing, and transport cascade
- **[GBE_INTEGRATION.md](./GBE_INTEGRATION.md)** — `gbe_fork` and `GameNetworkingSockets` native wrapper integration
- **[SECURITY_HARDENING_STATUS.md](./SECURITY_HARDENING_STATUS.md)** — Threat model, E2EE cryptography, privilege separation, and hardening status
- **[REPO_HIERARCHY.md](./REPO_HIERARCHY.md)** — Repository layout across crates, native C++, deploy scripts, and tooling
- **[ROADMAP.md](./ROADMAP.md)** — Phased development plan and upcoming milestones

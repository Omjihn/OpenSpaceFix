# Repository Hierarchy

The project is split into two repositories:
1. **`OpenSpaceFix`** (this repo) — Steamworks wrapper, Rust backend/CLI/relay, Python tooling, and future GUI.
2. **`OpenGameVerify`** (separate companion repo) — Community-maintained game file hash database and verification CLI.

---

## 1. Main Repository: `OpenSpaceFix/`

```text
OpenSpaceFix/
├── Cargo.toml                     # Rust workspace root (core, cli, relay)
├── CMakeLists.txt                 # C++17 build root (wrapper DLL/.so + GNS)
├── pyproject.toml                 # Python tooling environment
├── LICENSE                        # LGPL-3.0-or-later
├── README.md
│
├── docs/                          # Project planning & architecture docs
│   ├── README.md
│   ├── ARCHITECTURE.md
│   ├── REPO_HIERARCHY.md
│   ├── RELAY_AND_SIGNALING.md
│   └── ROADMAP.md
│
├── crates/                        # Rust workspace (deep backend & CLI)
│   ├── osf-core/                  # Shared Rust library (config, diagnostics, verify client)
│   │   ├── src/
│   │   │   ├── config.rs          # openspacefix.ini parser & validator
│   │   │   ├── diagnostics.rs     # STUN queries, NAT/CGNAT/mobile detection
│   │   │   ├── patcher.rs         # DLL backup, drop-in, restore logic
│   │   │   └── verify_bridge.rs   # Hooks into OpenGameVerify manifests
│   │   └── Cargo.toml
│   │
│   ├── osf-cli/                   # Command-line interface (`openspacefix`)
│   │   ├── src/main.rs            # Commands: patch, unpatch, verify, diagnose, host
│   │   └── Cargo.toml
│   │
│   └── osf-relay/                 # Signaling + UDP packet relay server
│       ├── src/
│       │   ├── main.rs            # Async runtime (Tokio)
│       │   ├── signaling.rs       # WebSocket/TCP room-code & ICE exchange
│       │   ├── udp_relay.rs       # Sub-ms UDP packet forwarder
│       │   └── room.rs            # Room lifecycle & peer registry
│       └── Cargo.toml
│
├── native/                        # C++17 Steamworks wrapper (ABI boundary)
│   ├── third_party/
│   │   ├── gbe_fork/              # Forked Goldberg Steam Emulator base
│   │   └── GameNetworkingSockets/ # Valve's BSD-licensed standalone GNS
│   ├── src/
│   │   ├── wrapper_entry.cpp      # steam_api64.dll / .so exports
│   │   ├── transport_router.cpp   # Bridges C++ wrapper <-> Rust/GNS/SDR
│   │   ├── interfaces/            # ISteamMatchmaking, ISteamNetworkingSockets, etc.
│   │   └── dual_appid.cpp         # Real AppID vs TunnelAppID isolation
│   └── include/
│
├── tools/                         # Python scripts (automation & build helpers)
│   ├── build_all.py               # Orchestrates CMake (Win/Linux/MinGW) + Cargo builds
│   ├── gen_interfaces.py          # Generates Steamworks SDK version stubs
│   ├── sync_verify_db.py          # Pulls/updates OpenGameVerify schemas
│   └── linux/
│       └── openspacefix-heroic.sh # Wrapper script for Heroic / Lutris / UMU
│
├── configs/                       # Per-game compatibility templates
│   ├── schema.json                # Config schema for community game profiles
│   └── templates/                 # Example openspacefix.ini files
│
├── gui/                           # Reserved for future GUI (framework TBD)
│   └── README.md                  # Notes on integrating with `osf-core`
│
└── .github/
    └── workflows/
        └── ci.yml                 # Cross-compile Windows DLLs, Linux .so, Rust binaries
```

---

## 2. Companion Repository: `OpenGameVerify/` (Separate Repo)

```text
OpenGameVerify/
├── README.md
├── schema/
│   └── game_manifest.schema.json  # JSON schema for SHA-256/SHA-1 file entries
├── games/                         # Community-maintained hash database
│   ├── 1245620/                   # Example: Elden Ring (by AppID)
│   │   └── manifests.json         # Known clean EXE/DLL hashes per version
│   └── ...
├── mods/
│   └── known_safe_dlls.json       # Whitelisted safe overlays (ReShade, Special K, etc.)
└── scripts/                       # Python tools to extract hashes from Depot manifests
    └── extract_manifest.py
```

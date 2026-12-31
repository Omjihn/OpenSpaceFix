# Contributing to OpenSpaceFix

Contributions of all kinds are welcome — **you don't need to know Rust or C++ to help!** Testing games, submitting compatibility notes, and improving guides are some of the highest-impact contributions you can make.

---

## 1. Report Game Compatibility (No Coding Required)

Help grow the community game compatibility database ([`configs/compat_db.json`](./configs/compat_db.json)):

1. Open `openspacefix-gui` and go to the **GAMES** tab.
2. Select a game you tested and click **REPORT**.
3. Open a **[Game Compatibility Report](https://github.com/Omjihn/OpenSpaceFix/issues/new?template=game_compat.yml)** issue and paste the generated summary along with:
   - Whether co-op / P2P worked, had minor workarounds, or failed
   - Any required settings (e.g., `AutoInviteDelayMs=3000`, `AutoInviteRetryCooldownMs=5000`, or Virtual LAN preset)
   - Platform tested (Windows / Linux native / Proton / Steam Deck)

If you're comfortable opening a PR directly, you can also add your entry to [`configs/compat_db.json`](./configs/compat_db.json).

---

## 2. Contributing Code

### Repository Layout
- `crates/osf-core` — Shared config, patcher, STUN/NAT diagnostics, updaters
- `crates/osf-gui` — `eframe`/`egui` desktop launcher
- `crates/osf-vlan` — Virtual TUN/TAP LAN, Host-to-LAN Bridge, firewall, E2EE file transfer, headless daemon
- `crates/osf-relay` — Self-hostable TLS signaling + UDP relay server
- `crates/osf-cli` — Command-line interface (`openspacefix`)
- `native/` — C++17 Steamworks ABI wrapper (`steam_api64.dll` / `steam_api.dll` / `libsteam_api.so`)
- `site/` — Static project website (pure HTML/CSS/JS)

### Local Setup & Verification

#### Prerequisites
- **Rust** (stable toolchain via `rustup`)
- **CMake** (>= 3.20) & a **C++17 compiler** (MSVC / MinGW-w64 / GCC / Clang) — *only needed if modifying `native/`*
- **Python** (>= 3.10) — *for build scripts and tooling*

#### Common Commands
```bash
# Run the full Rust test suite
cargo test --workspace

# Check/test a single crate quickly (e.g. GUI or VLAN)
cargo test -p osf-gui
cargo test -p osf-vlan

# Launch the GUI in debug mode
cargo run -p osf-gui

# Build the native C++ Steamworks wrapper (or full project)
python tools/build_all.py
```

---

## 3. Pull Request Guidelines

- Keep PRs focused on a single fix, feature, or compatibility entry.
- Make sure `cargo test --workspace` passes with no new warnings.
- Never include personal IPs, room passphrases, private keys, or real user paths in screenshots, configs, or tests.
- Keep `openspacefix-gui` strictly unprivileged — any privileged operation must stay behind the opt-in `osf-vlan` service / `CAP_NET_ADMIN` boundary.
- Update relevant docs in `docs/` when adding user-facing flags, presets, or UI flows.

---

## 4. Security Issues

Please **do not** open a public issue for security vulnerabilities. See [SECURITY.md](./SECURITY.md) for private disclosure instructions.

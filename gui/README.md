# GUI (Framework TBD)

The GUI layer is intentionally deferred until `osf-core` and `osf-cli` stabilize.

## Planned Integration
- Backed directly by `crates/osf-core` (patching, STUN/NAT diagnostics, and `OpenGameVerify` checks)
- Candidate frameworks: **Tauri**, **Slint**, **egui**, or **Qt**
- Features: game library view, one-click patch/unpatch, room-code sharing, and live network diagnostics

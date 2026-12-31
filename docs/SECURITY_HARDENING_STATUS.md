# Security Hardening Status & Cross-Device Retest Guide

> **Purpose:** Single source of truth for future sessions and test devices (Windows, Linux x86_64, and Linux ARM64) summarizing the **2026-12-28/29 security audit** (`OSF-01`–`OSF-23`), all implemented fixes across Waves 1–4, breaking wire-protocol changes, remaining manual items, and defensive regression test checklists.

## 1. Current Baseline (Post-Wave 4)

- **Audit findings addressed:** **23 / 23** (`1 Critical`, `4 High`, `9 Medium`, `8 Low`, `1 Info`) fixed in code, with **2 explicitly deferred/optional items** noted in §4.
- **Automated verification (Windows x86_64, 2026-12-29):**
  - `cargo clippy --workspace --all-targets`: **exit 0** (including `osf-vlan`, fixing the pre-existing `userspace_net.rs:631` error).
  - `cargo test --workspace -- --test-threads=4`: **379 passed, 0 failed** (up from 358 pre-audit baseline).
    - `osf-cli`: 11 passed
    - `osf-core`: 117 passed
    - `osf-gui`: 67 passed
    - `osf-relay`: 19 unit + 13 E2E passed
    - `osf-vlan`: 142 lib + 4 bin + 4 `e2e_security` + 2 `e2e_userspace_transfer` passed
  - Native C++ (`cmake --build build --config Release` + `cl.exe -DOSF_HAS_MBEDTLS=1`):
    - `ipv6_endpoint_test.exe`, `bridge_crypto_test.exe`, `auto_invite_scheduler_test.exe`: all passed.
    - `native/src/osf_wan_bridge.cpp` compiles cleanly with `OSF_HAS_MBEDTLS=1`.
  - `python -m unittest discover -s tools/tests -v`: **7 passed, 0 failed**.
  - `tools/linux/openspacefix-heroic.sh`: `upsert_ini_key` newline/NUL sanitization verified.

---

## 2. Implemented Fixes by Wave

### Wave 1 — Local Privilege, Pipe Squatting, Installer & Wintun (`OSF-01`–`OSF-04`)

| ID | Severity | Files Changed | Fix Summary |
| :--- | :--- | :--- | :--- |
| **OSF-01** | Critical | `crates/osf-vlan/src/ipc.rs` | Kept 5s idle auto-stop (`startup_grace: 15s`, `post_activity_idle: 5s`). Client verifies Named Pipe server owner SID via `GetSecurityInfo(..., SE_KERNEL_OBJECT, OWNER_SECURITY_INFORMATION, ...)` + `ConvertSidToStringSidW` (works unprivileged) and strictly accepts only `S-1-5-18` (SYSTEM) or `S-1-5-32-544` (Administrators) on `\\.\pipe\OpenSpaceFix-VLAN-v1`, failing closed on error or mismatch. |
| **OSF-02** | High | `crates/osf-vlan/Cargo.toml`, `crates/osf-vlan/src/service.rs` | Added `Win32_System_Com`. Replaced `ProgramFiles` env lookup with `SHGetKnownFolderPath(&FOLDERID_ProgramFiles, ...)` + `CoTaskMemFree` (fallback `C:\Program Files`). Applied protected DACL `D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x001200a9;;;BU)` via `SetNamedSecurityInfoW` to `OpenSpaceFix` and `OpenSpaceFix\service`. Removed `PATH` fallback from `locate_osf_vlan_binary()`. |
| **OSF-03** | High | `deploy/install-osf-vlan-service.ps1` | Required `wintun.dll` next to `$BinPath` (reparse-point rejected). Never executes untrusted `$BinPath`; runs `& $DstExe --write-config $DstCfg` inside `$InstallDir` and locks `$DstCfg` with `icacls` (`SYSTEM:F`, `Administrators:F`). Escaped embedded quotes with `\"` for PowerShell 5.1 → `sc.exe binPath=` and checks `sc.exe qc $ServiceName`. |
| **OSF-04** | High | `crates/osf-vlan/src/service.rs`, `crates/osf-vlan/src/device.rs`, `deploy/install-osf-vlan-service.ps1` | Pinned `WINTUN_DLL_SHA256_AMD64` (`e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce`) and `WINTUN_SIGNER_THUMBPRINT` (`DF98E075A012ED8C86FBCF14854B8F9555CB3D45`). Elevated execution prioritizes `service_dir` first, locks `wintun.dll` with `FILE_SHARE_READ` across `build_async()`/`build_sync()`, verifies SHA-256 on the open handle (or strict thumbprint on non-amd64), and fails closed if missing. |

### Wave 2 — Updater Supply Chain, Tar Extraction & Tool Lookup (`OSF-05`, `OSF-06`, `OSF-21`)

| ID | Severity | Files Changed | Fix Summary |
| :--- | :--- | :--- | :--- |
| **OSF-05** | High | `crates/osf-core/src/self_updater.rs`, `.github/workflows/release.yml` | Hardened `extract_tag_from_release_url_for_repo` (strict `https://github.com/<owner>/<repo>/releases/tag/<tag>` check). Validated `repo`, `tag`, and `archive_name` in `download_and_apply_update`. Disabled all 9 `actions/cache` steps on `refs/tags/v*` in `release.yml`. `RELEASE_MANIFEST_PUBKEY_HEX` remains `None` until offline key provisioning (§4). |
| **OSF-06** | Medium | `crates/osf-core/src/self_updater.rs` | `validate_tar_listings` checks both `tar -tzf` (line-exact paths preserving spaces) and `tar -tvzf` (strictly `-` regular files and `d` directories; rejects symlinks, hardlinks, FIFOs, devices). Linux `tar -xzf` passes `--no-same-owner --no-same-permissions`. |
| **OSF-21** | Low | `self_updater.rs`, `wrapper_updater.rs`, `compat_db.rs`, `steam_library.rs`, `service.rs` | Shared `self_updater::new_curl_command()` prepending `-q` (disable `.curlrc`) across all `curl` callers. Non-Windows `resolve_system_tool` checks `/usr/bin`, `/bin`, `/run/current-system/sw/bin` and fails closed. Removed CWD `target/release` probing from `wrapper_updater::any_wrapper_available_for`. |

### Wave 3 — Protocol, Transfer, Bridge Proxy, Patcher/Handler, IPv6 & Native C++ (`OSF-07`–`OSF-14`)

| ID | Severity | Files Changed | Fix Summary |
| :--- | :--- | :--- | :--- |
| **OSF-07** | Medium | `crates/osf-vlan/src/transfer.rs`, `crates/osf-gui/src/app.rs` | Room-bound transfer listeners reject unauthenticated `OSFT v1` offers. `is_allowed_tun_transfer_peer` restricts TUN `TcpListener` accepts strictly to distinct unicast IPv4 hosts in the active `/24` subnet. `resolve_verified_incoming_transfer_sender` requires a verified Ed25519 key matching `snap.approved_peers` + `virtual_ip` (no `peer_ip` fallback). |
| **OSF-08** | Medium | `crates/osf-vlan/src/crypto.rs`, `crates/osf-vlan/src/approval.rs` | Bound 16-byte `host_hello_nonce` into `VlanRoster` & `ApprovalVoucher` (`osf-vlan-roster-v3\0` / `osf-vlan-voucher-v3\0`, strict, no v2 downgrade). Cleared stale `peer_roster_epochs` on `nonce_changed`, verified `roster.host_hello_nonce` matches active peer session nonce, and verified self-signed Ed25519 signature + authority trust in `store_verified_deferred_roster` before storing. |
| **OSF-09** | Medium | `crates/osf-vlan/src/transport.rs`, `crates/osf-vlan/src/engine.rs` | Aligned `MAX_PEERS = 256` with `MAX_TRACKED_PEERS`. Added `reserved_local_ip` (`set_local_ip`) so remote peers cannot claim local VIP. Unapproved peers never occupy `PeerTable` or `ip_to_peer` slots (auto-approval removed from `upsert_candidates`, `replace_candidates`, `confirm_direct`, `needs_direct_refresh`). Authenticated headless `--signal ""` static-PSK admission preserved in `engine.rs`. |
| **OSF-10** | Medium | `crates/osf-vlan/src/bridge_proxy.rs` | Added `pending_to_vlan` partial-write buffer (delaying `sock.close()` until drained). Replaced post-read `try_send` drop with pre-read `tx.try_reserve()` TCP backpressure. Enforced 10s `BRIDGE_TCP_HANDSHAKE_TIMEOUT` on unestablished `SYN_RECV` sockets independent of `last_active` refreshes. `BridgeProxyHandle::drop` sets `stop` before joining. |
| **OSF-11** | Medium | `crates/osf-core/src/handler.rs`, `crates/osf-core/src/patcher.rs`, `tools/linux/openspacefix-heroic.sh` | Added `is_symlink_or_reparse_point` (`FILE_ATTRIBUTE_REPARSE_POINT` on Windows) and enforced `ensure_path_within_root` on `.osf_backup` and all backup/template paths. Stripped `\r`, `\n`, `\0` from `section`, `key`, and `value` in `upsert_ini_key` (Rust + Heroic shell script). |
| **OSF-12** | Medium | `diagnostics.rs`, `ipc.rs`, `osf_udp_endpoint.hpp`, `osf_crypto_primitives.hpp`, `ipv6_endpoint_test.cpp` | Restricted valid P2P IPv6 strictly to `2000::/3` and `fc00::/7`, rejecting NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`), 6to4 (`2002::/16`), Teredo (`2001:0000::/32`), Benchmarking (`2001:0002::/48`), Documentation (`2001:0db8::/32`), and Discard (`0100::/64`). Applied matching filter in `ipc::is_allowed_ipc_remote_ip` (preserving loopback). Normalized `localhost.` and `::ffff:127.x.y.z` in `is_loopback_host_cpp`. |
| **OSF-13** | Medium | `native/src/osf_wan_bridge.cpp` | Added 10s `kTlsHandshakeTimeout` aborting stalled mbedTLS handshakes, 30s `{"type":"ping"}\n` keepalive on TCP/TLS `osf-relay` connections (inside 120s server timeout), and bounds on `p2p_send_queue_` (`4096`) and `mqtt_out_queue_` (`256`). |
| **OSF-14** | Medium | `crates/osf-relay/src/signaling.rs` | Wrapped `_guard` in `Option<OwnedMutexGuard<()>>` and dropped it *before* checking `Arc::strong_count(entry) <= 2` so idle room lock entries are actually evicted. |

### Wave 4 — Defense-in-Depth, Packaging & CI Hygiene (`OSF-15`–`OSF-20`, `OSF-22`, `OSF-23`)

| ID | Severity | Files Changed | Fix Summary |
| :--- | :--- | :--- | :--- |
| **OSF-15** | Low | `crates/osf-gui/src/deeplink.rs`, `crates/osf-gui/src/main.rs` | Registered `"<exe>" --open-uri -- "%1"` and parsed `--open-uri -- <uri>` first. |
| **OSF-16** | Low | `crates/osf-vlan/src/service.rs` | Used `posix_shell_quote` (single-quote escaping) for Linux paths in `standalone_removal_command` and `manual_linux_install_command`. |
| **OSF-17** | Low | `crates/osf-core/src/config.rs` | Applied `restrict_file_to_current_user` (`0o600` on Unix) in `save_to_file` whenever `room_key` or `room_passphrase` is non-empty. |
| **OSF-18** | Low | `native/include/osf_crypto_primitives.hpp` | Used `volatile uint8_t d = 0;` in `osf_crypto::ct_eq`. |
| **OSF-19** | Low | `crates/osf-vlan/src/crypto.rs` | Performed `% (REPLAY_WINDOW_WORDS as u64)` in 64-bit arithmetic before casting to `usize` in `ReplayWindow`. |
| **OSF-20** | Low | `crates/osf-vlan/src/engine.rs` | Truncated inbound IPv4 buffers to header `total_len` before forwarding to `write_backend_packet`. |
| **OSF-22** | Low | `userspace_net.rs`, `.github/workflows/ci.yml`, `deploy/arch/PKGBUILD`, `deploy/Dockerfile.relay` | Fixed `candidate == EPHEMERAL_PORT_END` in `userspace_net.rs:631`. Added `pull_request` trigger, `cargo clippy`, and C++ unit tests to `ci.yml`. Fixed `PKGBUILD` extract dir (`OpenSpaceFix-$pkgver`) and aligned `osf-vlan` path to `/usr/local/bin/osf-vlan`. Added `--locked` to `Dockerfile.relay`. |
| **OSF-23** | Info | `site/index.html` | Added strict `<meta http-equiv="Content-Security-Policy">` header. |

---

## 3. Breaking Wire-Protocol Changes to Remember

When retesting across **Windows**, **Linux x86_64**, and **ARM64**, **all peers in a room must be rebuilt from the same commit**:

1. **`VlanRoster` & `ApprovalVoucher` v2 → v3 (`OSF-08`):** Both structs now require `host_hello_nonce` (16-byte hex). Older clients/daemons will have their rosters rejected.
2. **Mandatory `OSFT v2` on room-bound file transfers (`OSF-07`):** Unauthenticated `OSFT v1` offers are dropped on room listeners; `osf-gui` requires a verified Ed25519 key matching `approved_peers` + `virtual_ip`.
3. **`OSF_VLAN_SERVICE_FINGERPRINT` bumped:** Existing installed `OpenSpaceFixVlan` Windows services and Linux `/usr/local/lib/openspacefix/osf-vlan` helpers will show `ServiceOutdated` until updated.

---

## 4. Open / Remaining Manual Items

1. **Rebuild & reinstall live binaries:**
   - **Windows:** `cargo build --release`, then update the installed `OpenSpaceFixVlan` service (`CONFIG -> [UPDATE SERVICE...]` in `openspacefix-gui` or elevated `osf-vlan.exe --install-service`).
   - **Wrappers (`gbe_fork`):** Rebuild `steam_api64.dll`, `steam_api.dll`, and `libsteam_api.so` so `osf_wan_bridge.cpp` / `osf_udp_endpoint.hpp` / `osf_crypto_primitives.hpp` changes take effect in real games.
2. **Offline release signing (`OSF-05`):** Provision an offline Ed25519 keypair, set `RELEASE_MANIFEST_PUBKEY_HEX = Some("<64-hex>")` in `crates/osf-core/src/self_updater.rs`, and sign `SHA256SUMS.txt.sig` / `wrappers.sha256.sig` during releases.
3. **Optional dependency hygiene (`OSF-22`):** Replace deprecated `rustls-pemfile` in `osf-relay` with `rustls_pki_types::pem::PemObject` (`RUSTSEC-2025-0134`).
4. **Commit hygiene:** The working tree contains both pre-existing edits and Waves 1–4 security fixes; review `git diff` and commit before running cross-device CI/test pulls.

---

## 5. Cross-Device Retest Plan (Linux x86_64 & ARM64)

### A. Build & Automated Checks (Run on Both Linux x86_64 and ARM64)

```bash
cargo clippy --workspace --all-targets
cargo test --workspace -- --test-threads=4
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release
./build/native/ipv6_endpoint_test
./build/native/bridge_crypto_test
./build/native/auto_invite_scheduler_test
python3 -m unittest discover -s tools/tests -v
```

*(On a headless ARM64 device without GTK/Wayland, run `cargo test -p osf-core -p osf-relay -p osf-vlan -p osf-cli -- --test-threads=4`.)*

### B. `osf-wan` / `osf-vlan` Live Retest Checklist

- **Room join & `VlanRoster` v3 (`OSF-08`):**
  - Host + peer join the same room over `osf-relay` (and separately over MQTT).
  - Verify manual approve, revoke, reconnect with a new `peer_id`, and host restart with a static `peer_id` (revoked peer must stay revoked).
- **Room file/folder transfer (`OSF-07`):**
  - Verify an approved peer can send a file and folder over both TUN mode and TUN-less userspace mode.
  - Verify a mismatched/unauthenticated offer is rejected cleanly with no friend name/fingerprint spoofing in the GUI.
- **Host-to-LAN Bridge Proxy (`OSF-10`):**
  - Stream >1 MiB bidirectionally over a mapped TCP bridge port and verify SHA-256 matches end-to-end (no truncation).
  - Confirm idle/incomplete connections time out cleanly.
- **Linux-specific security paths (`OSF-06`, `OSF-16`, `OSF-17`, `OSF-21`):**
  - Confirm `openspacefix.ini` saved with `RoomPassphrase` or `RoomKey` has mode `0600` (`stat -c '%a' openspacefix.ini`).
  - Confirm `openspacefix-heroic.sh` strips `\r`/`\n` in `upsert_ini_key` and preserves normal values.
  - Confirm `osf-vlan` helper install/remove snippets single-quote paths safely and `setcap` helper works from `/usr/local/lib/openspacefix/osf-vlan`.
- **Native C++ `WanBridge` (`OSF-12`, `OSF-13`, `OSF-18`):**
  - Leave a lobby idle >150s against `osf-relay` (TCP/TLS) and confirm the 30s `{"type":"ping"}` keeps the session connected (previously dropped at 120s).
  - Test against a non-responding TLS port/mock server and confirm handshake aborts after ~10s and reconnects cleanly instead of hanging.
  - Confirm dual-stack IPv6 direct P2P still connects when global/ULA IPv6 is available, while NAT64/6to4/Teredo addresses are ignored.

### C. Defensive QA & Regression Testing (How to Test Defenses Safely)

When asking an AI assistant to help verify your own software against potential regressions or bypasses, **frame requests around defensive verification** (unit/negative tests, fuzzing harnesses, invariant assertions, and code review) rather than weaponized exploit scripts:

- **Good prompts for future chats:**
  - *"Write a negative unit test proving that [function X] rejects [malformed/stale/untrusted input Y]."*
  - *"Write a `cargo fuzz` / property test target for `parse_ipv4`, `validate_tar_listings`, or `extract_tag_from_release_url_for_repo`."*
  - *"Review `crates/osf-vlan/src/approval.rs` for any remaining state-machine edge cases around co-host failover or revocation."*
  - *"Run a local mock TLS server that accepts TCP and sends no bytes to verify `WanBridge`'s 10s handshake timeout."*
- **What AI assistants will decline:** crafting weaponized payloads, bypassing access controls/auth against real systems, or writing reusable exploitation tooling.

# Patching, Smart Unpatch & Health Detection (`osf-core` / `osf-gui` / `osf-cli`)

OpenSpaceFix tracks every patched game directory using a SHA-256 manifest under `.osf_backup/.osf_patch_manifest.json` so external changes (Steam game updates, **Verify integrity of game files**, **Windows/Proton ↔ Native Linux** depot switches, or deleted backups) never cause data loss or leave games silently broken.

---

## Patch Manifest (`.osf_backup/.osf_patch_manifest.json`)

Created by `apply_patch()` (`crates/osf-core/src/patcher.rs`):

| Field | Purpose |
|---|---|
| `schema_version` | Manifest schema version (currently `1`). |
| `libraries[]` | Per-library records: `rel_path`, `platform` (`windows_x64`, `windows_x86`, `linux`, `unknown`), `original_sha256` / `original_size`, and `wrapper_sha256` / `wrapper_size`. |
| `config_paths[]` | Normalized relative paths to written `openspacefix.ini` files. |
| `wrote_steam_appid_txt` | `true` only when OpenSpaceFix created `steam_appid.txt` (prevents deleting a game-shipped file on unpatch). |
| `eos_only` | Marks `EOSSDK`-only wrapper patches. |

Handler-only patches (`apply_handler_only_patch()`) continue to use `.osf_backup/.osf_handler_manifest.json` with no DLL backup records and are treated as healthy `Patched` when `openspacefix.ini` is present.

---

## Patch Health States (`inspect_patch_health`)

`inspect_patch_health_with_libs()` classifies each game directory into:

- **`PatchState::Vanilla`** — No `.osf_backup/` and no `openspacefix.ini`. Clean vanilla scans perform **zero file hashing**.
- **`PatchState::Patched`** — Backup/handler manifest intact, live libraries match the recorded wrapper SHA-256 (or legacy marker), and `openspacefix.ini` is present.
- **`PatchState::PartialOrBroken`** — One or more `PatchIssueKind` conditions detected:
  - **`WrapperReplacedExternally { matches_original_backup: false }`** — Steam updated/replaced the library externally; the backup is stale.
  - **`WrapperReplacedExternally { matches_original_backup: true }`** — Steam *Verify integrity of game files* restored the exact original bytes.
  - **`PlatformSwitched`** — Backed-up library is missing and the game folder now contains the opposite OS platform (`Windows ↔ Linux`).
  - **`TargetLibraryMissing`** — Backed-up library no longer exists on disk.
  - **`ConfigMissing`** — `openspacefix.ini` is missing while `.osf_backup/` remains.
  - **`OrphanedConfigWithoutBackup { live_wrapper_detected }`** — Leftover `openspacefix.ini` with no `.osf_backup/`; flags whether a live OpenSpaceFix/GBE binary marker is still present.
  - **`EmptyOrCorruptBackup`** — `.osf_backup/` is empty, corrupt, or unsafe (e.g. symlink/reparse point).

### Legacy Pre-Manifest Backups (≤ v0.9.0)
When `.osf_backup/` exists without `.osf_patch_manifest.json`:
1. Missing live target → `PlatformSwitched` or `TargetLibraryMissing` (never restored into deleted/wrong-platform directories).
2. Live SHA-256 == backup SHA-256 → `WrapperReplacedExternally` (`matches_original_backup: true`).
3. Live binary contains OpenSpaceFix/GBE markers (`openspacefix.ini` or `steam_settings`, scanned in streaming 64 KiB overlapped chunks) → healthy wrapper (safe to restore on unpatch).
4. Otherwise → `WrapperReplacedExternally` (`matches_original_backup: false`, preserved on unpatch).

---

## Smart Unpatch (`remove_patch_smart`)

`remove_patch_smart()` (with `remove_patch()` kept as a backward-compatible wrapper):

1. **Restores** a backed-up library **only** when the live file exists and matches the installed wrapper (manifest SHA-256 match, or legacy OSF/GBE marker).
2. **Never overwrites** a newer/externally replaced binary (`SkippedRestoreReason::ReplacedByNewerBinary`).
3. **Skips** files that already match the backup (`SkippedRestoreReason::AlreadyMatchesOriginal`).
4. **Never recreates** deleted directories or copies old-platform libraries into a switched depot (`SkippedRestoreReason::TargetMissingOrPlatformSwitched`).
5. **Cleans up** `openspacefix.ini` (manifest paths, backed-up/live library dirs, and game root), `steam_settings/steam_interfaces.txt`, default-only `steam_settings/configs.main.ini`, empty `steam_settings/` dirs, handler manifests, `.osf_backup/`, and `steam_appid.txt` (only when `wrote_steam_appid_txt == true`).
6. **Handles orphaned configs** (`.osf_backup/` already missing) by removing leftover `openspacefix.ini` / `steam_settings` artifacts without touching game DLLs, reporting any live wrapper in `live_wrapper_without_backup`.

---

## Safe Re-Patch (`apply_patch`)

When patching or re-patching a game:

- **Missing backup guard:** If a live library already contains OSF/GBE markers and has no backup in `.osf_backup/`, `apply_patch()` fails closed with `PatchError::WrapperAlreadyInstalledWithoutBackup` so `.osf_backup/` is never poisoned with our own wrapper. Run Steam *Verify integrity of game files* first.
- **Backup refresh after Steam update:** If a backup exists and the live library no longer matches our installed wrapper, `apply_patch()` refreshes the backup from the new official library and regenerates `steam_settings/steam_interfaces.txt`.
- **Cross-platform backup pruning:** Stale backups whose live destination no longer exists (e.g., Windows `steam_api64.dll` after switching to Native Linux `libsteam_api.so`) are removed along with empty backup subdirectories and stale `openspacefix.ini` files.

---

## GUI & CLI Surfaces

- **GUI (`crates/osf-gui`):**
  - Games list displays a red **`PARTIAL`** pill (`PATCH ISSUE` in inspector) and an **`ISSUES (N)`** filter (highlighted in red when `N > 0`).
  - Selecting a game refreshes `patch_health` via `WorkerEvent::InspectorReady` and syncs `game.patch_state` immediately without requiring a full rescan.
  - Inspector shows a **`PATCH ISSUE DETECTED`** card explaining each issue and switches action labels to **`[RE-PATCH]`** and **`[CLEAN UP]`**.
  - `[REVERT ALL (N)]` includes both healthy and partial/broken games, tagging broken entries `[PARTIAL — CLEAN UP ONLY]` and never overwriting newer Steam-updated DLLs.
- **CLI (`crates/osf-cli`):**
  - `openspacefix scan-steam` / `scan-games` print `partial` for `PatchState::PartialOrBroken`.
  - `openspacefix unpatch <game_dir>` reports `Restored:`, `Kept (newer / updated by Steam):`, `Kept (already original):`, `Skipped (missing / platform changed):`, `Cleaned:`, and any missing-backup warning on `stderr`.

---

## Regression Tests

- `crates/osf-core/src/patcher.rs`:
  - `manifest_tracks_healthy_patch_and_smart_unpatch_preserves_steam_updated_dll`
  - `steam_verify_exact_original_skips_restore_and_repatch_refreshes_backup`
  - `platform_switch_windows_to_linux_and_back_never_restores_wrong_platform`
  - `legacy_pre_manifest_backup_uses_osf_gbe_marker_safely`
  - `orphaned_config_and_missing_backup_with_live_wrapper_are_handled_safely`
  - `handler_only_patch_reports_patched_and_game_shipped_steam_appid_is_preserved`
- `crates/osf-gui/src/app.rs`:
  - `games_status_classification_and_filters`
  - `inspector_ready_syncs_patch_state_and_smart_unpatch_preserves_updated_dll`
  - `unpatch_all_patched_cleans_partial_games_without_overwriting_newer_dlls`

#!/usr/bin/env bash
# Wrapper script for Heroic Games Launcher / Lutris / UMU / Steam on Linux.
# Ensures Wine/Proton loads OpenSpaceFix + handler DLL overrides, refreshes
# dynamic VLAN IP handler config tweaks, appends substituted launch.args,
# and manages handler companion_processes around the game process.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

osf_merge_single_override() {
    local entry="$1"
    local dll="${entry%%=*}"
    dll="${dll,,}"
    local cur="${WINEDLLOVERRIDES:-}"
    local IFS=';'
    local part
    for part in $cur; do
        part="${part#"${part%%[![:space:]]*}"}"
        part="${part%"${part##*[![:space:]]}"}"
        [[ -z "$part" ]] && continue
        local lhs="${part%%=*}"
        lhs="${lhs,,}"
        local IFS_COMMA=','
        local old_ifs="$IFS"
        IFS=','
        local item
        for item in $lhs; do
            if [[ "$item" == "$dll" ]]; then
                IFS="$old_ifs"
                return 0
            fi
        done
        IFS="$old_ifs"
    done
    if [[ -n "$cur" ]]; then
        export WINEDLLOVERRIDES="${cur};${entry}"
    else
        export WINEDLLOVERRIDES="${entry}"
    fi
}

osf_ensure_base_overrides() {
    # Normalize any leading/trailing semicolons first
    local raw="${WINEDLLOVERRIDES:-}"
    raw="${raw#;}"
    raw="${raw%;}"
    export WINEDLLOVERRIDES="$raw"
    osf_merge_single_override "steam_api64=n,b"
    osf_merge_single_override "steam_api=n,b"
}

osf_find_game_dir_upwards() {
    local dir="$1"
    local depth=0
    while [[ -n "$dir" && "$depth" -lt 5 ]]; do
        if [[ -f "${dir}/.osf_backup/.osf_handler_manifest.json" || -f "${dir}/openspacefix.ini" ]]; then
            printf '%s\n' "$dir"
            return 0
        fi
        local parent
        parent="$(dirname "$dir")"
        [[ "$parent" == "$dir" ]] && break
        dir="$parent"
        depth=$((depth + 1))
    done
    return 1
}

osf_resolve_game_dir() {
    if [[ -n "${OSF_GAME_DIR:-}" && -d "${OSF_GAME_DIR}" ]]; then
        (cd "${OSF_GAME_DIR}" && pwd)
        return 0
    fi

    local arg found
    for arg in "$@"; do
        if [[ -f "$arg" ]]; then
            local d
            d="$(cd "$(dirname "$arg")" && pwd)"
            if found="$(osf_find_game_dir_upwards "$d")"; then
                printf '%s\n' "$found"
                return 0
            fi
        fi
    done

    if found="$(osf_find_game_dir_upwards "$PWD")"; then
        printf '%s\n' "$found"
        return 0
    fi

    for arg in "$@"; do
        local lower="${arg,,}"
        if [[ "$lower" == *.exe && -f "$arg" ]]; then
            (cd "$(dirname "$arg")" && pwd)
            return 0
        fi
    done

    if [[ $# -gt 0 ]]; then
        if [[ -d "$1" ]]; then
            (cd "$1" && pwd)
            return 0
        elif [[ -d "$(dirname "$1")" ]]; then
            (cd "$(dirname "$1")" && pwd)
            return 0
        fi
    fi

    return 1
}

osf_find_vlan_state_file() {
    local candidates=()
    if [[ -n "${OSF_VLAN_STATE_FILE:-}" ]]; then
        candidates+=("${OSF_VLAN_STATE_FILE}")
    fi
    candidates+=("${SCRIPT_DIR}/active_vlan.json")
    if [[ -n "${XDG_CONFIG_HOME:-}" ]]; then
        candidates+=("${XDG_CONFIG_HOME}/OpenSpaceFix/active_vlan.json")
    fi
    if [[ -n "${HOME:-}" ]]; then
        candidates+=(
            "${HOME}/.config/OpenSpaceFix/active_vlan.json"
            "${HOME}/.var/app/com.heroicgameslauncher.hgl/config/heroic/openspacefix/active_vlan.json"
        )
    fi
    local c
    for c in "${candidates[@]}"; do
        if [[ -n "$c" && -f "$c" ]]; then
            printf '%s\n' "$c"
            return 0
        fi
    done
    return 1
}

OSF_WINE_RUNNER_CMD=()
osf_detect_wine_runner() {
    OSF_WINE_RUNNER_CMD=()
    if [[ -n "${OSF_WINE_RUNNER:-}" ]]; then
        OSF_WINE_RUNNER_CMD=("${OSF_WINE_RUNNER}")
        return 0
    fi

    local args=("$@")
    local n=${#args[@]}
    local i=0
    local slr_prefix=()
    local in_gamescope=0

    while [[ $i -lt $n ]]; do
        local a="${args[$i]}"
        local lower="${a,,}"
        local base="${a##*/}"
        local base_lower="${base,,}"

        # Stop inspecting once we reach the game executable itself
        if [[ "$lower" == *.exe ]]; then
            break
        fi

        if [[ $in_gamescope -eq 1 ]]; then
            if [[ "$a" == "--" ]]; then
                in_gamescope=0
            fi
            i=$((i + 1))
            continue
        fi

        case "$base_lower" in
            gamescope)
                in_gamescope=1
                i=$((i + 1))
                continue
                ;;
            gamemoderun|mangohud|obs-gamecapture|prime-run)
                i=$((i + 1))
                continue
                ;;
            python|python3|python3.*)
                if [[ $((i + 1)) -lt $n ]]; then
                    local next="${args[$((i + 1))]}"
                    local next_base="${next##*/}"
                    local next_lower="${next_base,,}"
                    if [[ "$next_lower" == "umu_run.py" || "$next_lower" == "umu_run" || "$next_lower" == "umu-run" ]]; then
                        OSF_WINE_RUNNER_CMD=("$a" "$next")
                        return 0
                    elif [[ "$next_lower" == "proton" ]]; then
                        if [[ ${#slr_prefix[@]} -gt 0 ]]; then
                            OSF_WINE_RUNNER_CMD=("${slr_prefix[@]}" "$a" "$next" "run")
                        else
                            OSF_WINE_RUNNER_CMD=("$a" "$next" "run")
                        fi
                        return 0
                    fi
                fi
                ;;
            _v2-entry-point)
                slr_prefix=("$a")
                i=$((i + 1))
                while [[ $i -lt $n ]]; do
                    local sa="${args[$i]}"
                    local sbase="${sa##*/}"
                    if [[ "$sa" == "--" ]]; then
                        slr_prefix+=("--")
                        i=$((i + 1))
                        break
                    elif [[ "${sbase,,}" == "proton" ]]; then
                        break
                    elif [[ "$sa" == --verb=* ]]; then
                        slr_prefix+=("--verb=run")
                    else
                        slr_prefix+=("$sa")
                    fi
                    i=$((i + 1))
                done
                continue
                ;;
            proton)
                if [[ ${#slr_prefix[@]} -gt 0 ]]; then
                    OSF_WINE_RUNNER_CMD=("${slr_prefix[@]}" "$a" "run")
                else
                    OSF_WINE_RUNNER_CMD=("$a" "run")
                fi
                return 0
                ;;
            umu-run|umu_run|umu_run.py)
                OSF_WINE_RUNNER_CMD=("$a")
                return 0
                ;;
            wine|wine64)
                OSF_WINE_RUNNER_CMD=("$a")
                return 0
                ;;
        esac
        i=$((i + 1))
    done

    if [[ -n "${WINE:-}" && -x "${WINE}" ]]; then
        OSF_WINE_RUNNER_CMD=("${WINE}")
        return 0
    fi
    if [[ -n "${PROTONPATH:-}" ]]; then
        if [[ -x "${PROTONPATH}/proton" ]]; then
            OSF_WINE_RUNNER_CMD=("${PROTONPATH}/proton" "run")
            return 0
        elif [[ -x "${PROTONPATH}/files/bin/wine" ]]; then
            OSF_WINE_RUNNER_CMD=("${PROTONPATH}/files/bin/wine")
            return 0
        elif [[ -x "${PROTONPATH}/dist/bin/wine" ]]; then
            OSF_WINE_RUNNER_CMD=("${PROTONPATH}/dist/bin/wine")
            return 0
        fi
    fi
    if [[ -n "${STEAM_COMPAT_TOOL_PATHS:-}" ]]; then
        local first_tool="${STEAM_COMPAT_TOOL_PATHS%%:*}"
        if [[ -n "$first_tool" && -x "${first_tool}/proton" ]]; then
            OSF_WINE_RUNNER_CMD=("${first_tool}/proton" "run")
            return 0
        fi
    fi
    if [[ -n "${PROTONPATH:-}" ]] && command -v umu-run >/dev/null 2>&1; then
        OSF_WINE_RUNNER_CMD=("$(command -v umu-run)")
        return 0
    fi
    if command -v wine64 >/dev/null 2>&1; then
        OSF_WINE_RUNNER_CMD=("$(command -v wine64)")
        return 0
    fi
    if command -v wine >/dev/null 2>&1; then
        OSF_WINE_RUNNER_CMD=("$(command -v wine)")
        return 0
    fi
    return 1
}

osf_ensure_base_overrides

GAME_DIR=""
if GAME_DIR="$(osf_resolve_game_dir "$@")"; then
    if [[ -f "${GAME_DIR}/openspacefix.ini" && -z "${OSF_CONFIG:-}" ]]; then
        export OSF_CONFIG="${GAME_DIR}/openspacefix.ini"
    fi
fi

VLAN_STATE_FILE=""
if VLAN_STATE_FILE="$(osf_find_vlan_state_file)"; then
    :
else
    VLAN_STATE_FILE=""
fi

OSF_LOG_DIR=""
OSF_LOG_FILE=""
if [[ -n "$GAME_DIR" ]]; then
    if [[ ! -L "${GAME_DIR}/.osf_backup" ]] && { [[ -d "${GAME_DIR}/.osf_backup" ]] || mkdir -p "${GAME_DIR}/.osf_backup" 2>/dev/null; }; then
        OSF_LOG_DIR="${GAME_DIR}/.osf_backup"
        OSF_LOG_FILE="${OSF_LOG_DIR}/openspacefix-heroic.log"
        if [[ -L "$OSF_LOG_FILE" ]]; then
            OSF_LOG_FILE=""
        else
            : > "$OSF_LOG_FILE" 2>/dev/null || OSF_LOG_FILE=""
        fi
    fi
fi

osf_log() {
    local msg="$1"
    printf '[OpenSpaceFix] %s\n' "$msg" >&2
    if [[ -n "$OSF_LOG_FILE" ]]; then
        printf '[OpenSpaceFix] %s\n' "$msg" >> "$OSF_LOG_FILE" 2>/dev/null || true
    fi
}

osf_log "game_dir=${GAME_DIR:-<none>} vlan_state=${VLAN_STATE_FILE:-<none>}"

OSF_LAUNCH_ARGS=()
OSF_VLAN_REQUIRED_MISSING=0
OSF_COMP_COUNT=0
OSF_COMP_EXE=()
OSF_COMP_WD=()
OSF_COMP_KILL=()
OSF_COMP_DELAY=()
OSF_COMP_ARGC=()
OSF_COMP_ARG_START=()
OSF_COMP_ARGS_FLAT=()

MANIFEST_FILE=""
if [[ -n "$GAME_DIR" && ! -L "${GAME_DIR}/.osf_backup" && -f "${GAME_DIR}/.osf_backup/.osf_handler_manifest.json" && ! -L "${GAME_DIR}/.osf_backup/.osf_handler_manifest.json" ]]; then
    MANIFEST_FILE="${GAME_DIR}/.osf_backup/.osf_handler_manifest.json"
fi

if [[ -n "$MANIFEST_FILE" ]]; then
    if command -v python3 >/dev/null 2>&1; then
        while IFS= read -r -d '' rec_kind; do
            case "$rec_kind" in
                INFO)
                    IFS= read -r -d '' info_msg || break
                    osf_log "$info_msg"
                    ;;
                VLAN_REQUIRED_MISSING)
                    OSF_VLAN_REQUIRED_MISSING=1
                    ;;
                DLL_OVERRIDE)
                    IFS= read -r -d '' ov_entry || break
                    osf_merge_single_override "$ov_entry"
                    ;;
                LAUNCH_ARG)
                    IFS= read -r -d '' l_arg || break
                    OSF_LAUNCH_ARGS+=("$l_arg")
                    ;;
                COMPANION)
                    IFS= read -r -d '' c_exe || break
                    IFS= read -r -d '' c_wd || break
                    IFS= read -r -d '' c_kill || break
                    IFS= read -r -d '' c_delay || break
                    IFS= read -r -d '' c_argc || break
                    local_start=${#OSF_COMP_ARGS_FLAT[@]}
                    local_idx=0
                    while [[ $local_idx -lt $c_argc ]]; do
                        IFS= read -r -d '' c_arg || break
                        OSF_COMP_ARGS_FLAT+=("$c_arg")
                        local_idx=$((local_idx + 1))
                    done
                    OSF_COMP_EXE+=("$c_exe")
                    OSF_COMP_WD+=("$c_wd")
                    OSF_COMP_KILL+=("$c_kill")
                    OSF_COMP_DELAY+=("$c_delay")
                    OSF_COMP_ARGC+=("$c_argc")
                    OSF_COMP_ARG_START+=("$local_start")
                    OSF_COMP_COUNT=$((OSF_COMP_COUNT + 1))
                    ;;
                WARN)
                    IFS= read -r -d '' w_msg || break
                    osf_log "warning: $w_msg"
                    ;;
            esac
        done < <(python3 - "$GAME_DIR" "$VLAN_STATE_FILE" <<'PY'
import json
import os
import sys

game_dir = sys.argv[1]
vlan_state_path = sys.argv[2]

TOKEN_LOCAL = "{{LOCAL_VLAN_IP}}"
TOKEN_HOST = "{{HOST_VLAN_IP}}"
TOKEN_PLAYER_NAME = "{{PLAYER_NAME}}"
PROTECTED_FILENAMES = {
    "steam_api64.dll",
    "steam_api.dll",
    "libsteam_api.so",
    "openspacefix.ini",
}
MAX_COMPANION_DELAY_MS = 15000

def emit(*fields):
    out = sys.stdout.buffer
    encoded = []
    for f in fields:
        s = str(f)
        if "\x00" in s:
            raise ValueError("NUL byte not allowed in IPC record")
        encoded.append(s.encode("utf-8"))
    for data in encoded:
        out.write(data)
        out.write(b"\x00")

def validate_relative_path(raw):
    trimmed = raw.strip()
    if not trimmed or "\x00" in trimmed:
        raise ValueError(f"empty or NUL path: {raw!r}")
    if trimmed.startswith("/") or trimmed.startswith("\\"):
        raise ValueError(f"absolute path not allowed: {raw!r}")
    if len(trimmed) >= 2 and trimmed[0].isalpha() and trimmed[1] == ":":
        raise ValueError(f"drive path not allowed: {raw!r}")
    segs = [s for s in trimmed.replace("\\", "/").split("/") if s and s != "."]
    if not segs or any(s == ".." for s in segs):
        raise ValueError(f"traversal not allowed: {raw!r}")
    return segs

def ensure_not_protected(segs):
    if segs[0].lower() == ".osf_backup":
        raise ValueError("cannot target .osf_backup")
    if segs[-1].lower() in PROTECTED_FILENAMES:
        raise ValueError(f"cannot target protected file {segs[-1]}")

def ensure_within_root(root_dir, segs):
    canon_root = os.path.realpath(root_dir)
    cur = root_dir
    deepest = root_dir
    for seg in segs:
        cur = os.path.join(cur, seg)
        if os.path.lexists(cur):
            if os.path.islink(cur):
                raise ValueError(f"symlink not allowed: {cur}")
            deepest = cur
    canon_deep = os.path.realpath(deepest)
    if canon_deep != canon_root and not canon_deep.startswith(canon_root + os.sep):
        raise ValueError(f"path escapes game_dir: {cur}")
    return cur

def resolve_safe_dest(root_dir, raw):
    segs = validate_relative_path(raw)
    ensure_not_protected(segs)
    full = ensure_within_root(root_dir, segs)
    return os.path.join(*segs), full

def resolve_safe_dest_dir(root_dir, raw):
    trimmed = raw.strip()
    if trimmed in (".", "./", ".\\"):
        return root_dir
    segs = validate_relative_path(raw)
    ensure_not_protected(segs)
    return ensure_within_root(root_dir, segs)

def normalize_wine_override(raw):
    trimmed = raw.strip()
    if not trimmed or "\x00" in trimmed or any(c.isspace() for c in trimmed):
        return None
    if any(c in trimmed for c in (";", '"', "'", "$", "`", "\\", "/")):
        return None
    if "=" in trimmed:
        raw_dll, raw_mode = trimmed.split("=", 1)
        raw_dll = raw_dll.strip()
        raw_mode = raw_mode.strip().lower()
    else:
        raw_dll = trimmed
        raw_mode = None
    if raw_dll.lower().endswith(".dll"):
        raw_dll = raw_dll[:-4]
    dll = raw_dll.lower()
    if not dll or dll.startswith(".") or dll.endswith("."):
        return None
    if not all(c.isalnum() or c in ("_", "-", ".") for c in dll):
        return None
    if raw_mode is None:
        mode = "n,b"
    elif raw_mode == "":
        mode = ""
    else:
        toks = raw_mode.split(",")
        if not all(t in ("n", "b", "native", "builtin") for t in toks):
            return None
        mode = ",".join(toks)
    return f"{dll}={mode}"

def resolve_player_name(gdir):
    env_name = os.environ.get("OSF_PLAYER_NAME", "").strip()
    if env_name:
        return env_name
    ini_candidates = []
    if os.environ.get("OSF_CONFIG", "").strip():
        ini_candidates.append(os.environ["OSF_CONFIG"].strip())
    ini_candidates.append(os.path.join(gdir, "openspacefix.ini"))
    for p in ini_candidates:
        if os.path.isfile(p):
            try:
                with open(p, "r", encoding="utf-8", errors="ignore") as fh:
                    for line in fh:
                        s = line.strip()
                        if s.lower().startswith("playername="):
                            val = s.split("=", 1)[1].strip()
                            if val:
                                return val
            except Exception:
                pass
    profile_candidates = []
    if os.environ.get("XDG_CONFIG_HOME", "").strip():
        profile_candidates.append(os.path.join(os.environ["XDG_CONFIG_HOME"].strip(), "OpenSpaceFix", "profile.json"))
    home = os.environ.get("HOME", "").strip()
    if home:
        profile_candidates.append(os.path.join(home, ".config", "OpenSpaceFix", "profile.json"))
    for p in profile_candidates:
        if os.path.isfile(p):
            try:
                with open(p, "r", encoding="utf-8") as fh:
                    prof = json.load(fh)
                val = str(prof.get("player_name") or "").strip()
                if val:
                    return val
            except Exception:
                pass
    return ""

def sub_tokens(text, local_ip, host_ip, player_name=""):
    out = text
    if local_ip:
        out = out.replace(TOKEN_LOCAL, local_ip)
    if host_ip:
        out = out.replace(TOKEN_HOST, host_ip)
    if player_name:
        out = out.replace(TOKEN_PLAYER_NAME, player_name)
    return out

def sub_json(val, local_ip, host_ip, player_name=""):
    if isinstance(val, str):
        return sub_tokens(val, local_ip, host_ip, player_name)
    if isinstance(val, list):
        return [sub_json(v, local_ip, host_ip, player_name) for v in val]
    if isinstance(val, dict):
        return {k: sub_json(v, local_ip, host_ip, player_name) for k, v in val.items()}
    return val

def _clean_ini_inline(val):
    if not isinstance(val, str):
        return ""
    return val.replace("\r", "").replace("\n", "").replace("\x00", "")

def upsert_ini_key(raw, section, key, value):
    clean_sec = _clean_ini_inline(section).strip() if isinstance(section, str) else ""
    target_sec = clean_sec.lower() if clean_sec else None
    key = _clean_ini_inline(str(key)).strip()
    value = _clean_ini_inline(str(value))
    lines = raw.splitlines()
    current_sec = None
    found_sec_end = None
    for idx, line in enumerate(lines):
        trimmed = line.strip()
        if trimmed.startswith("[") and trimmed.endswith("]"):
            if current_sec == target_sec and target_sec is not None:
                found_sec_end = idx
            current_sec = trimmed[1:-1].strip().lower()
            continue
        if current_sec == target_sec and "=" in trimmed:
            k, _ = trimmed.split("=", 1)
            if k.strip().lower() == key.lower():
                lines[idx] = f"{key}={value}"
                return "\n".join(lines) + "\n"
    if clean_sec:
        sec_name = clean_sec
        if current_sec == target_sec:
            lines.append(f"{key}={value}")
        elif found_sec_end is not None:
            lines.insert(found_sec_end, f"{key}={value}")
        else:
            if lines and lines[-1] != "":
                lines.append("")
            lines.append(f"[{sec_name}]")
            lines.append(f"{key}={value}")
    else:
        lines.insert(0, f"{key}={value}")
    return "\n".join(lines) + "\n"

def set_json_path(root, pointer, value):
    if pointer.startswith("/"):
        segs = [s.replace("~1", "/").replace("~0", "~") for s in pointer[1:].split("/")]
    else:
        segs = pointer.split(".")
    if not segs or any(s == "" for s in segs):
        raise ValueError(f"invalid json_pointer: {pointer}")
    cur = root
    for seg in segs[:-1]:
        nxt = cur.get(seg)
        if not isinstance(nxt, dict):
            nxt = {}
            cur[seg] = nxt
        cur = nxt
    cur[segs[-1]] = value

def apply_tweak(tw, target_file, local_ip, host_ip, player_name=""):
    fmt = (tw.get("format") or "").lower()
    if fmt == "ini":
        key = (tw.get("key") or "").strip()
        if not key:
            return
        raw_val = tw.get("value")
        if isinstance(raw_val, bool):
            val_str = "true" if raw_val else "false"
        elif raw_val is None:
            return
        else:
            val_str = str(raw_val)
        val_str = sub_tokens(val_str, local_ip, host_ip, player_name)
        existing = ""
        if os.path.isfile(target_file):
            with open(target_file, "r", encoding="utf-8", errors="replace") as fh:
                existing = fh.read()
        updated = upsert_ini_key(existing, tw.get("section"), key, val_str)
        with open(target_file, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(updated)
    elif fmt == "json":
        ptr = (tw.get("json_pointer") or "").strip()
        if not ptr or "value" not in tw:
            return
        val = sub_json(tw["value"], local_ip, host_ip, player_name)
        root = {}
        if os.path.isfile(target_file):
            with open(target_file, "r", encoding="utf-8") as fh:
                raw_txt = fh.read()
            if raw_txt.strip():
                root = json.loads(raw_txt)
                if not isinstance(root, dict):
                    root = {}
        set_json_path(root, ptr, val)
        with open(target_file, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(json.dumps(root, indent=2) + "\n")
    elif fmt == "text":
        content = ""
        if os.path.isfile(target_file):
            with open(target_file, "r", encoding="utf-8", errors="replace") as fh:
                content = fh.read()
        rep = tw.get("replace")
        if rep is not None:
            with_str = sub_tokens(tw.get("with") or "", local_ip, host_ip, player_name)
            content = content.replace(rep, with_str)
        append_raw = tw.get("append_line")
        if append_raw is not None:
            line = sub_tokens(append_raw, local_ip, host_ip, player_name)
            if line not in content.splitlines():
                if content and not content.endswith("\n"):
                    content += "\n"
                content += line + "\n"
        with open(target_file, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(content)

def main():
    local_ip = ""
    host_ip = ""
    is_host = False
    if vlan_state_path and os.path.isfile(vlan_state_path):
        try:
            with open(vlan_state_path, "r", encoding="utf-8") as fh:
                st = json.load(fh)
            local_ip = (st.get("local_vlan_ip") or "").strip()
            host_ip = (st.get("host_vlan_ip") or "").strip()
            is_host = bool(st.get("is_host", False))
        except Exception as exc:
            emit("WARN", f"failed to read VLAN state {vlan_state_path}: {exc}")

    if os.environ.get("OSF_LOCAL_VLAN_IP", "").strip():
        local_ip = os.environ["OSF_LOCAL_VLAN_IP"].strip()
    if os.environ.get("OSF_HOST_VLAN_IP", "").strip():
        host_ip = os.environ["OSF_HOST_VLAN_IP"].strip()
    if os.environ.get("OSF_IS_HOST", "").strip():
        is_host = os.environ["OSF_IS_HOST"].strip().lower() in ("1", "true", "yes")

    player_name = resolve_player_name(game_dir)
    emit("INFO", f"vlan_ips local={local_ip or '<unset>'} host={host_ip or '<unset>'} is_host={str(is_host).lower()} player={player_name or '<unset>'}")

    backup_dir = os.path.join(game_dir, ".osf_backup")
    manifest_path = os.path.join(backup_dir, ".osf_handler_manifest.json")
    if os.path.islink(backup_dir) or os.path.islink(manifest_path):
        emit("WARN", f"refusing symlinked handler manifest: {manifest_path}")
        return
    try:
        with open(manifest_path, "r", encoding="utf-8") as fh:
            manifest = json.load(fh)
    except Exception as exc:
        emit("WARN", f"failed to parse handler manifest: {exc}")
        return

    for ov in manifest.get("wine_dll_overrides") or []:
        norm = normalize_wine_override(str(ov))
        if norm is not None:
            emit("DLL_OVERRIDE", norm)

    tweaks = manifest.get("dynamic_config_tweaks") or []
    launch_args_raw = manifest.get("launch_args") or []
    companions_raw = manifest.get("companion_processes") or []

    def val_has_vlan_token(v):
        if isinstance(v, str):
            return TOKEN_LOCAL in v or TOKEN_HOST in v
        if isinstance(v, list):
            return any(val_has_vlan_token(x) for x in v)
        if isinstance(v, dict):
            return any(val_has_vlan_token(x) for x in v.values())
        return False

    explicit_req = manifest.get("requires_vlan")
    if isinstance(explicit_req, bool):
        requires_vlan = explicit_req
    else:
        has_tokens = any(
            val_has_vlan_token(tw.get("value"))
            or val_has_vlan_token(tw.get("with") or "")
            or val_has_vlan_token(tw.get("append_line") or "")
            for tw in tweaks
        ) or any(
            TOKEN_LOCAL in str(a) or TOKEN_HOST in str(a) for a in launch_args_raw
        ) or any(
            TOKEN_LOCAL in str(a) or TOKEN_HOST in str(a)
            for cp in companions_raw
            for a in (cp.get("args") or [])
        )
        has_host_only = any(bool(cp.get("host_only")) for cp in companions_raw)
        requires_vlan = has_tokens or has_host_only

    if requires_vlan and not vlan_state_path and not local_ip and not host_ip:
        emit("VLAN_REQUIRED_MISSING")
        emit("WARN", "handler requires Virtual LAN, but active_vlan.json was not found")

    if tweaks and (local_ip or host_ip or player_name):
        tpl_root = os.path.join(game_dir, ".osf_backup", ".osf_handler_templates")
        if os.path.islink(tpl_root):
            emit("WARN", f"refusing symlinked handler template dir: {tpl_root}")
            tpl_root = ""
        reset_done = set()
        for tw in tweaks:
            try:
                rel_path, target_full = resolve_safe_dest(game_dir, tw["file"])
                if rel_path not in reset_done:
                    reset_done.add(rel_path)
                    if tpl_root:
                        rel_segs = validate_relative_path(tw["file"])
                        tpl_file = ensure_within_root(tpl_root, rel_segs)
                        if os.path.isfile(tpl_file) and not os.path.islink(tpl_file):
                            parent = os.path.dirname(target_full)
                            if parent:
                                os.makedirs(parent, exist_ok=True)
                            with open(tpl_file, "rb") as src_f, open(target_full, "wb") as dst_f:
                                dst_f.write(src_f.read())
                apply_tweak(tw, target_full, local_ip, host_ip, player_name)
            except Exception as exc:
                emit("WARN", f"failed refreshing config tweak {tw.get('file')}: {exc}")

    for arg in manifest.get("launch_args") or []:
        arg_s = str(arg)
        if "\x00" in arg_s:
            emit("WARN", "skipping launch_arg containing NUL byte")
            continue
        emit("LAUNCH_ARG", sub_tokens(arg_s, local_ip, host_ip, player_name))

    for cp in manifest.get("companion_processes") or []:
        if cp.get("host_only") and not is_host:
            reason = "no active VLAN state found" if not vlan_state_path else "is_host=false"
            emit("INFO", f"skipping host_only companion {cp.get('exe')} ({reason})")
            continue
        try:
            _, exe_full = resolve_safe_dest(game_dir, cp["exe"])
            if not os.path.isfile(exe_full) or os.path.islink(exe_full):
                emit("WARN", f"companion binary missing or symlink: {exe_full}")
                continue
            wd_raw = (cp.get("working_dir") or "").strip()
            if wd_raw:
                wd_full = resolve_safe_dest_dir(game_dir, wd_raw)
            else:
                wd_full = os.path.dirname(exe_full) or game_dir
            kill_flag = "1" if cp.get("kill_on_game_exit", True) else "0"
            delay_ms = int(cp.get("startup_delay_ms") or 0)
            if delay_ms < 0:
                delay_ms = 0
            elif delay_ms > MAX_COMPANION_DELAY_MS:
                delay_ms = MAX_COMPANION_DELAY_MS
            c_args = []
            for a in (cp.get("args") or []):
                a_s = str(a)
                if "\x00" in a_s:
                    raise ValueError("companion arg contains NUL byte")
                c_args.append(sub_tokens(a_s, local_ip, host_ip, player_name))
            emit("COMPANION", exe_full, wd_full, kill_flag, delay_ms, len(c_args), *c_args)
        except Exception as exc:
            emit("WARN", f"invalid companion process entry {cp.get('exe')}: {exc}")

main()
PY
        )
    else
        osf_log "warning: python3 not found; skipping handler dynamic tweaks/companions/launch_args."
    fi
fi

osf_log "WINEDLLOVERRIDES=${WINEDLLOVERRIDES:-} launch_args=[${OSF_LAUNCH_ARGS[*]-}] companions=${OSF_COMP_COUNT}"

osf_notify_vlan_missing() {
    local msg="This game's OpenSpaceFix handler requires Virtual LAN, but active_vlan.json was not found. Start Virtual LAN in OpenSpaceFix (Room tab) before playing."
    if [[ "${OSF_SKIP_VLAN_WARNING:-0}" == "1" ]]; then
        return 0
    fi
    if [[ -n "${DISPLAY:-}" || -n "${WAYLAND_DISPLAY:-}" ]]; then
        if command -v zenity >/dev/null 2>&1; then
            zenity --warning --title="OpenSpaceFix — Virtual LAN Required" --text="$msg" --timeout=15 >/dev/null 2>&1 || true
            return 0
        fi
        if command -v kdialog >/dev/null 2>&1; then
            kdialog --title "OpenSpaceFix — Virtual LAN Required" --sorry "$msg" >/dev/null 2>&1 || true
            return 0
        fi
    fi
    if command -v notify-send >/dev/null 2>&1; then
        notify-send -u normal "OpenSpaceFix — Virtual LAN Required" "$msg" >/dev/null 2>&1 || true
    fi
}

if [[ "$OSF_VLAN_REQUIRED_MISSING" -eq 1 ]]; then
    osf_notify_vlan_missing
fi

OSF_KILL_PIDS=()

osf_sleep_ms() {
    local ms="$1"
    if [[ "$ms" -le 0 ]]; then
        return 0
    fi
    local secs
    if command -v python3 >/dev/null 2>&1; then
        secs="$(python3 -c "import sys; print(f'{int(sys.argv[1])/1000:.3f}')" "$ms")"
    else
        secs="$(awk "BEGIN {printf \"%.3f\", ${ms}/1000}")"
    fi
    sleep "$secs"
}

osf_spawn_companions() {
    local idx=0
    local need_runner_checked=0
    local have_runner=0
    local min_wine_delay="${OSF_COMPANION_MIN_WINE_DELAY_MS:-3000}"

    while [[ $idx -lt $OSF_COMP_COUNT ]]; do
        local exe="${OSF_COMP_EXE[$idx]}"
        local wd="${OSF_COMP_WD[$idx]}"
        local kill_flag="${OSF_COMP_KILL[$idx]}"
        local delay_ms="${OSF_COMP_DELAY[$idx]}"
        local argc="${OSF_COMP_ARGC[$idx]}"
        local start="${OSF_COMP_ARG_START[$idx]}"

        local c_args=()
        local j=0
        while [[ $j -lt $argc ]]; do
            c_args+=("${OSF_COMP_ARGS_FLAT[$((start + j))]}")
            j=$((j + 1))
        done

        local exe_lower="${exe,,}"
        local cmd=()
        local is_windows_companion=0
        if [[ "$exe_lower" == *.exe || "$exe_lower" == *.bat || "$exe_lower" == *.cmd ]]; then
            is_windows_companion=1
            if [[ $need_runner_checked -eq 0 ]]; then
                need_runner_checked=1
                if osf_detect_wine_runner "$@"; then
                    have_runner=1
                    osf_log "wine_runner=${OSF_WINE_RUNNER_CMD[*]}"
                fi
            fi
            if [[ $have_runner -eq 0 ]]; then
                osf_log "warning: no Proton/Wine runner detected for Windows companion ${exe}; skipping."
                idx=$((idx + 1))
                continue
            fi
            if [[ "$exe_lower" == *.exe ]]; then
                cmd=("${OSF_WINE_RUNNER_CMD[@]}" "$exe" ${c_args[@]+"${c_args[@]}"})
            else
                cmd=("${OSF_WINE_RUNNER_CMD[@]}" "cmd" "/c" "$exe" ${c_args[@]+"${c_args[@]}"})
            fi
            if [[ "$delay_ms" -lt "$min_wine_delay" ]]; then
                delay_ms="$min_wine_delay"
            fi
        else
            cmd=("$exe" ${c_args[@]+"${c_args[@]}"})
        fi

        local comp_log="/dev/null"
        if [[ -n "$OSF_LOG_DIR" ]]; then
            comp_log="${OSF_LOG_DIR}/companion_${idx}.log"
        fi

        (
            cd "$wd"
            if [[ $is_windows_companion -eq 1 ]]; then
                # Isolate companion server executables from the game's mod proxy WINEDLLOVERRIDES
                export WINEDLLOVERRIDES=""
            fi
            exec "${cmd[@]}"
        ) </dev/null >"$comp_log" 2>&1 &
        local pid=$!
        osf_log "started companion[$idx] pid=${pid} exe=${exe} wd=${wd} delay_ms=${delay_ms} log=${comp_log}"
        if [[ "$kill_flag" == "1" ]]; then
            OSF_KILL_PIDS+=("$pid")
        fi
        if [[ "$delay_ms" -gt 0 ]]; then
            osf_sleep_ms "$delay_ms"
        fi
        idx=$((idx + 1))
    done
}

osf_sync_identity_key() {
    local src=""
    local c
    local candidates=()
    if [[ -n "${OSF_IDENTITY_FILE:-}" ]]; then
        candidates+=("${OSF_IDENTITY_FILE}")
    fi
    if [[ -n "${XDG_CONFIG_HOME:-}" ]]; then
        candidates+=("${XDG_CONFIG_HOME}/OpenSpaceFix/vlan_identity.key")
    fi
    if [[ -n "${HOME:-}" ]]; then
        candidates+=("${HOME}/.config/OpenSpaceFix/vlan_identity.key")
    fi
    for c in "${candidates[@]}"; do
        if [[ -n "$c" && -f "$c" && ! -L "$c" ]]; then
            src="$c"
            break
        fi
    done
    [[ -z "$src" ]] && return 0

    local pfx=""
    if [[ -n "${WINEPREFIX:-}" && -d "${WINEPREFIX}/drive_c/users" ]]; then
        pfx="${WINEPREFIX}"
    elif [[ -n "${STEAM_COMPAT_DATA_PATH:-}" && -d "${STEAM_COMPAT_DATA_PATH}/pfx/drive_c/users" ]]; then
        pfx="${STEAM_COMPAT_DATA_PATH}/pfx"
    fi
    [[ -z "$pfx" ]] && return 0

    local wuser=""
    if [[ -d "${pfx}/drive_c/users/steamuser" && ! -L "${pfx}/drive_c/users/steamuser" ]]; then
        wuser="steamuser"
    elif [[ -n "${USER:-}" && -d "${pfx}/drive_c/users/${USER}" && ! -L "${pfx}/drive_c/users/${USER}" ]]; then
        wuser="${USER}"
    fi
    [[ -z "$wuser" ]] && return 0

    local dst_dir="${pfx}/drive_c/users/${wuser}/AppData/Roaming/OpenSpaceFix"
    local dst="${dst_dir}/vlan_identity.key"
    if [[ -L "$dst_dir" || -L "$dst" ]]; then
        osf_log "warning: refusing to sync vlan_identity.key through symlink (${dst})"
        return 0
    fi
    mkdir -p -m 700 "$dst_dir" 2>/dev/null || return 0
    if [[ -f "$dst" ]] && cmp -s "$src" "$dst" 2>/dev/null; then
        return 0
    fi
    local tmp="${dst}.tmp.$$"
    if install -m 600 "$src" "$tmp" 2>/dev/null && mv -f "$tmp" "$dst" 2>/dev/null; then
        osf_log "synced vlan_identity.key into Wine/Proton prefix (${dst})"
    else
        rm -f "$tmp" 2>/dev/null || true
    fi
}

osf_sync_identity_key

if [[ $OSF_COMP_COUNT -gt 0 ]]; then
    osf_spawn_companions "$@"
fi

if [[ ${#OSF_KILL_PIDS[@]} -eq 0 ]]; then
    exec "$@" ${OSF_LAUNCH_ARGS[@]+"${OSF_LAUNCH_ARGS[@]}"}
fi

osf_cleanup() {
    local pid
    for pid in "${OSF_KILL_PIDS[@]}"; do
        if kill -0 "$pid" 2>/dev/null; then
            if command -v pkill >/dev/null 2>&1; then
                pkill -TERM -P "$pid" 2>/dev/null || true
            fi
            kill -TERM "$pid" 2>/dev/null || true
        fi
    done

    local waited=0
    while [[ $waited -lt 5 ]]; do
        local any_alive=0
        for pid in "${OSF_KILL_PIDS[@]}"; do
            if kill -0 "$pid" 2>/dev/null; then
                any_alive=1
                break
            fi
        done
        [[ $any_alive -eq 0 ]] && break
        sleep 0.1
        waited=$((waited + 1))
    done

    for pid in "${OSF_KILL_PIDS[@]}"; do
        if kill -0 "$pid" 2>/dev/null; then
            if command -v pkill >/dev/null 2>&1; then
                pkill -KILL -P "$pid" 2>/dev/null || true
            fi
            kill -KILL "$pid" 2>/dev/null || true
        fi
        wait "$pid" 2>/dev/null || true
    done
}

trap osf_cleanup EXIT INT TERM
set +e
"$@" ${OSF_LAUNCH_ARGS[@]+"${OSF_LAUNCH_ARGS[@]}"}
game_rc=$?
set -e
osf_cleanup
trap - EXIT INT TERM
exit "$game_rc"

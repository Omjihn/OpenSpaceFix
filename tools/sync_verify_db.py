#!/usr/bin/env python3
"""Validate OpenGameVerify manifest files and compute local SHA-256 game manifests."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

CHECKABLE_EXTS = {".exe", ".dll", ".so"}


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(65536):
            digest.update(chunk)
    return digest.hexdigest()


def build_manifest(game_dir: Path, appid: int, name: str, version: str) -> dict:
    """Scan `game_dir` for binaries and construct an OpenGameVerify-compatible manifest."""
    files: dict[str, dict] = {}
    for item in sorted(game_dir.rglob("*")):
        if not item.is_file() or ".osf_backup" in item.parts:
            continue
        if item.suffix.lower() not in CHECKABLE_EXTS:
            continue
        rel = item.relative_to(game_dir).as_posix()
        files[rel] = {
            "sha256": sha256_file(item),
            "size": item.stat().st_size,
        }

    return {
        "appid": appid,
        "name": name,
        "versions": {
            version: {
                "files": files,
            }
        },
    }


def validate_manifest(data: dict) -> list[str]:
    """Validate minimal structural requirements of an OpenGameVerify manifest."""
    errors: list[str] = []
    if not isinstance(data.get("appid"), int) or data["appid"] < 0:
        errors.append("missing or invalid integer 'appid'")
    if not isinstance(data.get("name"), str) or not data["name"].strip():
        errors.append("missing or empty 'name'")
    versions = data.get("versions")
    if not isinstance(versions, dict) or not versions:
        errors.append("missing or empty 'versions' object")
        return errors

    for ver_name, ver_obj in versions.items():
        files = ver_obj.get("files") if isinstance(ver_obj, dict) else None
        if not isinstance(files, dict):
            errors.append(f"version '{ver_name}' missing 'files' dict")
            continue
        for rel_path, meta in files.items():
            sha = meta.get("sha256", "") if isinstance(meta, dict) else ""
            if len(sha) != 64 or any(c not in "0123456789abcdefABCDEF" for c in sha):
                errors.append(f"invalid sha256 for '{rel_path}' in version '{ver_name}'")
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Create or validate OpenGameVerify JSON manifests")
    sub = parser.add_subparsers(dest="cmd", required=True)

    scan = sub.add_parser("scan", help="Generate manifest JSON from a clean game installation")
    scan.add_argument("game_dir", type=Path)
    scan.add_argument("--appid", type=int, required=True)
    scan.add_argument("--name", required=True)
    scan.add_argument("--version", default="1.0.0")
    scan.add_argument("--output", type=Path, required=True)

    val = sub.add_parser("validate", help="Validate an existing manifest JSON file")
    val.add_argument("manifest", type=Path)

    args = parser.parse_args(argv)
    if args.cmd == "scan":
        manifest = build_manifest(args.game_dir, args.appid, args.name, args.version)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        print(f"Wrote manifest to {args.output}")
        return 0

    data = json.loads(args.manifest.read_text(encoding="utf-8"))
    errors = validate_manifest(data)
    if errors:
        for err in errors:
            print(f"ERROR: {err}")
        return 1
    print(f"Manifest {args.manifest} is valid.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

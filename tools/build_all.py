#!/usr/bin/env python3
"""Build orchestrator for OpenSpaceFix (Rust Cargo workspace + C++17 CMake + gbe_fork wrapper)."""

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def run_cmd(cmd: list[str], cwd: Path, dry_run: bool = False) -> None:
    print(f"[build_all] $ {' '.join(cmd)}")
    if not dry_run:
        subprocess.run(cmd, cwd=cwd, check=True)


def check_tools() -> dict[str, str | None]:
    tools = {
        "cargo": shutil.which("cargo"),
        "cmake": shutil.which("cmake"),
        "python": shutil.which("python3") or shutil.which("python") or sys.executable,
    }
    for name, path in tools.items():
        status = path if path else "MISSING"
        print(f"[build_all] {name}: {status}")
    return tools


def build_rust(release: bool, dry_run: bool) -> None:
    cmd = ["cargo", "build", "--workspace"]
    if release:
        cmd.append("--release")
    run_cmd(cmd, ROOT, dry_run=dry_run)


def build_native(build_dir: Path, release: bool, dry_run: bool, skip_gbe: bool = False) -> None:
    cfg_type = "Release" if release else "Debug"
    run_cmd(
        ["cmake", "-S", str(ROOT), "-B", str(build_dir), f"-DCMAKE_BUILD_TYPE={cfg_type}"],
        ROOT,
        dry_run=dry_run,
    )
    run_cmd(
        ["cmake", "--build", str(build_dir), "--config", cfg_type],
        ROOT,
        dry_run=dry_run,
    )

    if skip_gbe:
        return

    gbe_dir = ROOT / "native" / "third_party" / "gbe_fork"
    gbe_script = ROOT / "tools" / "build_gbe.py"
    if not gbe_script.is_file():
        return

    deps_common = gbe_dir / "third-party" / "deps" / "common"
    has_gbe_submodules = (gbe_dir / "premake5.lua").is_file() and deps_common.is_dir() and any(deps_common.iterdir())
    if not has_gbe_submodules and not dry_run and shutil.which("git"):
        print("[build_all] Initializing git submodules recursively...")
        run_cmd(["git", "submodule", "update", "--init", "--recursive"], ROOT, dry_run=dry_run)

    deps_marker = ROOT / "build" / "gd" / "protobuf" / "install64"
    if not deps_marker.is_dir():
        run_cmd(
            [sys.executable, str(gbe_script), "--deps", "--arch", "x64", "--jobs", "8"],
            ROOT,
            dry_run=dry_run,
        )

    gbe_cfg = "release" if release else "debug"
    run_cmd(
        [sys.executable, str(gbe_script), "--arch", "x64", "--config", gbe_cfg, "--jobs", "8"],
        ROOT,
        dry_run=dry_run,
    )

    if sys.platform == "win32":
        deps_marker_32 = ROOT / "build" / "gd" / "protobuf" / "install32"
        if not deps_marker_32.is_dir():
            run_cmd(
                [sys.executable, str(gbe_script), "--deps", "--arch", "Win32", "--jobs", "8"],
                ROOT,
                dry_run=dry_run,
            )
        run_cmd(
            [sys.executable, str(gbe_script), "--arch", "Win32", "--config", gbe_cfg, "--jobs", "8"],
            ROOT,
            dry_run=dry_run,
        )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build OpenSpaceFix Rust + C++ targets")
    parser.add_argument("--debug", action="store_true", help="Build debug artifacts instead of release")
    parser.add_argument("--rust-only", action="store_true", help="Only build Cargo workspace")
    parser.add_argument("--native-only", action="store_true", help="Only build C++ CMake wrapper")
    parser.add_argument("--skip-gbe", action="store_true", help="Skip building gbe_fork wrapper")
    parser.add_argument("--check", action="store_true", help="Check installed tools and print commands without executing")
    args = parser.parse_args(argv)

    tools = check_tools()
    release = not args.debug

    if not args.native_only:
        if not tools["cargo"] and not args.check:
            print("Error: 'cargo' not found on PATH.", file=sys.stderr)
            return 1
        build_rust(release=release, dry_run=args.check)

    if not args.rust_only:
        if not tools["cmake"] and not args.check:
            print("Error: 'cmake' not found on PATH.", file=sys.stderr)
            return 1
        build_native(ROOT / "build", release=release, dry_run=args.check, skip_gbe=args.skip_gbe)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

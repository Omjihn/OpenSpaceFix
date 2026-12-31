#!/usr/bin/env python3
"""Helper to build the gbe_fork submodule using Visual Studio 2022 (vs2022) on Windows
or Premake5 + GNU Make (gmake) on Linux."""

from __future__ import annotations

import argparse
import os
import platform
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
GBE_DIR = ROOT / "native" / "third_party" / "gbe_fork"

CORE_DEPS = ("ssq", "zlib", "curl", "protobuf", "mbedtls", "opus", "portaudio", "sdl")
OVERLAY_DEPS = ("ingame_overlay",)
DEP_INSTALL_DIRS = {
    "ssq": "libssq",
    "zlib": "zlib",
    "curl": "curl",
    "protobuf": "protobuf",
    "mbedtls": "mbedtls",
    "opus": "opus",
    "portaudio": "portaudio",
    "sdl": "sdl",
    "ingame_overlay": "ingame_overlay",
}


def find_vs2022_msbuild() -> str | None:
    if os.name != "nt":
        return None
    vswhere = GBE_DIR / "third-party" / "common" / "win" / "vswhere" / "vswhere.exe"
    if vswhere.is_file():
        res = subprocess.run(
            [str(vswhere), "-products", "*", "-latest", "-nocolor", "-nologo", "-property", "installationPath"],
            capture_output=True,
            text=True,
        )
        install_path = res.stdout.strip()
        if install_path:
            candidate = Path(install_path) / "MSBuild" / "Current" / "Bin" / "MSBuild.exe"
            if candidate.is_file():
                return str(candidate)
    return shutil.which("MSBuild")


def ensure_executable(path: Path) -> None:
    if path.is_file():
        path.chmod(path.stat().st_mode | 0o111)


def run_cmd(cmd: list[str], cwd: Path, env: dict[str, str] | None = None, dry_run: bool = False) -> None:
    print(f"[build_gbe] $ {' '.join(cmd)}")
    if not dry_run:
        subprocess.run(cmd, cwd=cwd, env=env, check=True)


def requested_deps(args: argparse.Namespace) -> list[str]:
    deps = list(CORE_DEPS)
    if args.with_overlay:
        deps.extend(OVERLAY_DEPS)
    return deps


def find_missing_deps(deps_root: Path, args: argparse.Namespace) -> list[str]:
    install_sub = "install64" if args.arch == "x64" else "install32"
    missing: list[str] = []
    for dep in requested_deps(args):
        folder = DEP_INSTALL_DIRS[dep]
        if not (deps_root / folder / install_sub).is_dir():
            missing.append(dep)
    return missing


def append_deps_flags(cmd: list[str], args: argparse.Namespace, deps_list: list[str] | None = None) -> None:
    target_deps = requested_deps(args) if deps_list is None else deps_list
    for dep in target_deps:
        cmd.append(f"--ext-{dep}")
        cmd.append(f"--build-{dep}")
    # premake5-deps.lua validates --j against ^[1-9]+$, which rejects digits containing '0'.
    if 1 <= args.jobs <= 9:
        cmd.append(f"--j={args.jobs}")


def copy_output(out_bin: Path, lib_name: str, variant: str, args: argparse.Namespace) -> None:
    if not args.check and out_bin.is_file():
        cfg_dir = "Release" if args.config == "release" else "Debug"
        native_cfg_dir = ROOT / "build" / "native" / cfg_dir
        for dest_dir in (
            native_cfg_dir,
            ROOT / "target" / args.config,
        ):
            if dest_dir == native_cfg_dir or dest_dir.is_dir():
                final_dir = dest_dir / "experimental" if variant == "experimental" else dest_dir
                final_dir.mkdir(parents=True, exist_ok=True)
                shutil.copy2(out_bin, final_dir / lib_name)
                print(f"[build_gbe] copied to {final_dir / lib_name}")


def run_deps_build(
    premake: Path,
    deps_dir_path: Path,
    os_flag: str,
    generator_action: str,
    cmake_generator: str,
    bundled_cmake: Path,
    deps_list: list[str],
    args: argparse.Namespace,
    arch_override: str | None = None,
) -> None:
    env = os.environ.copy()
    env["CMAKE_GENERATOR"] = cmake_generator
    effective_arch = arch_override or args.arch
    arch_flag = "--64-build" if effective_arch == "x64" else "--32-build"
    cmake_path = None if bundled_cmake.is_file() else shutil.which("cmake")
    cmd = [
        str(premake),
        "--file=premake5-deps.lua",
        f"--deps-dir={deps_dir_path.as_posix()}",
        arch_flag,
    ]
    append_deps_flags(cmd, args, deps_list=deps_list)
    cmd.extend([os_flag, generator_action])
    if cmake_path:
        cmd.append(f'--custom-cmake="{cmake_path}"' if " " in cmake_path else f"--custom-cmake={cmake_path}")
    run_cmd(cmd, GBE_DIR, env=env, dry_run=args.check)


def build_windows(args: argparse.Namespace) -> int:
    premake = GBE_DIR / "third-party" / "common" / "win" / "premake" / "premake5.exe"
    if not premake.is_file() and not args.check:
        print(
            f"Error: premake5.exe not found at {premake}. Run: git submodule update --init --recursive",
            file=sys.stderr,
        )
        return 1

    msbuild = find_vs2022_msbuild()
    print(f"[build_gbe] premake5: {premake}")
    print(f"[build_gbe] msbuild:  {msbuild or 'MISSING'}")

    deps_path = ROOT / "build" / "gd"
    deps_dir = deps_path.as_posix()
    bundled_cmake = GBE_DIR / "third-party" / "deps" / "win" / "cmake" / "bin" / "cmake.exe"

    if args.deps:
        # premake5.lua --genproto always runs the host-arch protoc.exe (install64 on x64 Windows).
        host_protoc = deps_path / "protobuf" / "install64" / "bin" / "protoc.exe"
        if args.arch != "x64" and (args.check or not host_protoc.is_file()):
            print("[build_gbe] building host x64 zlib + protobuf (protoc.exe) for Win32 genproto")
            run_deps_build(
                premake=premake,
                deps_dir_path=deps_path,
                os_flag="--os=windows",
                generator_action="vs2022",
                cmake_generator="Visual Studio 17 2022",
                bundled_cmake=bundled_cmake,
                deps_list=["zlib", "protobuf"],
                args=args,
                arch_override="x64",
            )
        deps_to_build = requested_deps(args) if (args.check or args.force_deps) else find_missing_deps(deps_path, args)
        if not deps_to_build:
            print("[build_gbe] all requested deps already built in build/gd")
            return 0
        run_deps_build(
            premake=premake,
            deps_dir_path=deps_path,
            os_flag="--os=windows",
            generator_action="vs2022",
            cmake_generator="Visual Studio 17 2022",
            bundled_cmake=bundled_cmake,
            deps_list=deps_to_build,
            args=args,
        )
        return 0

    if not msbuild and not args.check:
        print("Error: MSBuild not found. Install Visual Studio 2022 Build Tools.", file=sys.stderr)
        return 1

    if args.with_overlay and not args.check:
        missing = find_missing_deps(deps_path, args)
        if missing:
            print(f"[build_gbe] building missing deps for overlay: {', '.join(missing)}")
            run_deps_build(
                premake=premake,
                deps_dir_path=deps_path,
                os_flag="--os=windows",
                generator_action="vs2022",
                cmake_generator="Visual Studio 17 2022",
                bundled_cmake=bundled_cmake,
                deps_list=missing,
                args=args,
            )

    gen_cmd = [
        str(premake),
        "--file=premake5.lua",
        f"--deps-dir={deps_dir}",
        "--genproto",
        "--winrsrc",
        "--os=windows",
        "vs2022",
    ]
    run_cmd(gen_cmd, GBE_DIR, dry_run=args.check)

    sln = GBE_DIR / "build" / "project" / "vs2022" / "win" / "gbe.slnx"
    if not sln.is_file() and not args.check:
        sln_fallback = GBE_DIR / "build" / "project" / "vs2022" / "win" / "gbe.sln"
        if sln_fallback.is_file():
            sln = sln_fallback

    build_cmd = [
        msbuild or "MSBuild.exe",
        "/nologo",
        f"-p:CL_MPCount={args.jobs}",
        f"/p:Configuration={args.config},Platform={args.arch}",
        f"/target:{args.target}",
        str(sln),
    ]
    run_cmd(build_cmd, GBE_DIR, dry_run=args.check)

    variant = "experimental" if "experimental" in args.target else "regular"
    dll_name = "steam_api64.dll" if args.arch == "x64" else "steam_api.dll"
    out_dir_arch = "x64" if args.arch == "x64" else "x86"
    out_dll = GBE_DIR / "build" / "win" / "vs2022" / args.config / variant / out_dir_arch / dll_name
    if not out_dll.is_file():
        out_dll_alt = GBE_DIR / "build" / "win" / "vs2022" / args.config / variant / args.arch / dll_name
        if out_dll_alt.is_file():
            out_dll = out_dll_alt
    print(f"[build_gbe] output DLL: {out_dll}")
    copy_output(out_dll, dll_name, variant, args)
    return 0


def build_linux(args: argparse.Namespace) -> int:
    premake = GBE_DIR / "third-party" / "common" / "linux" / "premake" / "premake5"
    if not args.check:
        if not premake.is_file():
            print(
                f"Error: premake5 not found at {premake}. Run: git submodule update --init --recursive",
                file=sys.stderr,
            )
            return 1
        ensure_executable(premake)
        ensure_executable(GBE_DIR / "third-party" / "deps" / "linux" / "7za" / "7za")
        ensure_executable(GBE_DIR / "third-party" / "deps" / "linux" / "cmake" / "bin" / "cmake")

    print(f"[build_gbe] premake5: {premake}")
    deps_path = ROOT / "build" / "gd"
    deps_dir = deps_path.as_posix()
    bundled_cmake = GBE_DIR / "third-party" / "deps" / "linux" / "cmake" / "bin" / "cmake"

    if args.deps:
        # premake5.lua --genproto always runs the host-arch protoc.exe (install64 on x64 Windows).
        host_protoc = deps_path / "protobuf" / "install64" / "bin" / "protoc.exe"
        if args.arch != "x64" and (args.check or not host_protoc.is_file()):
            print("[build_gbe] building host x64 zlib + protobuf (protoc.exe) for Win32 genproto")
            run_deps_build(
                premake=premake,
                deps_dir_path=deps_path,
                os_flag="--os=windows",
                generator_action="vs2022",
                cmake_generator="Visual Studio 17 2022",
                bundled_cmake=bundled_cmake,
                deps_list=["zlib", "protobuf"],
                args=args,
                arch_override="x64",
            )
        deps_to_build = requested_deps(args) if (args.check or args.force_deps) else find_missing_deps(deps_path, args)
        if not deps_to_build:
            print("[build_gbe] all requested deps already built in build/gd")
            return 0
        run_deps_build(
            premake=premake,
            deps_dir_path=deps_path,
            os_flag="--os=linux",
            generator_action="gmake",
            cmake_generator="Unix Makefiles",
            bundled_cmake=bundled_cmake,
            deps_list=deps_to_build,
            args=args,
        )
        return 0

    if args.with_overlay and not args.check:
        missing = find_missing_deps(deps_path, args)
        if missing:
            print(f"[build_gbe] building missing deps for overlay: {', '.join(missing)}")
            run_deps_build(
                premake=premake,
                deps_dir_path=deps_path,
                os_flag="--os=linux",
                generator_action="gmake",
                cmake_generator="Unix Makefiles",
                bundled_cmake=bundled_cmake,
                deps_list=missing,
                args=args,
            )

    gen_cmd = [
        str(premake),
        "--file=premake5.lua",
        f"--deps-dir={deps_dir}",
        "--genproto",
        "--os=linux",
        "gmake",
    ]
    run_cmd(gen_cmd, GBE_DIR, dry_run=args.check)

    arch_make = "x64" if args.arch == "x64" else "x86"
    make_dir = GBE_DIR / "build" / "project" / "gmake" / "linux"
    build_cmd = [
        "make",
        "-C",
        str(make_dir),
        f"-j{args.jobs}",
        f"config={args.config}_{arch_make}",
        args.target,
    ]
    run_cmd(build_cmd, GBE_DIR, dry_run=args.check)

    variant = "experimental" if "experimental" in args.target else "regular"
    out_so = GBE_DIR / "build" / "linux" / "gmake" / args.config / variant / arch_make / "libsteam_api.so"
    print(f"[build_gbe] output SO: {out_so}")
    copy_output(out_so, "libsteam_api.so", variant, args)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build gbe_fork submodule for OpenSpaceFix")
    parser.add_argument("--deps", action="store_true", help="Build gbe_fork third-party deps (protobuf, curl, mbedtls, etc.)")
    parser.add_argument("--force-deps", action="store_true", help="Rebuild requested deps even if already installed in build/gd")
    parser.add_argument("--with-overlay", action="store_true", help="Also extract/build ingame_overlay deps")
    parser.add_argument("--experimental", action="store_true", help="Build api_experimental (Shift+Tab overlay) with overlay deps")
    parser.add_argument("--arch", choices=["x64", "Win32"], default="x64")
    parser.add_argument("--config", choices=["release", "debug"], default="release")
    parser.add_argument("--target", default="api_regular", help="Premake/build target (e.g. api_regular, api_experimental)")
    parser.add_argument("--jobs", type=int, default=4)
    parser.add_argument("--check", action="store_true", help="Print resolved paths and commands without building")
    args = parser.parse_args(argv)

    if args.experimental:
        if args.target == "api_regular":
            args.target = "api_experimental"
        args.with_overlay = True
    elif "experimental" in args.target:
        args.with_overlay = True

    if not args.check and not (GBE_DIR / "premake5.lua").is_file():
        print(
            f"Error: gbe_fork submodule not initialized at {GBE_DIR}. Run: git submodule update --init --recursive",
            file=sys.stderr,
        )
        return 1

    if platform.system() == "Windows":
        return build_windows(args)
    return build_linux(args)


if __name__ == "__main__":
    raise SystemExit(main())

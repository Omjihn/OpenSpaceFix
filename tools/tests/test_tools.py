import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import build_all  # noqa: E402
import build_gbe  # noqa: E402
import gen_interfaces  # noqa: E402
import sync_verify_db  # noqa: E402


class ToolsTestSuite(unittest.TestCase):
    def test_configs_and_schemas_are_valid_json(self) -> None:
        schema = json.loads((ROOT / "configs" / "schema.json").read_text(encoding="utf-8"))
        self.assertIn("properties", schema)

        example = json.loads(
            (ROOT / "configs" / "templates" / "example_coop_game.json").read_text(encoding="utf-8")
        )
        self.assertEqual(example["appid"], 480)
        self.assertIn(example["networking"]["mode"], ["auto", "p2p_only", "relay_only", "steam_sdr", "lan"])

    def test_gen_interfaces_renders_valid_cpp_header(self) -> None:
        header = gen_interfaces.render_interface_table(gen_interfaces.DEFAULT_INTERFACES)
        self.assertIn("namespace osf::generated", header)
        self.assertIn('"SteamNetworkingSockets012"', header)

    def test_sync_verify_db_scan_and_validate_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            game_dir = Path(tmp)
            (game_dir / "coop.exe").write_bytes(b"FAKE_EXE_DATA")
            (game_dir / "steam_api64.dll").write_bytes(b"FAKE_DLL_DATA")
            backup = game_dir / ".osf_backup"
            backup.mkdir()
            (backup / "steam_api64.dll").write_bytes(b"SHOULD_BE_IGNORED")

            manifest = sync_verify_db.build_manifest(game_dir, 480, "Spacewar", "1.0.0")
            errors = sync_verify_db.validate_manifest(manifest)
            self.assertEqual(errors, [])

            files = manifest["versions"]["1.0.0"]["files"]
            self.assertIn("coop.exe", files)
            self.assertIn("steam_api64.dll", files)
            self.assertEqual(len(files), 2)

    def test_build_all_check_mode_succeeds(self) -> None:
        rc = build_all.main(["--check"])
        self.assertEqual(rc, 0)

    def test_build_gbe_check_mode_succeeds(self) -> None:
        with mock.patch("platform.system", return_value="Windows"):
            self.assertEqual(build_gbe.main(["--check"]), 0)
            self.assertEqual(build_gbe.main(["--deps", "--check"]), 0)
            self.assertEqual(build_gbe.main(["--experimental", "--check"]), 0)
            self.assertEqual(build_gbe.main(["--deps", "--with-overlay", "--check"]), 0)
            self.assertEqual(build_gbe.main(["--arch", "Win32", "--check"]), 0)
            self.assertEqual(build_gbe.main(["--arch", "Win32", "--deps", "--check"]), 0)
            self.assertEqual(build_gbe.main(["--arch", "Win32", "--experimental", "--check"]), 0)
        with mock.patch("platform.system", return_value="Linux"):
            self.assertEqual(build_gbe.main(["--check"]), 0)
            self.assertEqual(build_gbe.main(["--deps", "--check"]), 0)
            self.assertEqual(build_gbe.main(["--experimental", "--check"]), 0)

    def test_build_gbe_incremental_deps_and_copy_output_variants(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            deps_dir = root / "build" / "gd"
            for dep_folder in ("libssq", "zlib", "curl", "protobuf", "mbedtls", "opus", "portaudio", "sdl"):
                (deps_dir / dep_folder / "install64").mkdir(parents=True, exist_ok=True)

            args = build_gbe.argparse.Namespace(arch="x64", with_overlay=True, config="release", check=False)
            self.assertEqual(build_gbe.find_missing_deps(deps_dir, args), ["ingame_overlay"])

            cmd: list[str] = []
            args_jobs = build_gbe.argparse.Namespace(arch="x64", with_overlay=True, jobs=4)
            build_gbe.append_deps_flags(cmd, args_jobs, deps_list=["ingame_overlay"])
            self.assertEqual(cmd, ["--ext-ingame_overlay", "--build-ingame_overlay", "--j=4"])

            src_reg = root / "reg.dll"
            src_exp = root / "exp.dll"
            src_reg.write_bytes(b"REG")
            src_exp.write_bytes(b"EXP")
            (root / "build" / "native" / "Release").mkdir(parents=True)
            (root / "target" / "release").mkdir(parents=True)

            with mock.patch.object(build_gbe, "ROOT", root):
                build_gbe.copy_output(src_reg, "steam_api64.dll", "regular", args)
                build_gbe.copy_output(src_exp, "steam_api64.dll", "experimental", args)

            self.assertEqual((root / "target" / "release" / "steam_api64.dll").read_bytes(), b"REG")
            self.assertEqual((root / "target" / "release" / "experimental" / "steam_api64.dll").read_bytes(), b"EXP")
            self.assertEqual((root / "build" / "native" / "Release" / "steam_api64.dll").read_bytes(), b"REG")
            self.assertEqual((root / "build" / "native" / "Release" / "experimental" / "steam_api64.dll").read_bytes(), b"EXP")

    def test_all_repo_game_and_compat_configs_are_valid_json(self) -> None:
        compat = json.loads((ROOT / "configs" / "compat_db.json").read_text(encoding="utf-8"))
        self.assertIsInstance(compat.get("games"), dict)
        self.assertGreater(len(compat["games"]), 0)
        for appid_key, entry in compat["games"].items():
            self.assertIsInstance(appid_key, str)
            self.assertTrue(appid_key.isdigit(), f"non-numeric appid key: {appid_key}")
            self.assertIn("status", entry)


if __name__ == "__main__":
    unittest.main()

"""Exercise the CI Tauri config override without invoking Tauri."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import tauri_ci_config as config


class TauriConfigTests(unittest.TestCase):
    def base(self):
        return {
            "version": "0.1.0",
            "build": {
                "beforeBuildCommand": {
                    "script": "npm --prefix ui/desktop run build && cargo build",
                    "cwd": "../..",
                }
            },
            "bundle": {
                "macOS": {
                    "files": {
                        "MacOS/ordonnanz": "../../target/release/ordonnanz",
                        "MacOS/ordonnanzd": "../../target/release/ordonnanzd",
                        "MacOS/ordonnanz-helper": "../../target/release/ordonnanz-helper",
                        "MacOS/ordonnanz-server": "../../target/release/ordonnanz-server",
                        "MacOS/ordonnanz-mcp": "../../target/release/ordonnanz-mcp",
                        "MacOS/medicine.bin": "../../target/release/medicine.bin",
                        "PlugIns/Widgets.appex": "./macos/Widgets/.build/Widgets.appex",
                    }
                }
            },
        }

    def test_prebuilt_frontend_override_skips_npm_and_builds_core(self):
        override = config.build_override(self.base(), "")
        hook = override["build"]["beforeBuildCommand"]
        self.assertEqual(hook["cwd"], "../..")
        self.assertNotIn("npm", hook["script"])
        self.assertTrue(hook["script"].startswith("cargo build --locked --release "))
        for package in config.CORE_PACKAGES:
            self.assertIn(f"-p {package}", hook["script"])
        self.assertNotIn("--target", hook["script"])
        self.assertNotIn("bundle", override)

    def test_macos_intel_override_builds_and_bundles_the_cross_target(self):
        override = config.build_override(self.base(), "x86_64-apple-darwin")
        self.assertIn("--target x86_64-apple-darwin", override["build"]["beforeBuildCommand"]["script"])
        files = override["bundle"]["macOS"]["files"]
        for binary in config.HOST_BINARIES:
            destination = f"MacOS/{binary}"
            self.assertEqual(
                files[destination],
                f"../../target/x86_64-apple-darwin/release/{binary}",
                f"{binary} must come from the Intel target directory",
            )
        self.assertEqual(files["MacOS/medicine.bin"], "../../target/release/medicine.bin")
        self.assertEqual(files["PlugIns/Widgets.appex"], "./macos/Widgets/.build/Widgets.appex")

    def test_write_override_reads_workspace_config_and_writes_json(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "apps/ordonnanz-desktop/tauri.conf.json"
            target.parent.mkdir(parents=True)
            target.write_text(json.dumps(self.base()), encoding="utf-8")
            output = root / "apps/ordonnanz-desktop/tauri.ci.json"
            config.write_override(root, "x86_64-apple-darwin", output)
            parsed = json.loads(output.read_text(encoding="utf-8"))
            self.assertIn("x86_64-apple-darwin", parsed["build"]["beforeBuildCommand"]["script"])
            self.assertIn("bundle", parsed)

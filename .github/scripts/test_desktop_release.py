"""Exercise the release gates with local fixtures and no remote side effects."""

from contextlib import chdir
import hashlib
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import desktop_release as release


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(chdir(self.enterContext(TemporaryDirectory())))
        Path("Cargo.toml").write_text('[workspace.package]\nversion = "1.2.3"\n')
        self.notes = "## [1.2.3] - 2026-01-01\n\n- Updated desktop packages."
        Path("CHANGELOG.md").write_text(
            "## [Unreleased]\n\n" + self.notes + "\n\n## [1.2.2] - 2025-12-01\n"
        )
        self.tag = "refs/tags/v1.2.3"

    def test_branch_and_tag(self):
        with patch.object(release, "git", return_value="abc"):
            release.validate_ref("refs/heads/main", "abc")
            for ref in ("refs/heads/other", "refs/tags/v1.2.4", "refs/tags/v01.2.3"):
                with self.assertRaises(ValueError):
                    release.validate_ref(ref, "abc")
            with self.assertRaises(ValueError):
                release.validate_ref("refs/heads/main", "def")
        with patch.object(release, "git", side_effect=["abc", "tag", "abc", self.notes]), \
                patch.object(subprocess, "run") as run:
            release.validate_ref(self.tag, "abc")
            run.assert_called_once_with(
                ["git", "merge-base", "--is-ancestor", "abc", "origin/main"], check=True
            )

    def test_lightweight_moved_and_mismatched_tags(self):
        for answers in (["abc", "commit"], ["abc", "tag", "def"],
                        ["abc", "tag", "abc", "Other notes"]):
            with patch.object(release, "git", side_effect=answers), patch.object(subprocess, "run"):
                with self.assertRaises(ValueError):
                    release.validate_ref(self.tag, "abc")

    def test_rejects_undated_entry(self):
        Path("CHANGELOG.md").write_text("## [1.2.3]\n\n- Changes")
        with patch.object(release, "git", side_effect=["abc", "tag", "abc"]), \
                patch.object(subprocess, "run"), self.assertRaises(ValueError):
            release.validate_ref(self.tag, "abc")

    def packages(self, systems=("windows", "linux", "macos")):
        root = Path("candidate")
        root.mkdir()
        for system in systems:
            for arch in ("aarch64", "x86_64"):
                for name in release.filenames(system, arch, "1.2.3"):
                    data = name.encode()
                    (root / name).write_bytes(data)
                    checksum = hashlib.sha256(data).hexdigest()
                    (root / (name + ".sha256")).write_bytes(f"{checksum}  {name}\n".encode())
        return root

    def test_complete_set(self):
        root = self.packages()
        release.assemble(root, "1.2.3", "abc")
        data = json.loads((root / "manifest.json").read_text())
        self.assertEqual(data["commit"], "abc")
        self.assertEqual(len(data["packages"]), 8)
        self.assertEqual(len(list(root.iterdir())), 10)
        for record in data["packages"]:
            name = record["name"]
            self.assertEqual(record["size"], len(name))
            self.assertIn(f"{record['sha256']}  {name}\n", (root / "SHA256SUMS").read_text())

    def test_windows_and_macos_group_requires_both_architectures(self):
        requested = release.build_matrix("windows-macos")["include"]
        self.assertEqual({(item["system"], item["arch"]) for item in requested}, {
            ("windows", "aarch64"), ("windows", "x86_64"),
            ("macos", "aarch64"), ("macos", "x86_64"),
        })
        root = self.packages(("windows", "macos"))
        with self.assertRaises(ValueError):
            release.assemble(root, "1.2.3", "abc")
        release.assemble(root, "1.2.3", "abc", "windows-macos")
        data = json.loads((root / "manifest.json").read_text())
        self.assertEqual(data["group"], "windows-macos")
        self.assertEqual(len(data["packages"]), 4)

    def test_rejects_incomplete_unexpected_or_tampered_output(self):
        root = self.packages()
        pkg = next(root.glob("*.pkg"))
        for change in (lambda: pkg.write_bytes(b"modified"), pkg.unlink,
                       lambda: (root / "extra.zip").write_bytes(b"extra")):
            pkg.write_bytes(pkg.name.encode())
            change()
            with self.assertRaises(ValueError):
                release.assemble(root, "1.2.3", "abc")
            self.assertFalse((root / "manifest.json").exists())

    def test_windows_requires_live_installer(self):
        bundle = Path("target/release/bundle/nsis")
        bundle.mkdir(parents=True)
        (bundle / "setup-1.2.3.exe").write_bytes(b"fixture")
        listing = "\n".join(f"Path = {name}" for name in [
            *(name + ".exe" for name in release.BINARIES), "wintun.dll",
            "configure-path.ps1", "wintun-LICENSE.txt"])
        host = "host: aarch64-pc-windows-msvc"
        with patch.object(subprocess, "check_output", side_effect=[host, listing]):
            with self.assertRaisesRegex(ValueError, "live installer"):
                release.stage("windows", "aarch64")
        Path("candidate").rmdir()
        listing += "\nPath = $PLUGINSDIR\\live-swap.ps1"
        with patch.object(subprocess, "check_output", side_effect=[host, listing]):
            with self.assertRaisesRegex(ValueError, "session management"):
                release.stage("windows", "aarch64")
        Path("candidate").rmdir()
        listing += "\nPath = $PLUGINSDIR\\setup-session.ps1"
        with patch.object(subprocess, "check_output", side_effect=[host, listing]):
            release.stage("windows", "aarch64")
        self.assertEqual(len(list(Path("candidate").glob("*.exe"))), 1)

    def test_wrong_architecture(self):
        with patch.object(subprocess, "check_output", return_value="host: x86_64-apple-darwin"):
            with self.assertRaisesRegex(ValueError, "architecture"):
                release.stage("macos", "aarch64")

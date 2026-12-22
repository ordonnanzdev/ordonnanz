"""Exercise the release gates with local fixtures and no remote side effects."""

from contextlib import chdir
import hashlib
import json
from pathlib import Path
import struct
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

    def packages(self, systems=("windows", "linux")):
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

    def test_macos_group_is_temporarily_disabled_and_groups_require_both_architectures(self):
        with self.assertRaises(ValueError):
            release.build_matrix("macos")
        self.assertEqual(release.build_matrix("all")["include"],
                         [item for system in ("linux", "windows")
                          for item in release.build_matrix(system)["include"]])
        for group, system in (("linux", "linux"), ("windows", "windows")):
            requested = release.build_matrix(group)["include"]
            self.assertEqual({(item["system"], item["arch"]) for item in requested}, {
                (system, "aarch64"), (system, "x86_64"),
            })
        root = self.packages(("windows",))
        with self.assertRaises(ValueError):
            release.assemble(root, "1.2.3", "abc")
        release.assemble(root, "1.2.3", "abc", "windows")
        data = json.loads((root / "manifest.json").read_text())
        self.assertEqual(data["group"], "windows")
        self.assertEqual(len(data["packages"]), 2)

    def test_rejects_incomplete_unexpected_or_tampered_output(self):
        root = self.packages()
        pkg = next(root.glob("*.deb"))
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

    def test_default_matrix_excludes_macos_and_keeps_platform_targets(self):
        requested = release.build_matrix("all")["include"]
        self.assertEqual({item["system"] for item in requested}, {"linux", "windows"})
        linux = [item for item in requested if item["system"] == "linux"]
        self.assertTrue(all(item["bundles"] == "deb,rpm,appimage" for item in linux))
        self.assertTrue(all(item["rust_target"] for item in requested))

    def test_macos_intel_stages_on_apple_silicon_and_checks_architecture(self):
        bundle = Path("target/release/bundle")
        (bundle / "macos/ordonnanz.app/Contents/MacOS").mkdir(parents=True)
        (bundle / "macos/ordonnanz.app/Contents/MacOS/ordonnanz-desktop").write_bytes(b"fixture")
        (bundle / "ordonnanz-1.2.3.pkg").write_bytes(b"package")
        host = "host: aarch64-apple-darwin"
        with patch.object(subprocess, "check_output", side_effect=[host, "x86_64\n"]):
            release.stage("macos", "x86_64")
        self.assertEqual(
            sorted(path.name for path in Path("candidate").iterdir()),
            ["ordonnanz-1.2.3-macos-x86_64.pkg", "ordonnanz-1.2.3-macos-x86_64.pkg.sha256"],
        )

    def appimage_header(self):
        return struct.pack(
            "<5I6H2Q", 0x73717368, 1, 0, 4096, 0, 1, 12, 0, 0, 4, 0, 0, 96
        ) + b"\0" * 48

    def appimage_listing(self):
        executable = "-rwxr-xr-x"
        file = "-rw-r--r--"
        entries = {
            "/usr/bin/ordonnanz-desktop": executable,
            "/usr/bin/ordonnanz": executable,
            "/usr/bin/ordonnanzd": executable,
            "/usr/bin/ordonnanz-server": executable,
            "/usr/bin/ordonnanz-mcp": executable,
            "/usr/libexec/ordonnanz-helper": executable,
            "/usr/share/applications/ordonnanz.desktop": file,
            "/usr/share/metainfo/org.ordonnanz.desktop.metainfo.xml": file,
            "/usr/lib/systemd/system/ordonnanz-helper.service": file,
            "/usr/lib/systemd/user/ordonnanzd.service": file,
            "/usr/share/polkit-1/actions/org.ordonnanz.Helper1.policy": file,
            "/usr/share/polkit-1/rules.d/50-ordonnanz-helper.rules": file,
        }
        lines = ["drwxr-xr-x root/root 0 2026-01-01 00:00 squashfs-root/"]
        lines += [
            f"{mode} root/root 0 2026-01-01 00:00 squashfs-root{name}"
            for name, mode in entries.items()
        ]
        return "\n".join(lines) + "\n"

    def test_appimage_requires_core_payload_and_metadata(self):
        image = Path("ordonnanz_1.2.3_amd64.AppImage")
        image.write_bytes(self.appimage_header())
        with patch.object(subprocess, "check_output", return_value=self.appimage_listing()):
            release.validate_appimage(image)
        missing = self.appimage_listing().replace(
            "squashfs-root/usr/bin/ordonnanzd\n", "squashfs-root/usr/bin/other\n"
        )
        with patch.object(subprocess, "check_output", return_value=missing):
            with self.assertRaisesRegex(ValueError, "ordonnanzd"):
                release.validate_appimage(image)

    def test_wrong_architecture(self):
        with patch.object(subprocess, "check_output", return_value="host: x86_64-apple-darwin"):
            with self.assertRaisesRegex(ValueError, "architecture"):
                release.stage("macos", "aarch64")

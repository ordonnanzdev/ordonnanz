"""Verify that the native Linux release cannot omit or substitute a package."""

import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import linux_release


class LinuxReleaseTests(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.packages = []
        for target in linux_release.targets():
            path = self.directory / linux_release.filename(target["distro"], target["arch"], "0.1.0")
            data = path.name.encode("ascii")
            path.write_bytes(data)
            path.with_name(path.name + ".sha256").write_text(
                f"{hashlib.sha256(data).hexdigest()}  {path.name}\n", encoding="ascii")
            self.packages.append(path)

    @patch.object(linux_release, "git", return_value="a" * 40)
    @patch.object(linux_release, "version", return_value="0.1.0")
    def test_complete_native_matrix_emits_installers_and_checked_manifest(self, _, __):
        linux_release.assemble(self.directory)
        manifest = json.loads((self.directory / "manifest.json").read_text())
        self.assertEqual(len(manifest["packages"]), 15)
        self.assertEqual({package["name"] for package in manifest["packages"]},
                         {path.name for path in self.packages})
        self.assertEqual(manifest["status"], "unsigned-candidate")
        self.assertFalse(list(self.directory.glob("*.sha256")))

    @patch.object(linux_release, "version", return_value="0.1.0")
    def test_missing_native_package_fails(self, _):
        self.packages[0].unlink()
        with self.assertRaisesRegex(ValueError, "Missing or unexpected"):
            linux_release.assemble(self.directory)

    @patch.object(linux_release, "version", return_value="0.1.0")
    def test_changed_native_package_fails(self, _):
        self.packages[-1].write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "checksum mismatch"):
            linux_release.assemble(self.directory)

"""Exercise the actual installer archive step against an isolated home."""

import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import zipfile


@unittest.skipUnless(sys.platform == "darwin", "needs macOS ditto")
class PreviousVersionTests(unittest.TestCase):
    def test_two_upgrades_keep_one_zip_and_a_failed_archive_preserves_it(self):
        script = Path(__file__).parent / "scripts/archive-previous"
        with tempfile.TemporaryDirectory() as folder:
            home = Path(folder)
            apps = home / "Applications"
            app = apps / "ordonnanz.app"
            app.mkdir(parents=True)
            archive = home / "Library/Application Support/org.ordonnanz.desktop/Previous.noindex/ordonnanz.app.zip"
            for version in (b"first", b"second"):
                (app / "version").write_bytes(version)
                subprocess.run(["/bin/sh", script, app], env=dict(os.environ, HOME=folder), check=True)
                self.assertEqual(list(apps.iterdir()), [app])
                self.assertEqual(list(archive.parent.iterdir()), [archive])
                with zipfile.ZipFile(archive) as saved:
                    self.assertEqual(saved.read("ordonnanz.app/version"), version)
            result = subprocess.run(["/bin/sh", script, home / "missing.app"],
                                    env=dict(os.environ, HOME=folder), capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(list(archive.parent.iterdir()), [archive])
            with zipfile.ZipFile(archive) as saved:
                self.assertEqual(saved.read("ordonnanz.app/version"), b"second")

"""Simulate installer failures without touching the host installation."""

import hashlib
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import live_update


class LiveUpdateTests(unittest.TestCase):
    def exercise(self, denied=None, failure=False):
        calls = []
        ids = set()

        def run(argv, **kwargs):
            self.assertTrue(kwargs["check"])
            self.assertEqual(argv[:2], ["cli", "live-update"])
            ids.add(argv[2])
            calls.append(argv[3])
            if argv[3] == denied:
                raise subprocess.CalledProcessError(1, argv)

        def install():
            calls.append("install")
            if failure:
                raise ValueError("simulated failure")

        with patch.object(subprocess, "run", run):
            if denied or failure:
                with self.assertRaises((ValueError, subprocess.CalledProcessError)):
                    live_update.handoff("cli", install, "0.1.0")
            else:
                live_update.handoff("cli", install, "0.1.0")
        self.assertEqual(len(ids), 1)
        return calls

    def test_equal_version(self):
        self.assertEqual(self.exercise(), ["prepare", "install", "0.1.0"])

    def test_refused_prepare_never_installs(self):
        self.assertEqual(self.exercise("prepare"), ["prepare"])

    def test_install_failure_aborts(self):
        self.assertEqual(self.exercise(failure=True), ["prepare", "install", "abort"])

    def test_failed_probe_aborts(self):
        self.assertEqual(self.exercise("0.1.0"), ["prepare", "install", "0.1.0", "abort"])

    def test_prepare_timeout_cancels_the_same_transaction_without_installing(self):
        install = unittest.mock.Mock()
        with patch.object(subprocess, "run", side_effect=[
            subprocess.TimeoutExpired("prepare", 35), None
        ]) as run:
            with self.assertRaises(subprocess.TimeoutExpired):
                live_update.handoff("cli", install, "0.1.0")
        install.assert_not_called()
        commands = [call.args[0] for call in run.call_args_list]
        self.assertEqual([cmd[-1] for cmd in commands], ["prepare", "abort"])
        self.assertEqual(commands[0][2], commands[1][2])

    def test_digest_mismatch(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "worker"
            path.write_bytes(b"first")
            expected = hashlib.sha256(b"first").hexdigest()
            live_update.verify(path, expected)
            path.write_bytes(b"next")
            with self.assertRaises(ValueError):
                live_update.verify(path, expected)

    def test_native_commands(self):
        command = live_update.install_command
        for platform, extension, program in [
            ("darwin", ".pkg", "/usr/bin/osascript"),
            ("linux", ".deb", "/usr/bin/dpkg"),
            ("linux", ".rpm", "/usr/bin/rpm"),
            ("linux", ".pkg.tar.zst", "/usr/bin/pacman"),
        ]:
            package = Path("test file" + extension)
            argv = command(platform, package)
            self.assertIn(program, argv)
            self.assertEqual(argv[-1], str(package))
        script = command("win32", Path("test.exe"))[-1]
        self.assertIn("Live Update 1", script)
        self.assertIn("'/LIVE'", script)
        with self.assertRaises(ValueError):
            command("win32", Path("old.msi"))

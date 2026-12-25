"""Exercise the local macOS update helper without opening Installer."""

import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


SOURCE = Path(__file__).parent / "update-installer.sh"


@unittest.skipUnless(sys.platform == "darwin", "uses macOS xattr")
class UpdateInstallerTests(unittest.TestCase):
    def run_script(self, folder, *args):
        script = Path(folder) / "update-installer.sh"
        shutil.copyfile(SOURCE, script)
        return subprocess.run(
            ["/bin/bash", str(script), *args],
            cwd=folder,
            text=True,
            capture_output=True,
        )

    def test_prepare_only_verifies_package_and_removes_quarantine(self):
        with tempfile.TemporaryDirectory() as folder:
            package = Path(folder) / "ordonnanz-0.1.0-macos-arm64-unsigned.pkg"
            package.write_bytes(b"synthetic package")
            digest = hashlib.sha256(b"synthetic package").hexdigest()
            (Path(folder) / "SHA256SUMS.txt").write_text(
                f"{digest}  {package.name}\n", encoding="utf-8"
            )
            subprocess.run(
                ["/usr/bin/xattr", "-w", "com.apple.quarantine",
                 "0081;00000000;Safari;", str(package)],
                check=True,
            )
            result = self.run_script(folder, "--prepare-only")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn(f"Verified SHA-256 for {package.name}.", result.stdout)
            self.assertIn("Removed the macOS quarantine flag", result.stdout)
            self.assertIn("The installer is ready to open.", result.stdout)
            attributes = subprocess.run(
                ["/usr/bin/xattr", str(package)], text=True, capture_output=True, check=True
            ).stdout
            self.assertNotIn("com.apple.quarantine", attributes.splitlines())

    def test_rejects_a_checksum_mismatch_before_opening(self):
        with tempfile.TemporaryDirectory() as folder:
            package = Path(folder) / "ordonnanz-0.1.0-macos-arm64-unsigned.pkg"
            package.write_bytes(b"tampered package")
            (Path(folder) / "SHA256SUMS.txt").write_text(
                f"{'0' * 64}  {package.name}\n", encoding="utf-8"
            )
            result = self.run_script(folder, "--prepare-only")
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("Checksum mismatch", result.stderr)
            self.assertNotIn("ready to open", result.stdout)

    def test_reports_a_missing_installer(self):
        with tempfile.TemporaryDirectory() as folder:
            result = self.run_script(folder, "--prepare-only")
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("No Ordonnanz macOS PKG found", result.stderr)

    def test_help_prints_usage_without_touching_the_host(self):
        with tempfile.TemporaryDirectory() as folder:
            result = self.run_script(folder, "--help")
        self.assertEqual(result.returncode, 0)
        self.assertIn("Usage:", result.stderr)
        self.assertIn("--prepare-only", result.stderr)
        self.assertIn("Live Update", result.stderr)

    def live_harness(self, root, version="0.1.0", fail_prepare=False, install_result=0,
                     fail_promote=False):
        app = root / "app"
        binaries = app / "Contents/MacOS"
        binaries.mkdir(parents=True)
        info = app / "Contents/Info.plist"
        info.write_text(
            f'<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict>'
            f'<key>CFBundleShortVersionString</key><string>{version}</string></dict></plist>',
            encoding="utf-8",
        )
        calls = root / "calls.log"
        calls.write_text("", encoding="utf-8")
        cli = binaries / "ordonnanz"
        cli.write_text(
            "#!/bin/bash\n"
            'if [[ "$1" == "--help" ]]; then printf "  live-update  Coordinate\\n"; exit 0; fi\n'
            'if [[ "$1" == "status" ]]; then printf "state: active\\n"; exit 0; fi\n'
            'if [[ "$1" == "live-update" ]]; then\n'
            '  printf "%s\\n" "$3" >> "$CALL_LOG"\n'
            f'  if [[ "$3" == "prepare" && "{int(fail_prepare)}" == 1 ]]; then exit 1; fi\n'
            f'  if [[ "$3" == "0.2.0" && "{int(fail_promote)}" == 1 ]]; then exit 1; fi\n'
            "  exit 0\n"
            "fi\n"
            "exit 1\n",
            encoding="utf-8",
        )
        os.chmod(cli, 0o755)
        package = root / "ordonnanz-0.1.0-macos-arm64-unsigned.pkg"
        package.write_bytes(b"synthetic package")
        marker = root / "marker"
        marker.mkdir()
        (marker / "desktop").write_text("", encoding="utf-8")
        (marker / "daemon").write_text("", encoding="utf-8")
        new_info = root / "new.plist"
        new_info.write_text(
            '<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict>'
            "<key>CFBundleShortVersionString</key><string>0.2.0</string></dict></plist>",
            encoding="utf-8",
        )
        harness = root / "harness.sh"
        harness.write_text(
            "#!/bin/bash\n"
            "set -euo pipefail\n"
            'source "$1"\n'
            'shift\n'
            "verify_checksum() { :; }\n"
            "prepare_quarantine() { :; }\n"
            "hash_file() {\n"
            '  if [[ -f "$MARKER/installed" ]]; then echo "new"; else echo "old"; fi\n'
            "}\n"
            "receipt_time() {\n"
            '  if [[ -f "$MARKER/installed" ]]; then echo 2; else echo 1; fi\n'
            "}\n"
            "running_pids() {\n"
            '  if [[ "$1" == "$desktop_bin" && "${2:-}" == "--native-surfaces-agent" ]]; then\n'
            '    if [[ -f "$MARKER/desktop" ]]; then echo 111; fi\n'
            '  elif [[ "$1" == "$daemon_bin" ]]; then\n'
            '    if [[ -f "$MARKER/daemon" ]]; then echo 222; fi\n'
            "  fi\n"
            "}\n"
            "agent_running() { return 0; }\n"
            "open_installer_wait() {\n"
            '  printf "installer\\n" >> "$CALL_LOG"\n'
            '  if [[ "$INSTALL_RESULT" != 0 ]]; then return "$INSTALL_RESULT"; fi\n'
            '  cp "$NEW_PLIST" "$app_dir/Contents/Info.plist"\n'
            '  touch "$MARKER/installed"\n'
            "}\n"
            "close_running_desktop() {\n"
            '  printf "close-desktop\\n" >> "$CALL_LOG"\n'
            '  rm -f "$MARKER/desktop"\n'
            '  if [[ "${REMOVE_DAEMON_ON_CLOSE:-0}" == 1 ]]; then rm -f "$MARKER/daemon"; fi\n'
            "  return 0\n"
            "}\n"
            "open_app() { printf \"open-app\\n\" >> \"$CALL_LOG\"; return 0; }\n"
            'main "$@"\n',
            encoding="utf-8",
        )
        env = dict(
            os.environ,
            ORDONNANZ_APP=str(app),
            CALL_LOG=str(calls),
            MARKER=str(marker),
            NEW_PLIST=str(new_info),
            INSTALL_RESULT=str(install_result),
            REMOVE_DAEMON_ON_CLOSE="0",
        )
        return harness, package, calls, env

    def test_live_update_prepares_promotes_and_reopens_without_disconnect(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            harness, package, calls, env = self.live_harness(root)
            result = subprocess.run(
                ["/bin/bash", str(harness), str(SOURCE), str(package)],
                env=env, text=True, capture_output=True,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(
                calls.read_text(encoding="utf-8").splitlines(),
                ["prepare", "installer", "0.2.0", "close-desktop", "open-app"],
            )
            self.assertIn("Prepared Live Update", result.stdout)
            self.assertIn("The active connection stayed up during the update.", result.stdout)

    def test_live_update_refusal_falls_back_to_closing_the_app(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            harness, package, calls, env = self.live_harness(root, fail_prepare=True)
            env["REMOVE_DAEMON_ON_CLOSE"] = "1"
            result = subprocess.run(
                ["/bin/bash", str(harness), str(SOURCE), str(package)],
                env=env, text=True, capture_output=True,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(
                calls.read_text(encoding="utf-8").splitlines(),
                ["prepare", "abort", "close-desktop", "installer", "open-app"],
            )
            self.assertIn("for a standard update", result.stdout)

    def test_live_update_cancel_aborts_and_leaves_the_running_app(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            harness, package, calls, env = self.live_harness(root, install_result=1)
            result = subprocess.run(
                ["/bin/bash", str(harness), str(SOURCE), str(package)],
                env=env, text=True, capture_output=True,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(
                calls.read_text(encoding="utf-8").splitlines(),
                ["prepare", "installer", "abort"],
            )
            self.assertIn("left unchanged", result.stderr)

    def test_failed_live_promotion_aborts_and_reopens_the_updated_app(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            harness, package, calls, env = self.live_harness(root, fail_promote=True)
            result = subprocess.run(
                ["/bin/bash", str(harness), str(SOURCE), str(package)],
                env=env, text=True, capture_output=True,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(
                calls.read_text(encoding="utf-8").splitlines(),
                ["prepare", "installer", "0.2.0", "abort", "close-desktop", "open-app"],
            )
            self.assertIn("could not promote", result.stderr)


if __name__ == "__main__":
    unittest.main()

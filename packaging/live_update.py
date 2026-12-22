"""Install a reviewed local build while the current user owns an active TUN."""

import argparse
import hashlib
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import tempfile


def verify(path, expected):
    with path.open("rb") as stream:
        actual = hashlib.file_digest(stream, "sha256").hexdigest()
    if not secrets.compare_digest(actual, expected.lower()):
        raise ValueError("Build digest mismatch")


def install_command(platform, package):
    if platform == "darwin" and package.suffix == ".pkg":
        return ["/usr/bin/osascript", "-e", "on run argv", "-e",
                'do shell script "/usr/sbin/installer -pkg " & quoted form of (item 1 of argv) & " -target /" with administrator privileges',
                "-e", "end run", str(package)]
    if platform == "linux" and package.name.endswith(".pkg.tar.zst"):
        return ["/usr/bin/pkexec", "/usr/bin/pacman", "-U", str(package)]
    if platform == "linux" and package.suffix in (".deb", ".rpm"):
        tool = (["/usr/bin/dpkg", "--install"] if package.suffix == ".deb" else
                ["/usr/bin/rpm", "--upgrade", "--replacepkgs"])
        return ["/usr/bin/pkexec", *tool, str(package)]
    if platform == "win32" and package.suffix == ".exe":
        return [r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                "-NoProfile", "-NonInteractive", "-Command", r"""
$ErrorActionPreference = 'Stop'
$file = $env:ORDONNANZ_LOCAL_PACKAGE
$stream = [IO.File]::Open($file, 'Open', 'Read', 'Read')
try {
    if ((Get-FileHash -InputStream $stream).Hash -ne $env:ORDONNANZ_LOCAL_DIGEST) { throw 'Digest mismatch' }
    if ([Diagnostics.FileVersionInfo]::GetVersionInfo($file).FileDescription -ne 'ordonnanz VPN client installer (Live Update 1)') { throw 'Unsupported installer' }
    $process = Start-Process -FilePath $file -ArgumentList @('/S','/LIVE') -Verb RunAs -Wait -PassThru
    if ($process.ExitCode -ne 0) { throw 'Install failed' }
} finally { $stream.Dispose() }
"""]
    raise ValueError("Unsupported local installer")


def handoff(cli, install, version):
    transaction = secrets.token_hex(16)

    def transition(action):
        subprocess.run([str(cli), "live-update", transaction, action], check=True, timeout=35)

    try:
        transition("prepare")
    except (subprocess.TimeoutExpired, KeyboardInterrupt):
        # The daemon may already have switched before the CLI lost its reply.
        try:
            transition("abort")
        except (OSError, subprocess.SubprocessError):
            print("Cancellation unconfirmed. Check the tunnel before retrying.", file=sys.stderr)
        raise
    try:
        install()
        transition(version)
    except BaseException:
        transition("abort")
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("package", type=Path)
    parser.add_argument("--version", required=True)
    parser.add_argument("--sha256", required=True, help="Reviewed package SHA-256")
    parser.add_argument("--daemon-sha256", required=True, help="Packaged daemon SHA-256")
    args = parser.parse_args()
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", args.version) or len(args.version) > 54:
        parser.error("Expected a numeric three-part version")
    for value in (args.sha256, args.daemon_sha256):
        if not re.fullmatch("[0-9a-fA-F]{64}", value):
            parser.error("Expected a SHA-256 digest")
    if sys.platform == "win32":
        folder = Path(os.environ.get("ProgramW6432") or os.environ["ProgramFiles"]) / "Ordonnanz"
        suffix = ".exe"
    else:
        folder = Path("/Applications/ordonnanz.app/Contents/MacOS" if sys.platform == "darwin"
                      else "/usr/bin")
        suffix = ""
    with tempfile.TemporaryDirectory(prefix="ordonnanz-live-") as directory:
        stage = Path(directory)
        extension = ".pkg.tar.zst" if args.package.name.endswith(".pkg.tar.zst") else args.package.suffix
        package = stage / ("package" + extension)
        command = install_command(sys.platform, package)
        shutil.copyfile(args.package, package)
        verify(package, args.sha256)
        cli = stage / ("ordonnanz" + suffix)
        shutil.copy(folder / cli.name, cli)

        def install():
            verify(package, args.sha256)
            env = dict(os.environ, ORDONNANZ_LOCAL_PACKAGE=str(package),
                       ORDONNANZ_LOCAL_DIGEST=args.sha256)
            subprocess.run(command, env=env, check=True)
            verify(folder / ("ordonnanzd" + suffix), args.daemon_sha256)

        handoff(cli, install, args.version)
        print("Installed worker verified. The current desktop and packet owner remain running.")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, subprocess.SubprocessError):
        sys.exit("Live update failed. Check the installed files and active tunnel before retrying.")

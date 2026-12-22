#!/usr/bin/env python3
"""First installation only. Use the desktop live updater for existing installations."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import tempfile
from urllib import parse, request


def detect(release, machine):
    arch = {"amd64": "x86_64", "x86_64": "x86_64", "arm64": "aarch64",
            "aarch64": "aarch64"}.get(machine.lower())
    if not arch:
        raise ValueError("Unsupported CPU")
    for distro in [release["ID"], *release.get("ID_LIKE", "").split()]:
        if distro in ("debian", "ubuntu", "linuxmint"):
            return arch, "deb", "apt-get"
        if distro in ("suse", "opensuse", "opensuse-leap", "opensuse-tumbleweed"):
            return arch, "rpm", "zypper"
        if distro in ("fedora", "centos", "rhel", "rocky", "almalinux"):
            return arch, "rpm", "dnf"
    raise ValueError("No desktop package for this distribution")


class DirectOnly(request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        raise ValueError("Redirects are disabled")


def https(url):
    parts = parse.urlsplit(url)
    if (len(url) > 512 or parts.scheme != "https" or not parts.hostname or
            parts.username is not None or any(c in url for c in "?#\\") or
            not re.fullmatch(r"[!-~]+", url)):
        raise ValueError("Expected a direct HTTPS URL")
    return url


def download(url, path, limit):
    digest = hashlib.sha256()
    with request.build_opener(DirectOnly).open(https(url), timeout=30) as response, path.open("xb") as out:
        if response.status != 200:
            raise ValueError("Download incomplete")
        while chunk := response.read(65536):
            limit -= len(chunk)
            if limit < 0:
                raise ValueError("Download exceeds size limit")
            digest.update(chunk)
            out.write(chunk)
    return digest.hexdigest()


def verify(data, key, arch, ext, folder):
    if not isinstance(data, dict):
        raise ValueError("Expected an update manifest")
    fields = ("version", "channel", "target", "url", "sha256", "notes")
    data.setdefault("notes", "")
    if (set(data) != {*fields, "schema_version", "signature"} or
            any(not isinstance(data[k], str) for k in (*fields, "signature")) or
            data["schema_version"] != 2 or data["channel"] != "stable" or
            data["target"] != "linux-" + arch or
            not re.fullmatch(r"(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}", data["version"]) or
            not https(data["url"]).endswith("." + ext) or
            not re.fullmatch("[a-fA-F0-9]{64}", data["sha256"]) or
            not re.fullmatch("[a-fA-F0-9]{128}", data["signature"]) or
            not re.fullmatch("[a-fA-F0-9]{64}", key)):
        raise ValueError("Invalid manifest, package target or release key")
    payload = "schema=2" + "".join(f"\n{k}={data[k]}" for k in fields)
    (folder / "payload").write_bytes(payload.encode())
    (folder / "signature").write_bytes(bytes.fromhex(data["signature"]))
    (folder / "public.der").write_bytes(bytes.fromhex("302a300506032b6570032100" + key))
    subprocess.run(["openssl", "pkeyutl", "-verify", "-pubin", "-keyform", "DER",
                    "-inkey", "public.der", "-rawin", "-in", "payload", "-sigfile", "signature"],
                   cwd=folder, check=True, capture_output=True)


def first_install():
    if any(Path("/usr/bin", name).exists() for name in ("ordonnanz-desktop", "ordonnanzd")):
        raise ValueError("Existing installation detected. Use Live Update.")
    for proc in Path("/proc").glob("[0-9]*/comm"):
        try:
            if proc.read_bytes().strip() in (b"ordonnanzd", b"ordonnanz-deskt"):
                raise ValueError("Running core or desktop detected. Use Live Update.")
        except FileNotFoundError:
            continue


def install(target, feed, key, folder):
    arch, ext, manager = target
    first_install()
    manifest = folder / "manifest"
    download(f"{https(feed).rstrip('/')}/{ext}/stable/linux-{arch}.json", manifest, 32768)
    data = json.loads(manifest.read_bytes())
    verify(data, key, arch, ext, folder)
    package = folder / ("ordonnanz." + ext)
    if download(data["url"], package, 1 << 30) != data["sha256"].lower():
        raise ValueError("Package checksum mismatch")
    if ext == "deb":
        cpu = {"aarch64": "arm64", "x86_64": "amd64"}[arch]
        command = ["/usr/bin/dpkg-deb", "-f", str(package), "Architecture"]
        listing = ["/usr/bin/dpkg-deb", "-c", str(package)]
    else:
        cpu = arch
        command = ["/usr/bin/rpm", "-qp", "--qf", "%{ARCH}", str(package)]
        listing = ["/usr/bin/rpm", "-qpl", str(package)]
    if subprocess.check_output(command).strip() != cpu.encode():
        raise ValueError("Wrong package architecture")
    files = subprocess.check_output(listing).splitlines()
    for binary in (b"bin/ordonnanz-desktop", b"bin/ordonnanzd", b"libexec/ordonnanz-helper"):
        if not any(line.endswith(b"/usr/" + binary) for line in files):
            raise ValueError("Incomplete desktop package")
    if input(f"Install ordonnanz {data['version']} with {manager}? [y/N] ").lower() != "y":
        return
    first_install()
    subprocess.run(["/usr/bin/sudo", "/usr/bin/" + manager, "install", str(package)], check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--detect", action="store_true", help="Identify the package offline")
    parser.add_argument("--feed", default=os.getenv("ORDONNANZ_UPDATE_FEED"))
    parser.add_argument("--public-key", default=os.getenv("ORDONNANZ_UPDATE_PUBLIC_KEY"))
    args = parser.parse_args()
    if sys.platform != "linux":
        parser.error("Linux is required")
    target = detect(platform.freedesktop_os_release(), platform.machine())
    print("ordonnanz", *target)
    if args.detect:
        return
    if not args.feed or not args.public_key:
        parser.error("Provide a trusted feed and independently pinned release key")
    if os.geteuid() == 0:
        parser.error("Run as a regular user. Only the package manager needs sudo.")
    with tempfile.TemporaryDirectory(dir="/tmp") as directory:
        install(target, args.feed, args.public_key, Path(directory))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, OSError, subprocess.SubprocessError, EOFError) as error:
        sys.exit(str(error) if isinstance(error, ValueError) else
                 "Setup failed. Check the feed, signature, OpenSSL 3 and package manager.")

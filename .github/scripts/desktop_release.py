"""Validate release inputs and assemble the exact desktop candidate set."""

import datetime
import hashlib
import json
import mmap
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tomllib

FORMATS = {"linux": ("deb", "rpm", "AppImage"), "macos": ("pkg",), "windows": ("exe",)}
ARCHES = ("x86_64", "aarch64")
# macOS runner jobs are temporarily disabled while macOS candidates are built
# locally. Keep the staging logic below so the macOS group can be re-enabled.
PACKAGE_GROUPS = {"all": ("linux", "windows"), "windows": ("windows",), "linux": ("linux",)}
RUNNERS = {
    "linux": ("ubuntu-24.04", "ubuntu-24.04-arm"),
    "macos": ("macos-15", "macos-15"),
    "windows": ("windows-2025", "windows-11-arm"),
}
RUST_TARGETS = {
    ("linux", "x86_64"): "x86_64-unknown-linux-gnu",
    ("linux", "aarch64"): "aarch64-unknown-linux-gnu",
    ("macos", "x86_64"): "x86_64-apple-darwin",
    ("macos", "aarch64"): "aarch64-apple-darwin",
    ("windows", "x86_64"): "x86_64-pc-windows-msvc",
    ("windows", "aarch64"): "aarch64-pc-windows-msvc",
}
CROSS_TARGETS = {("macos", "x86_64"): "x86_64-apple-darwin"}
TAURI_BUNDLES = {"linux": "deb,rpm,appimage", "macos": "app", "windows": "nsis"}
FOLDERS = {"exe": "nsis", "pkg": "", "AppImage": "appimage"}
BINARIES = ("ordonnanz", "ordonnanzd", "ordonnanz-helper", "ordonnanz-server",
            "ordonnanz-mcp", "ordonnanz-desktop")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def git(*args):
    return subprocess.check_output(["git", *args], text=True).strip()


def version():
    value = tomllib.loads(Path("Cargo.toml").read_text())["workspace"]["package"]["version"]
    require(re.fullmatch(r"(?:0|[1-9]\d*)(?:\.(?:0|[1-9]\d*)){2}", value, re.ASCII),
            "Expected a stable three-part workspace version")
    return value


def validate_ref(ref, sha):
    v = version()
    require(git("rev-parse", "HEAD") == sha, "Checkout does not match the event")
    if ref == "refs/heads/main":
        return
    require(ref == f"refs/tags/v{v}", "Tag and workspace version must match")
    require(git("cat-file", "-t", ref) == "tag", "Expected an annotated tag")
    require(git("rev-parse", ref + "^{commit}") == sha, "Tag target changed")
    subprocess.run(["git", "merge-base", "--is-ancestor", sha, "origin/main"], check=True)
    sections = re.split(r"(?m)(?=^## )", Path("CHANGELOG.md").read_text(encoding="utf-8"))
    entries = [s.strip() for s in sections if s.startswith(f"## [{v}] ")]
    require(len(entries) == 1, "Expected one dated changelog entry")
    heading, _, body = entries[0].partition("\n")
    date = re.fullmatch(r"## \[" + re.escape(v) + r"\] - (\d{4}-\d{2}-\d{2})", heading)
    require(date and body.strip(), "Expected a dated, nonempty release section")
    datetime.date.fromisoformat(date[1])
    message = git("for-each-ref", "--format=%(contents)", ref)
    message = re.split(r"(?m)^-----BEGIN (?:PGP |SSH )?SIGNATURE-----", message)[0].strip()
    require(message == entries[0], "Tag message must equal the changelog section")


def validate_components():
    v = version()
    for path in ("packaging/artifacts.json", "apps/ordonnanz-desktop/tauri.conf.json",
                 "ui/desktop/package.json", "ui/desktop/package-lock.json"):
        require(json.loads(Path(path).read_text())["version"] == v, f"Version mismatch in {path}")
    packages = tomllib.loads(Path("Cargo.lock").read_text())["package"]
    local = [p for p in packages if "source" not in p and p["name"].startswith("ordonnanz-")]
    require(local and all(p["version"] == v for p in local), "Cargo.lock version mismatch")
    pins = subprocess.check_output(["git", "submodule", "status", "--recursive"], text=True)
    entries = pins.splitlines()
    require(len(entries) == 3 and all(line.startswith(" ") for line in entries)
            and {line.split()[1] for line in entries} == {"docs", "website", "editors"},
            "Invalid component pins")


def filenames(system, arch, v):
    require(arch in ARCHES and system in FORMATS, "Unknown target")
    return [f"ordonnanz-{v}-{system}-{arch}.{ext}" for ext in FORMATS[system]]


def build_matrix(group):
    require(group in PACKAGE_GROUPS, "Unknown desktop package group")
    include = []
    for system in PACKAGE_GROUPS[group]:
        for arch, runner in zip(ARCHES, RUNNERS[system], strict=True):
            cross_target = CROSS_TARGETS.get((system, arch), "")
            bundle = (f"target/{cross_target}/release/bundle" if cross_target
                      else "target/release/bundle")
            include.append({
                "runner": runner,
                "system": system,
                "arch": arch,
                "bundles": TAURI_BUNDLES[system],
                "rust_target": RUST_TARGETS[(system, arch)],
                "target": cross_target,
                "bundle": bundle,
            })
    return {"include": include}


def digest(path):
    require(path.is_file() and not path.is_symlink() and path.stat().st_size, "Invalid package")
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def squashfs_offset(path):
    with path.open("rb") as stream, mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as image:
        offset = image.find(b"hsqs")
        while offset != -1 and offset + 96 <= len(image):
            (_, inodes, _, block, _, compression, block_log, _, _, major, minor,
             _, used) = struct.unpack_from("<5I6H2Q", image, offset)
            if (
                (major, minor) == (4, 0)
                and inodes > 0
                and 1 <= compression <= 6
                and 12 <= block_log <= 20
                and (1 << block_log) == block
                and 96 <= used <= len(image) - offset
            ):
                return offset
            offset = image.find(b"hsqs", offset + 1)
    raise ValueError(f"{path.name}: SquashFS header not found")


def appimage_entries(path):
    offset = squashfs_offset(path)
    listing = subprocess.check_output(
        ["unsquashfs", "-offset", str(offset), "-ll", str(path.resolve())], text=True
    )
    entries = {}
    for line in listing.splitlines():
        marker = " squashfs-root"
        index = line.find(marker)
        if index == -1:
            continue
        mode = line.split(None, 1)[0]
        name = line[index + len(marker):].split(" -> ", 1)[0].strip() or "/"
        entries[name] = mode
    return entries


def validate_appimage(path):
    entries = appimage_entries(path)
    required = {
        "/usr/bin/ordonnanz-desktop": "executable",
        "/usr/bin/ordonnanz": "executable",
        "/usr/bin/ordonnanzd": "executable",
        "/usr/bin/ordonnanz-server": "executable",
        "/usr/bin/ordonnanz-mcp": "executable",
        "/usr/libexec/ordonnanz-helper": "executable",
        "/usr/share/applications/ordonnanz.desktop": "file",
        "/usr/share/metainfo/org.ordonnanz.desktop.metainfo.xml": "file",
        "/usr/lib/systemd/system/ordonnanz-helper.service": "file",
        "/usr/lib/systemd/user/ordonnanzd.service": "file",
        "/usr/share/polkit-1/actions/org.ordonnanz.Helper1.policy": "file",
        "/usr/share/polkit-1/rules.d/50-ordonnanz-helper.rules": "file",
    }
    for name, kind in required.items():
        mode = entries.get(name)
        require(mode is not None, f"AppImage missing {name}")
        if kind == "executable":
            require(mode.startswith("-") and len(mode) > 3 and mode[3] == "x",
                    f"AppImage {name} is not executable")
        else:
            require(mode.startswith("-"), f"AppImage {name} must be a regular file")


def stage(system, arch, bundle=Path("target/release/bundle")):
    v = version()
    host = subprocess.check_output(["rustc", "-vV"], text=True)
    triple = arch + {"linux": "-unknown-linux-gnu", "macos": "-apple-darwin",
                     "windows": "-pc-windows-msvc"}[system]
    allowed = {triple}
    if system == "macos" and arch == "x86_64":
        allowed.add("aarch64-apple-darwin")
    require(any(f"host: {candidate}" in host.splitlines() for candidate in allowed),
            "Runner architecture mismatch")
    bundle = Path(bundle)
    output = Path("candidate")
    output.mkdir()
    if system == "macos":
        binary = bundle / "macos" / "ordonnanz.app" / "Contents" / "MacOS" / "ordonnanz-desktop"
        require(binary.is_file(), "Missing macOS desktop executable")
        archs = subprocess.check_output(["lipo", "-archs", str(binary)], text=True).split()
        expected = "arm64" if arch == "aarch64" else "x86_64"
        require(archs == [expected], f"macOS executable architecture must be {expected}")
    for ext, name in zip(FORMATS[system], filenames(system, arch, v), strict=True):
        folder = FOLDERS.get(ext, ext)
        files = list((bundle / folder).glob(f"*.{ext}"))
        require(len(files) == 1 and v in files[0].name, f"Missing or ambiguous {ext} output")
        src = files[0]
        if system == "linux":
            if ext == "AppImage":
                validate_appimage(src)
            else:
                cmd = ["dpkg-deb", "--contents"] if ext == "deb" else ["rpm", "-qplv"]
                listing = subprocess.check_output([*cmd, src], text=True)
                paths = {
                    "/" + line.rsplit(None, 1)[-1].lstrip("./")
                    for line in listing.splitlines()
                    if line.startswith("-rwx") and line.rsplit(None, 1)[-1].strip()
                }
                for binary in BINARIES:
                    prefix = "libexec" if binary == "ordonnanz-helper" else "bin"
                    require(f"/usr/{prefix}/{binary}" in paths,
                            f"Missing executable {binary} in {ext} package")
                require("ordonnanz-helper.service" in listing and "Helper1.policy" in listing,
                        "Missing Linux helper integration")
        if system == "windows":
            listing = subprocess.check_output(["7z", "l", "-slt", src], text=True)
            require("Path = $PLUGINSDIR/live-swap.ps1" in listing.replace("\\", "/").splitlines(),
                    "Missing Windows live installer")
            require("Path = $PLUGINSDIR/setup-session.ps1" in listing.replace("\\", "/").splitlines(),
                    "Missing Windows session management")
            for item in [*(b + ".exe" for b in BINARIES), "wintun.dll", "configure-path.ps1",
                         "wintun-LICENSE.txt"]:
                require(f"Path = {item}" in listing.splitlines(), f"Missing {item}")
        checksum = digest(src)
        shutil.copyfile(src, output / name)
        (output / (name + ".sha256")).write_bytes(f"{checksum}  {name}\n".encode())


def assemble(folder, v, sha, group="all"):
    require(group in PACKAGE_GROUPS, "Unknown desktop package group")
    expected = sorted(name for system in PACKAGE_GROUPS[group] for arch in ARCHES
                      for name in filenames(system, arch, v))
    require({p.name for p in folder.iterdir()} == set(expected + [n + ".sha256" for n in expected]),
            "Unexpected or incomplete matrix outputs")
    records, checksums = [], []
    for name in expected:
        path = folder / name
        checksum = digest(path)
        line = f"{checksum}  {name}\n"
        sidecar = folder / (name + ".sha256")
        require(not sidecar.is_symlink() and sidecar.read_bytes() == line.encode(),
                f"Checksum mismatch for {name}")
        records.append(dict(name=name, size=path.stat().st_size, sha256=checksum))
        checksums.append(line)
    for name in expected:
        (folder / (name + ".sha256")).unlink()
    (folder / "SHA256SUMS").write_bytes("".join(checksums).encode())
    manifest = dict(version=v, commit=sha, status="unsigned-candidate", group=group, packages=records)
    (folder / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    command = sys.argv[1]
    if command == "ref":
        validate_ref(os.environ["GITHUB_REF"], os.environ["GITHUB_SHA"])
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
            print("version=" + version(), file=output)
            print("epoch=" + git("show", "-s", "--format=%ct", "HEAD"), file=output)
    elif command == "components":
        validate_components()
    elif command == "matrix":
        print(json.dumps(build_matrix(sys.argv[2]), separators=(",", ":")))
    elif command == "stage" and 2 <= len(sys.argv[2:]) <= 3:
        arguments = sys.argv[2:]
        bundle = arguments[2] if len(arguments) == 3 else "target/release/bundle"
        stage(arguments[0], arguments[1], Path(bundle))
    elif command == "assemble":
        group = sys.argv[2] if len(sys.argv) > 2 else "all"
        assemble(Path("candidate"), version(), os.environ["GITHUB_SHA"], group)
    else:
        raise SystemExit("Unknown release command")

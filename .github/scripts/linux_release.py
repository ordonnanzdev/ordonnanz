"""Stage native Linux packages and require every configured candidate at assembly."""

import json
import os
from pathlib import Path
import shutil
import sys

from desktop_release import digest, git, require, version


DISTROS = {
    "debian": ("deb", "debian:12@sha256:b67460dbc208490b4a9bc304fbf64bdbba683ac535343686e2fe5639eeffd9e6"),
    "ubuntu": ("deb", "ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09"),
    "fedora": ("rpm", "fedora:43@sha256:f01112b9a1f1d0504ad962d9adfa401425033f8ab067e0a821904ebdde5b8ca5"),
    "rocky": ("rpm", "rockylinux:9@sha256:03303863808e9cd79f0c58c833db3e5f9cde9f2abe16804a267b05dc54af86e4"),
    "opensuse-leap": ("rpm", "opensuse/leap:16.0@sha256:709fcfbedc4c14104f43dfcdf601342d947c25051c8f9242bbff7d08965b52b4"),
    "opensuse": ("rpm", "opensuse/tumbleweed@sha256:ac37b47f9535e391fb7cccddd042657cb4937fc40f98a1a1bdb14049edca3b3f"),
    "arch": ("pkg.tar.zst", "archlinux:base@sha256:ff915a70e9b20e35d4bd0b596df4d5955ad252c3df03b9fcc8f71890ea5ae334"),
    "alpine": ("apk", "alpine:3.23@sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2"),
}
RUNNERS = {"x86_64": "ubuntu-24.04", "aarch64": "ubuntu-24.04-arm"}


def targets():
    return [
        {"distro": distro, "image": image, "arch": arch, "runner": runner}
        for distro, (_, image) in DISTROS.items()
        for arch, runner in RUNNERS.items()
        if (distro, arch) != ("arch", "aarch64")
    ]


def filename(distro, arch, release_version):
    extension, _ = DISTROS[distro]
    return f"ordonnanz-{release_version}-linux-{distro}-{arch}.{extension}"


def stage(distro, arch, source, output):
    require(any((item["distro"], item["arch"]) == (distro, arch) for item in targets()),
            "Unknown Linux distribution or architecture")
    require(os.uname().machine == arch, "Runner architecture mismatch")
    extension, _ = DISTROS[distro]
    packages = list(source.iterdir())
    require(len(packages) == 1 and packages[0].name.endswith(f".{extension}"),
            "Expected one verified native package")
    package = packages[0]
    checksum = digest(package)
    output.mkdir()
    name = filename(distro, arch, version())
    staged = output / name
    shutil.copyfile(package, staged)
    require(digest(staged) == checksum, "Package changed while staging")
    (output / (name + ".sha256")).write_text(f"{checksum}  {name}\n", encoding="ascii")


def assemble(directory):
    release_version = version()
    expected = {filename(item["distro"], item["arch"], release_version): item for item in targets()}
    inputs = set(expected) | {name + ".sha256" for name in expected}
    require({path.name for path in directory.iterdir()} == inputs,
            "Missing or unexpected native Linux package or checksum")
    entries = []
    for name, target in sorted(expected.items()):
        package = directory / name
        sha256 = digest(package)
        sidecar = directory / (name + ".sha256")
        require(sidecar.is_file() and not sidecar.is_symlink() and
                sidecar.read_text(encoding="ascii") == f"{sha256}  {name}\n",
                "Native Linux package checksum mismatch")
        entries.append({
            "name": name, "sha256": sha256, "size": package.stat().st_size,
            "distribution": target["distro"], "architecture": target["arch"], "image": target["image"],
        })
    (directory / "SHA256SUMS").write_text(
        "".join(f"{entry['sha256']}  {entry['name']}\n" for entry in entries), encoding="ascii")
    manifest = {"version": release_version, "commit": git("rev-parse", "HEAD"),
                "status": "unsigned-candidate", "packages": entries}
    (directory / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    for name in expected:
        (directory / (name + ".sha256")).unlink()


if __name__ == "__main__":
    command, *args = sys.argv[1:]
    if command == "matrix" and not args:
        print(json.dumps({"include": targets()}, separators=(",", ":")))
    elif command == "stage" and len(args) == 4:
        stage(args[0], args[1], Path(args[2]), Path(args[3]))
    elif command == "assemble" and len(args) == 1:
        assemble(Path(args[0]))
    else:
        raise SystemExit("Expected matrix, stage DISTRO ARCH SOURCE OUTPUT or assemble DIRECTORY")

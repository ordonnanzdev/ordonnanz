#!/usr/bin/env python3
"""Remove AppleDouble metadata entries from an expanded flat package directory."""
import gzip
import subprocess
import sys
from pathlib import Path


def is_metadata_name(name: str) -> bool:
    base = name.rstrip("/").split("/")[-1]
    return base.startswith("._") or base in {".DS_Store", "Icon\r"}


def filter_cpio(path: Path) -> bool:
    raw = path.read_bytes()
    compressed = raw[:2] == b"\x1f\x8b"
    data = gzip.decompress(raw) if compressed else raw
    output = bytearray()
    offset = 0
    changed = False
    while offset < len(data):
        if data[offset:offset + 6] != b"070707":
            raise ValueError(f"{path}: unsupported CPIO format at {offset}")
        header = data[offset:offset + 76]
        namesize = int(header[59:65], 8)
        filesize = int(header[65:76], 8)
        size = 76 + namesize + filesize
        entry = data[offset:offset + size]
        if len(entry) != size:
            raise ValueError(f"{path}: truncated CPIO entry")
        name = entry[76:76 + namesize - 1].decode("utf-8", "surrogateescape")
        if is_metadata_name(name):
            changed = True
        else:
            output.extend(entry)
        offset += size
        if name == "TRAILER!!!":
            break
    if not changed:
        return False
    packed = bytes(output)
    if compressed:
        packed = gzip.compress(packed, compresslevel=9, mtime=0)
    path.write_bytes(packed)
    return True


def filter_bom(expanded: Path) -> None:
    bom = expanded / "Bom"
    if not bom.is_file():
        return
    listing = subprocess.check_output(["lsbom", str(bom)], text=True)
    lines = [line for line in listing.splitlines(keepends=True)
             if not is_metadata_name(line.split("\t", 1)[0])]
    if len(lines) == len(listing.splitlines()):
        return
    filtered = expanded / "Bom.filtered.txt"
    filtered.write_text("".join(lines), encoding="utf-8")
    new_bom = expanded / "Bom.clean"
    subprocess.run(["mkbom", "-i", str(filtered), str(new_bom)], check=True)
    new_bom.replace(bom)
    filtered.unlink()


def main() -> None:
    expanded = Path(sys.argv[1])
    archive = expanded / "Payload"
    if archive.is_file():
        filter_cpio(archive)
    scripts = expanded / "Scripts"
    if scripts.is_dir():
        for item in scripts.rglob("*"):
            if item.is_file() and is_metadata_name(item.name):
                item.unlink()
        for item in sorted(scripts.rglob("*"), reverse=True):
            if item.is_dir() and not any(item.iterdir()):
                item.rmdir()
    elif scripts.is_file():
        filter_cpio(scripts)
    filter_bom(expanded)


if __name__ == "__main__":
    main()

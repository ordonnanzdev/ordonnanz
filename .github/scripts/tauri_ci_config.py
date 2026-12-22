"""Write the CI-only Tauri config override for a target build.

The candidate pipeline builds the frontend once and shares it with every build
job. The override replaces Tauri's usual npm hook with the target-aware core
build and, for a cross-compiled macOS Intel build, points the bundled core
binaries at that target's release directory.
"""

import argparse
import json
import os
from pathlib import Path

CORE_PACKAGES = (
    "ordonnanz-cli",
    "ordonnanz-daemon",
    "ordonnanz-helper",
    "ordonnanz-mcp",
    "ordonnanz-server",
)
HOST_BINARIES = (
    "ordonnanz",
    "ordonnanzd",
    "ordonnanz-helper",
    "ordonnanz-server",
    "ordonnanz-mcp",
)


def build_override(base, target):
    command = ["cargo", "build", "--locked", "--release"]
    if target:
        command.extend(["--target", target])
    for package in CORE_PACKAGES:
        command.extend(["-p", package])
    override = {
        "build": {
            "beforeBuildCommand": {
                "script": " ".join(command),
                "cwd": "../..",
            }
        }
    }
    if target == "x86_64-apple-darwin":
        files = base["bundle"]["macOS"]["files"]
        rewritten = {}
        for destination, source in files.items():
            prefix = "../../target/release/"
            if source.startswith(prefix):
                name = source.removeprefix(prefix)
                if name in HOST_BINARIES:
                    source = f"../../target/{target}/release/{name}"
            rewritten[destination] = source
        override["bundle"] = {"macOS": {"files": rewritten}}
    return override


def write_override(root, target, output):
    base_path = root / "apps/ordonnanz-desktop/tauri.conf.json"
    base = json.loads(base_path.read_text(encoding="utf-8"))
    override = build_override(base, target)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(override, indent=2) + "\n", encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", default=os.environ.get("TAURI_TARGET", ""))
    parser.add_argument("--root", default=".")
    parser.add_argument("--output", required=True)
    arguments = parser.parse_args()
    write_override(Path(arguments.root), arguments.target, Path(arguments.output))


if __name__ == "__main__":
    main()

# End-to-end scripts

These scripts run on Linux and need root, because they create network namespaces. CI runs
them on `ubuntu-latest`; on macOS they are expected to fail early with exit code 77.

| Script | What it proves today | Grows into |
| --- | --- | --- |
| `netns-smoke.sh` | A namespace with no default route cannot reach an unrouted address, and the checker runs inside it | The LI-1…LI-14 leak suite and the TUN flow path (`CL-09`, `X-01`) |
| `docker-linux.sh` | Runs the workspace tests and the namespace smoke inside a privileged Linux container, so macOS and Windows contributors can exercise Linux-only code | The privileged TUN test and the per-commit leak capture |
| `alpine.sh` | Builds the Alpine musl apk with `abuild`, installs it, checks users/dirs/OpenRC scripts/capabilities and daemon/helper socket modes, then removes it; exits 77 when Docker is unavailable | Real Alpine runtime/TUN checks when a privileged Alpine container is available |
| `distro-matrix.sh` | Builds, installs, verifies and removes distro-native packages in Debian/Ubuntu, Fedora, openSUSE and Arch containers (delegating Alpine to `alpine.sh`); exits 77 when Docker is unavailable | Per-distro runtime desktop/NetworkManager/systemd-resolved checks on capable hosts |
| `ubuntu-vm.sh` | Runs directly in an Ubuntu VM: installs prerequisites, builds the release core binaries, runs platform/packaging checks, builds the self-contained desktop+core `.deb` and core `.deb`, extracts the desktop package with its daemon sibling, optionally installs the built package for interactive testing and removes it (`--desktop`, `--install`, `--uninstall`) | Ubuntu desktop/systemd-resolved live tunnel checks when a profile is provided |
| `windows-vm.ps1` (and `windows-vm.cmd`) | Runs directly on Windows 10 1809+ x64 or Windows 11 x64/ARM64: verifies the ADR-0024 compatibility gate, checks or optionally installs Rust/MSVC prerequisites (`-InstallDeps`), builds the release CLI/daemon/MCP binaries, runs the control-plane unit/CLI tests including the Windows named-pipe transport test, starts a real `ordonnanzd` on a unique named pipe and drives `ordonnanz status/profile/logs/events` over it, verifies exit code 69 for a missing pipe and clean `--watch-stdin` shutdown, then writes redacted evidence to `target\windows-test\evidence.txt`. `-SkipDeps` skips installs, `-Desktop` is accepted but currently reports the pending Windows desktop bundle, `-KeepTemp` keeps the daemon temp directory. | Full TUN/WFP/DNS/system-proxy/native-VPN/widget/desktop acceptance runs when those Windows tasks land |

Run the Windows control-plane check on a Windows laptop or VM:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File tests\e2e\windows-vm.ps1
# or with automatic Rust/MSVC prerequisite setup (may prompt for UAC):
powershell -NoProfile -ExecutionPolicy Bypass -File tests\e2e\windows-vm.ps1 -InstallDeps
```

`windows-vm.cmd` is a double-click/CMD wrapper for the same script. The script copies a
redacted evidence summary to the terminal and writes `target\windows-test\evidence.txt`; no
profile, credential, username, computer name or personal path is required in the evidence.

Prebuilt mode (`-Prebuilt` with optional `-BinariesDir`) runs the same Windows test without
Rust/MSVC prerequisites using `prebuilt\windows\<arch>\ordonnanz.exe`, `ordonnanzd.exe` and
`ordonnanz-mcp.exe` (`x64` on Windows 10/11 x64, `arm64` on Windows 11 ARM64); it verifies
binary hashes, runs MCP `--eval` and the real named-pipe daemon/CLI lifecycle, and skips the
Rust cargo test steps. Core executables can be cross-built from macOS with `cargo-xwin`:

```bash
rustup target add x86_64-pc-windows-msvc aarch64-pc-windows-msvc --toolchain 1.98.0
RUSTFLAGS="-C target-feature=+crt-static" cargo xwin build --locked --release \
  --target x86_64-pc-windows-msvc -p ordonnanz-cli -p ordonnanz-daemon -p ordonnanz-mcp
RUSTFLAGS="-C target-feature=+crt-static" cargo xwin build --locked --release \
  --target aarch64-pc-windows-msvc -p ordonnanz-cli -p ordonnanz-daemon -p ordonnanz-mcp
```

This produces PE32+ x64 or ARM64 MSVC binaries with the C runtime linked statically (imports
only Windows system DLLs). The portable prebuilt bundle for an external tester lives at
`target/windows-test/ordonnanz-windows-prebuilt-test.zip`; live runtime verification still
requires running it on Windows.

Run it locally:

```bash
cargo build -p ordonnanz-cli
sudo --preserve-env=PATH tests/e2e/netns-smoke.sh
```

Environment: `ORDONNANZ_BIN` overrides the binary path, `ORDONNANZ_FIXTURE` overrides the
profile under test. A failing assertion exits non-zero; a script that cannot run exits 77 or
78 so a harness can distinguish "failed" from "not applicable".

## Linux from a macOS or Windows host

```bash
tests/e2e/docker-linux.sh              # workspace tests + namespace smoke
tests/e2e/docker-linux.sh --ignored    # also the privileged TUN test
```

The image also carries `musl-tools`, so the bundled-SQLite build can be proved inside it.
On Apple Silicon that proves the **aarch64** musl target, because the toolchain matches the
container's architecture:

```bash
docker run --rm -v "$PWD":/work -w /work ordonnanz-linux-check \
  bash -c 'export PATH=/usr/local/cargo/bin:$PATH; export RUSTUP_HOME=/usr/local/rustup CARGO_HOME=/usr/local/cargo; \
  rustup target add aarch64-unknown-linux-musl; \
  CC_aarch64_unknown_linux_musl=musl-gcc cargo check -p ordonnanz-control --target aarch64-unknown-linux-musl'
```

The x86_64 musl build is proved in CI's x86_64 runner, which has the matching `musl-gcc`.

The image is defined in `Dockerfile.linux`; the container runs privileged because creating a
network namespace needs `CAP_SYS_ADMIN`, and `/dev/net/tun` is passed through so
`ordonnanz-platform` can create a real interface. `ORDONNANZ_LINUX_IMAGE` overrides the image
tag, and the Cargo target directory lives in a named volume so a Linux build never overwrites
the host's artifacts.
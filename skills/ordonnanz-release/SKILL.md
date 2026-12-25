---
name: ordonnanz-release
description: Build and verify local Ordonnanz desktop installers, or prepare, sign, publish and roll back releases and documentation deployments.
---

# Ordonnanz release and deployment

## Purpose

Ship the reviewed workspace revision with the exact verified assets to the approved
audience. Keep a reproducible record and a tested recovery path.

## When to use

Use for readiness checks, version tags, release drafts, publication, artifact
distribution, site deployment and rollback. Use
[GitHub updates](../ordonnanz-github-update/SKILL.md) for source delivery.
A request to prepare a release ends at the readiness report unless it also
authorizes remote actions.

## Custom desktop installers

For local handoff, build from the requested source with the lockfile, fresh
desktop UI, custom protocol and all six executables. Follow the build steps
in `.github/workflows/desktop-release.yml`. Local packaging grants no
installation, publication or signing authority. Keep release gates below for
distribution. Never reuse an earlier installer based on its name or version.

- Windows uses `packaging/windows/installer.nsi` with `setup.nsh`. Stage
  the pinned Wintun DLL with `stage-wintun.mjs` (amd64 for x64, arm64 for
  arm64). Run makensis with NOCD, VERSION, ARCH, SOURCE_DIR and OUTFILE.
  Extract with 7z. Compare all executable payloads to the fresh build, verify
  PE machine types and check nsDialogs and the exact `live-swap.ps1`.
  Exclude MSI, stock Tauri setup and the UI-only test harness.
- macOS uses the verified app and `make -f packaging/macos/Makefile`.
  For ad hoc builds, run `make -f packaging/macos/Makefile sign-local`
  first, passing the same `APP` path to both targets. Reserve `--deep` for
  verification. Recursive signing strips the widget sandbox entitlement.
  Inspect the expanded distribution PKG for both HTML pages, the embedded
  desktop.pkg, matching postinstall and helper, app signature and Mach-O
  architectures. Exclude bare component packages and DMGs.
  For fresh unsigned local arm64 and x64 packages, run
  `packaging/macos/build-unsigned.sh` from the committed workspace. It disables
  signing, strips CodeResources and debug maps, builds with remapped paths, runs
  `packaging/macos/package-unsigned.sh` and `packaging/macos/clean_pkg.py`, and writes
  `target/unsigned-macos/SHA256SUMS`. Do not use `sign-local` for unsigned outputs.
  An unsigned PKG reports `Status: no signature`; arm64 binaries may keep only the
  linker's ad-hoc marker while x64 binaries are unsigned.
  Test two upgrades and verify a single `Previous.noindex/ordonnanz.app.zip`
  outside Applications. Verify Settings can delete only that archive.
  For a live widget check, display the widget and run
  `python3 packaging/macos/check_widget.py` as the desktop user. A registered
  extension can still run from a hidden previous bundle. Compare the displayed
  status and counters with the core. Report the live check as unverified if
  unavailable. Identify legacy copies and obtain approval before removing them.
- On Windows, let NSIS retire staged images after Live Update. On Linux, leave
  package history and caches to the package manager. Expose archive deletion
  only for a persistent backup owned by ordonnanz. Never remove a running
  image, an in-progress rollback or a package-manager cache from Settings.
- For Linux use the native desktop packages. The signed-feed assistant in
  `packaging/linux/install.py` is for first installs. Preserve the active
  connection through Live Update for upgrades on every platform.
- For local folders use `ordonnanz-<platform>-<arch>` with windows or macos
  and x64 or arm64. Include README.md with prerequisites, setup steps,
  active-session upgrade instructions and actual signing status. Record and
  recheck SHA-256 after copying. Preserve earlier files and report untested
  platforms. Stop the affected handoff on a payload or architecture mismatch.
- For an unsigned local macOS handoff, copy `packaging/macos/prepare-installer.sh`
  and `packaging/macos/update-installer.sh` beside the PKG. After the checksum
  instructions in the handoff README, recommend `bash ./update-installer.sh` for
  updates: it verifies the checksum when `SHA256SUMS.txt` lists the PKG, clears
  quarantine, and opens the PKG in Installer. On an active supported TUN session with
  the background surfaces agent running, it first prepares Live Update, promotes the
  installed worker afterward, and reopens the new app without dropping the connection;
  otherwise it closes the running desktop and managed core before opening Installer and
  reopens the updated app after Installer closes. Verify with
  `python3 packaging/macos/test_update_installer.py`. Recommend
  `bash ./prepare-installer.sh` when only quarantine removal is needed; it finds
  every Ordonnanz macOS PKG beside itself regardless of version, architecture label
  or signing suffix and confirms when each PKG is ready to open. Show
  `xattr -d com.apple.quarantine` with the actual PKG path under `~/Downloads` as the
  manual alternative. Keep the release signing and notarization requirements for
  distribution.

## Preconditions

- Record the requested action, version, workspace SHA, target
  platforms, destination, audience, authorized signer and rollback revision.
  Confirm the GitHub account, effective Git identities, repository visibility, remote
  refs and permissions with the GitHub update procedure before each remote action.
- Use a clean checkout of the approved revision with recursively initialized
  components. Confirm every pinned revision is available to the intended audience.
  Check existing tags, drafts, releases and running workflows before creating any.
- Read docs/book/src/release.md and the fourteen acceptance criteria in
  examples/specs/full-core-spec/84-roadmap.md. Use the trusted release process.
  Keep private signing material outside all worktrees and build logs.

## Workflow

1. **Choose the delivery path.** For a site-only deployment use the site procedure
   below. For a product release reconcile the workspace version, Cargo.lock,
   packaging and application versions, migration notes and dated CHANGELOG section.
   Keep config_version independent. Commit source changes through the component
   workflow and restart verification at the final revision.
2. **Prove readiness.** Complete [security review](../ordonnanz-security-review/SKILL.md)
   and its check matrix. Run the commands below on the candidate. Record one result
   per roadmap criterion with the supporting test, environment and evidence. Include
   actual platform leak probes, live interoperability, device testing, restore and
   upgrade drills. Missing evidence blocks a full product release.
3. **Build and inspect.** Use the approved platform process in an isolated runner
   and pin the toolchain, dependency lockfiles and source epoch. Record the actual
   build commands. Compare independent builds before signing. Review package
   contents, file modes, symlinks, install scripts, dependencies, licenses and
   metadata. Exclude reference binaries, keys, local state and diagnostic data.
   Smoke-test installation, upgrades and rollback on the supported targets.
4. **Sign and verify.** Use the authorized release signer and approved platform
   signing and notarization process. Never generate a replacement release key to
   work around missing access. Sign the final distributable bytes. Verify every
   envelope with the independently pinned public key. Recompute SHA-256 after
   any packaging, stapling or signing change. Regenerate affected signatures.
   Record file name, platform, size, digest, signer and verification result.
5. **Tag only if authorized.** Check the version tag is unused locally and remotely.
   Use an annotated workspace tag `vMAJOR.MINOR.PATCH` at the verified SHA with its
   CHANGELOG section. Verify tagger, message, signing policy and peeled commit before
   pushing that single ref. Compare the remote peeled commit to the approved SHA.
   Do not create matching component tags unless explicitly requested.
6. **Draft only if authorized.** Review the notes, known limitations, upgrade and
   recovery instructions. Create a draft against the existing tag with an explicit
   allowlist of assets, signatures and checksums. Inspect generated source archives.
   Submodule contents must be obtained from the pinned repositories or a separately
   verified source bundle. Download draft assets to a new directory, compare sizes
   and digests and verify signatures again. Recheck visibility and audience.
   To refresh macOS PKGs already in a draft, rebuild them from the committed
   workspace with `build-unsigned.sh`, replace only those assets and `SHA256SUMS`,
   update the notes with the actual source revision, and re-download to verify.
   Never retarget the existing tag or overwrite assets outside the authorized set.
7. **Publish only when authorized.** Revalidate the exact tag, draft ID, asset list,
   digests, security decision and required CI status. Stop on any change. Publish
   only that draft. Verify the resulting release, intended access, links, downloads
   and installation from the delivered bytes. Report the release URL only to the
   authorized audience. Do not change visibility or publish to additional channels.

### Local release checks

```bash
cargo xtask check --strict
cargo xtask package --check
cargo xtask conformance
cargo xtask release --dry-run
cargo xtask reproducible
```

Run `cargo xtask reproducible --target TRIPLE` for applicable cross targets in a
suitable environment. Inspect `target/reproducibility/report.json`. The dry run
checks the release directory only when it exists. Repeat it with the intended
release tree present. A manifest check does not run live oracles. No command
above publishes artifacts. Inspect available CI workflows before relying on them.

### Commands by approval stage

Run from the workspace repository. Substitute verified values for all uppercase
placeholders. Execute one authorized stage at a time and inspect the result.

| Stage | Command |
| --- | --- |
| Check remote refs | `git ls-remote --tags origin refs/tags/VERSION 'refs/tags/VERSION^{}'` |
| Annotate | `git tag -a VERSION WORKSPACE_SHA -F REVIEWED_CHANGELOG_SECTION` |
| Check target | `git rev-parse 'VERSION^{commit}'` |
| Push one tag | `git push origin refs/tags/VERSION:refs/tags/VERSION` |
| Verify each file | `cargo xtask verify-signature ARTIFACT --signature SIGNATURE_FILE --public-key TRUSTED_PUBLIC_HEX` |
| Draft | `gh release create VERSION ARTIFACT SIGNATURE_FILE CHECKSUMS --repo ordonnanzdev/ordonnanz --verify-tag --draft --notes-file NOTES` |
| Inspect | `gh release view VERSION --repo ordonnanzdev/ordonnanz --json tagName,isDraft,isPrerelease,assets,url` |
| Download | `gh release download VERSION --repo ordonnanzdev/ordonnanz --dir EMPTY_DIRECTORY` |
| Publish verified draft | `gh release edit VERSION --repo ordonnanzdev/ordonnanz --draft=false` |

### Documentation site only

1. Confirm the requested workspace ref, target environment and actual Pages access.
   A private source repository alone cannot establish who can read the deployed site.
   Block if access is unknown or broader than approved.
2. Run the security review, `npm --prefix website run typecheck` and
   `npm --prefix website run build`. Inspect the generated HTML, search index,
   source maps, downloadable files, copied AGENTS.md, agent skill and llms files.
   Check links, base URL, credentials, examples and intended audience.
3. Inspect `website/.github/workflows/pages.yml` at the pinned website revision.
   Only with deployment approval run
   `gh workflow run pages.yml --repo ordonnanzdev/ordonnanzdev.github.io --ref main -f workspace_sha=REVIEWED_SHA`.
   Match the run to the intended commit, event and environment. Verify the deployed
   revision, access, navigation and downloadable content before reporting success.

## Rules

Never bypass a failed gate, overwrite a released asset or retarget an existing tag.
Keep signing, store submission, site publication, external announcements and changes
of visibility separately scoped. Stop if destination, signer or artifact integrity
cannot be verified.

## Common mistakes

A dry run cannot prove signing or installability. Checksums shipped beside assets
need an independent trust anchor. A successful workflow dispatch only confirms that
a run was requested. Always inspect the terminal status and actual delivery.

## Validation

Report the action completed, version, commit graph, CI runs, platform evidence,
asset manifest, signatures, audience, smoke tests and unexecuted steps. On partial
failure stop distribution and retain the draft and evidence. Check the existing
remote state before retrying. For a bad published build, coordinate withdrawal and
notification with the owner. With authorization restore the last verified version
or site revision, checking database compatibility and backup integrity first.
Verify recovery and issue a new version for corrected artifacts.

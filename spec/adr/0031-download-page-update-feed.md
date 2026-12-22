# ADR-0031: Publish signed update manifests under the public download page

- **Status:** accepted
- **Date:** 2026-12-23
- **Deciders:** ordonnanz maintainers
- **Related:** ADR-0023, ADR-0030, connected-update specification, desktop and Android release process

## Context

The desktop updater already verifies schema 2 manifests and Ed25519 signatures with a
build-pinned public key. Android has an equivalent APK verification and install flow.
The only remaining default discovery path was GitHub's latest-release asset URL, while
the public download page is the user-facing source of installers. Distributing multiple
Linux package formats also needs more than one manifest target for the same OS and CPU.

## Decision

The static documentation site publishes signed manifests copied from the latest stable
GitHub release under `https://ordonnanzdev.github.io/download/<channel>/<target>.json`.
Desktop and Android builds use `https://ordonnanzdev.github.io/download` as their default
feed base and fall back to the configured `ORDONNANZ_UPDATE_FEED` for custom or beta
snapshots. The clients keep the compiled-in `ORDONNANZ_UPDATE_PUBLIC_KEY` as the trust
anchor and download packages only from the signed manifest URL, with validated GitHub
release-asset redirects allowed for package bytes.

Linux desktop targets may carry their package format: `linux-<arch>-deb` and
`linux-<arch>-rpm`, with `linux-<arch>` retained as a legacy generic fallback. Android
uses `android-universal`, `android-aarch64` and `android-x86_64`. The website build
copies only validated manifest assets from the release, and a failed fetch never invents
a manifest. Updates still require the OS installer confirmation; Android
`PackageInstaller` and elevated desktop helpers are never bypassed.

## Consequences

The download page is now both the installer landing page and the canonical stable update
discovery path. Release operators must attach signed `ordonnanz-update-<target>.json`
manifests to the stable release; the website deployment publishes them automatically.
Without a signed manifest the site serves no update offer, and without the pinned public
key installed apps report that updates are unconfigured.

## Alternatives considered

- **Keep only GitHub latest-release URLs:** rejected because the public download page is
  the canonical user entry point and hides release-host details from clients.
- **Sign manifests inside the website workflow:** rejected because signing keys must
  remain with the authorized release signer and never enter the website pipeline.
- **Accept unsigned page metadata as an update offer:** rejected; only pinned-key signed
  manifests can authorize downloads or installation.

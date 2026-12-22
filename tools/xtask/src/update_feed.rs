//! Read-only import of signed Ordonnanz release assets into a new local feed snapshot.
//!
//! The desktop never sees the GitHub credential. A snapshot only becomes visible at the
//! requested destination after authenticating the manifest and checking the package digest.

use std::fs;
use std::io::{self, Read as _, Write};
use std::path::Path;
use std::process::{Command, Stdio};

use anyhow::{Context as _, Result, ensure};
use serde::Deserialize;

use crate::update_manifest::{self, MAX_MANIFEST_BYTES, SignedManifest};

const REPO: &str = "github.com/ordonnanzdev/ordonnanz";
const MAX_PACKAGE_BYTES: u64 = 1024 * 1024 * 1024;
const MAX_APK_BYTES: u64 = 512 * 1024 * 1024;

struct GitHub {
    token: String,
}

impl GitHub {
    fn authenticate() -> Result<Self> {
        let token = std::env::var("ORDONNANZ_GITHUB_RELEASE_TOKEN")
            .context("set the release reader credential on the distribution host")?;
        ensure!(
            !token.trim().is_empty(),
            "the release reader credential is empty"
        );
        let github = Self { token };
        let identity = github.read(
            &["api", "--hostname", "github.com", "user", "--jq", ".login"],
            128,
        )?;
        ensure!(
            std::str::from_utf8(&identity)?.trim() == "ordonnanzdevaccount",
            "the release reader must authenticate as ordonnanzdevaccount"
        );
        Ok(github)
    }

    fn read(&self, args: &[&str], max: u64) -> Result<Vec<u8>> {
        let mut bytes = Vec::new();
        self.copy(args, &mut bytes, max)?;
        Ok(bytes)
    }

    fn copy(&self, args: &[&str], output: &mut impl Write, max: u64) -> Result<()> {
        let mut child = Command::new("gh")
            .args(args)
            .env("GH_TOKEN", &self.token)
            .env("GH_HOST", "github.com")
            .env("GH_PROMPT_DISABLED", "1")
            .env("GH_NO_UPDATE_NOTIFIER", "1")
            .env_remove("GH_DEBUG")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .context("cannot start the GitHub CLI")?;
        let copied = child
            .stdout
            .take()
            .context("GitHub CLI output is unavailable")
            .and_then(|stdout| {
                let size = io::copy(&mut stdout.take(max + 1), output)?;
                ensure!(size <= max, "a GitHub response exceeded the size limit");
                Ok(())
            });
        if copied.is_err() {
            let _ = child.kill();
            let _ = child.wait();
            return copied;
        }
        ensure!(child.wait()?.success(), "the GitHub release request failed");
        Ok(())
    }

    fn release(&self, tag: Option<&str>, channel: &str) -> Result<GitHubRelease> {
        let mut args = vec![
            "release",
            "view",
            "--repo",
            REPO,
            "--json",
            "tagName,isDraft,isPrerelease",
        ];
        args.extend(tag);
        let release: GitHubRelease = serde_json::from_slice(&self.read(&args, 4096)?)?;
        ensure!(
            !release.is_draft && release.is_prerelease == (channel == "beta"),
            "GitHub release is a draft or belongs to a different channel"
        );
        ensure!(
            tag.is_none_or(|tag| tag == release.tag_name),
            "unexpected GitHub release tag"
        );
        release.version()?;
        Ok(release)
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GitHubRelease {
    tag_name: String,
    is_draft: bool,
    is_prerelease: bool,
}

impl GitHubRelease {
    fn version(&self) -> Result<&str> {
        let version = self
            .tag_name
            .strip_prefix('v')
            .context("GitHub release tag must start with v")?;
        semver::Version::parse(version).context("GitHub release tag is not a version")?;
        Ok(version)
    }
}

/// Copy a GitHub release into a new local directory without publishing it.
pub(crate) fn mirror(
    output: &Path,
    feed: &str,
    channel: &str,
    targets: &[&str],
    key: &str,
    tag: Option<&str>,
) -> Result<()> {
    update_manifest::validate_url(feed)?;
    ensure!(
        matches!(channel, "stable" | "beta"),
        "unknown update channel"
    );
    ensure!(
        channel == "stable" || tag.is_some(),
        "beta requires an explicit release tag"
    );
    if let Some(tag) = tag {
        semver::Version::parse(
            tag.strip_prefix('v')
                .context("release tag must start with v")?,
        )
        .context("release tag is not a version")?;
    }
    ensure!(
        !targets.is_empty(),
        "mirror-update requires at least one --target"
    );
    let mut seen = std::collections::BTreeSet::new();
    for &target in targets {
        update_manifest::validate_target(target)?;
        ensure!(
            seen.insert(target),
            "the same update target was provided twice"
        );
    }
    ensure!(!output.exists(), "choose a new output directory");
    let github = GitHub::authenticate()?;
    let release = github.release(tag, channel)?;
    let version = release.version()?;
    stage_snapshot(output, |directory| {
        for &target in targets {
            let manifest_name = format!("ordonnanz-update-{target}.json");
            let bytes = github.read(
                &asset_args(&release.tag_name, &manifest_name),
                MAX_MANIFEST_BYTES as u64,
            )?;
            let manifest = update_manifest::verify_manifest(&bytes, key)?;
            ensure!(
                manifest.version == version
                    && manifest.channel == channel
                    && manifest.target == target,
                "signed manifest does not match the GitHub release, channel and target"
            );
            let package_name = package_name(feed, &manifest)?;
            let limit = if target.starts_with("android-") {
                MAX_APK_BYTES
            } else {
                MAX_PACKAGE_BYTES
            };
            stage_asset(directory, &manifest, &bytes, package_name, |file| {
                github.copy(&asset_args(&release.tag_name, package_name), file, limit)
            })?;
        }
        Ok(())
    })
}

fn asset_args<'a>(tag: &'a str, name: &'a str) -> [&'a str; 9] {
    [
        "release",
        "download",
        tag,
        "--repo",
        REPO,
        "--output",
        "-",
        "--pattern",
        name,
    ]
}

fn package_name<'a>(feed: &str, manifest: &'a SignedManifest) -> Result<&'a str> {
    let prefix = format!(
        "{}/packages/{}/",
        feed.trim_end_matches('/'),
        manifest.version
    );
    let name = manifest
        .url
        .strip_prefix(&prefix)
        .context("signed package URL is outside the configured feed and version")?;
    ensure!(
        name.starts_with("ordonnanz-")
            && name.len() <= 255
            && !name.ends_with('.')
            && name
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b'_')),
        "invalid Ordonnanz package name"
    );
    Ok(name)
}

fn stage_asset(
    directory: &Path,
    manifest: &SignedManifest,
    bytes: &[u8],
    package_name: &str,
    download: impl FnOnce(&mut fs::File) -> Result<()>,
) -> Result<()> {
    let package_dir = directory.join("packages").join(&manifest.version);
    fs::create_dir_all(&package_dir).context("cannot create package staging directory")?;
    let package = package_dir.join(package_name);
    if !package.exists() {
        let mut file = fs::File::create_new(&package).context("cannot create staged package")?;
        download(&mut file)?;
        file.sync_all()
            .context("cannot finish writing the package")?;
    }
    let actual_digest = update_manifest::package_digest(fs::File::open(package)?)?;
    ensure!(
        actual_digest.eq_ignore_ascii_case(&manifest.sha256),
        "downloaded package digest did not match the signed release"
    );
    let channel_dir = directory.join(&manifest.channel);
    fs::create_dir_all(&channel_dir).context("cannot create staged channel")?;
    fs::write(channel_dir.join(format!("{}.json", manifest.target)), bytes)
        .context("cannot stage manifest")?;
    Ok(())
}

fn stage_snapshot(output: &Path, write: impl FnOnce(&Path) -> Result<()>) -> Result<()> {
    ensure!(!output.exists(), "the output directory already exists");
    let parent = output
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let temp = tempfile::tempdir_in(parent).context("cannot open a feed staging directory")?;
    write(temp.path())?;
    ensure!(!output.exists(), "the output directory already exists");
    // Two concurrent imports cannot replace each other because a successfully
    // published snapshot is a nonempty directory.
    fs::rename(temp.path(), output).context("cannot finish the local feed snapshot")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const FEED: &str = "https://updates.example/feed";
    const PACKAGE: &[u8] = b"synthetic release bytes";
    const NAME: &str = "ordonnanz-0.2.0-linux-x86_64.tar.gz";

    fn signed_manifest(url: &str, target: &str) -> (Vec<u8>, String) {
        let key = ed25519_dalek::SigningKey::from_bytes(&[0x33; 32]);
        let release = update_manifest::Release {
            version: "0.2.0",
            channel: "stable",
            target,
            url,
            notes: "Synthetic release",
        };
        (
            update_manifest::sign(PACKAGE, release, &key).unwrap(),
            crate::signing::public_key_hex(&key),
        )
    }

    #[test]
    fn publishes_one_verified_snapshot_to_a_new_local_directory() {
        let dir = tempfile::tempdir().unwrap();
        let output = dir.path().join("snapshot");
        let url = format!("{FEED}/packages/0.2.0/{NAME}");
        let (bytes, key) = signed_manifest(&url, "linux-x86_64");
        let manifest = update_manifest::verify_manifest(&bytes, &key).unwrap();
        let (second_bytes, _) = signed_manifest(&url, "linux-aarch64");
        let second = update_manifest::verify_manifest(&second_bytes, &key).unwrap();
        let name = package_name(FEED, &manifest).unwrap();
        stage_snapshot(&output, |directory| {
            stage_asset(directory, &manifest, &bytes, name, |file| {
                Ok(file.write_all(PACKAGE)?)
            })?;
            stage_asset(directory, &second, &second_bytes, name, |_| {
                panic!("already staged the shared package")
            })
        })
        .unwrap();
        assert_eq!(
            fs::read(output.join("stable/linux-x86_64.json")).unwrap(),
            bytes
        );
        assert_eq!(
            fs::read(output.join("stable/linux-aarch64.json")).unwrap(),
            second_bytes
        );
        assert_eq!(
            fs::read(output.join("packages/0.2.0").join(NAME)).unwrap(),
            PACKAGE
        );
        assert!(stage_snapshot(&output, |_| panic!("must not overwrite a snapshot")).is_err());
    }

    #[test]
    fn refuses_a_tampered_package_or_an_unrelated_origin() {
        let dir = tempfile::tempdir().unwrap();
        let output = dir.path().join("snapshot");
        let (bytes, key) =
            signed_manifest(&format!("{FEED}/packages/0.2.0/{NAME}"), "linux-x86_64");
        let manifest = update_manifest::verify_manifest(&bytes, &key).unwrap();
        assert!(package_name("https://elsewhere.example/feed", &manifest).is_err());
        assert!(update_manifest::verify_manifest(&bytes, &"00".repeat(32)).is_err());
        assert!(
            stage_snapshot(&output, |directory| {
                stage_asset(directory, &manifest, &bytes, NAME, |file| {
                    Ok(file.write_all(b"tampered bytes")?)
                })
            })
            .is_err()
        );
        assert!(!output.exists());
    }

    #[test]
    fn repository_snapshots_accept_signed_android_apks() {
        let directory = tempfile::tempdir().unwrap();
        let output = directory.path().join("snapshot");
        let filename = "ordonnanz-0.2.0-android-universal.apk";
        let (bytes, key) = signed_manifest(
            &format!("{FEED}/packages/0.2.0/{filename}"),
            "android-universal",
        );
        let manifest = update_manifest::verify_manifest(&bytes, &key).unwrap();
        assert_eq!(manifest.target, "android-universal");
        assert_eq!(package_name(FEED, &manifest).unwrap(), filename);
        stage_snapshot(&output, |directory| {
            stage_asset(directory, &manifest, &bytes, filename, |file| {
                Ok(file.write_all(PACKAGE)?)
            })
        })
        .unwrap();
        assert_eq!(
            fs::read(output.join("stable/android-universal.json")).unwrap(),
            bytes
        );
        let release = update_manifest::Release {
            version: "0.2.0",
            channel: "stable",
            target: "android-universal",
            url: "https://updates.example/feed/packages/0.2.0/ordonnanz-package.zip",
            notes: "",
        };
        assert!(
            update_manifest::sign(
                PACKAGE,
                release,
                &ed25519_dalek::SigningKey::from_bytes(&[0x33; 32])
            )
            .is_err()
        );
    }
}

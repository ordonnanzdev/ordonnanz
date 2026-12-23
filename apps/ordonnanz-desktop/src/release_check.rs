//! Discover and stage a newer signed release using build-pinned configuration.
//!
//! The UI can authorize the exact signed offer it received. The host owns the
//! temporary package and retains it only after verifying the complete digest.
//! A failed proxy request never falls back to a direct connection.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use serde::Serialize;
use tauri::Manager as _;

use crate::bridge::DesktopBridge;
use crate::update_package::{MAX_PACKAGE_BYTES, PackageWriter, StageReceipt, StagedUpdate};
use crate::updater::{UpdateDecision, UpdateManifest, https_url, validate_update_manifest};

const FEED: Option<&str> = option_env!("ORDONNANZ_UPDATE_FEED");
const PUBLIC_KEY: Option<&str> = option_env!("ORDONNANZ_UPDATE_PUBLIC_KEY");
const DEFAULT_FEED: &str = "https://ordonnanzdev.github.io/download";
const GITHUB_LATEST_PATH: &str = "/ordonnanzdev/ordonnanz/releases/latest/download/";
const GITHUB_DOWNLOAD_PATH: &str = "/ordonnanzdev/ordonnanz/releases/download/";
const MAX_MANIFEST_BYTES: usize = 32 * 1024;
const PACKAGE_TIMEOUT: Duration = Duration::from_secs(30 * 60);
const READ_TIMEOUT: Duration = Duration::from_secs(30);
const CHECK_FAILED: &str = "Could not check for updates. Check your connection and try again.";
const INVALID_RELEASE: &str = "The release information could not be verified.";

/// One verified package retained by the host for the lifetime of the app.
#[derive(Default)]
pub struct UpdateStaging(tokio::sync::Mutex<Option<StagedUpdate>>);

/// Outcome visible to the webview. Release URLs and key material stay in the host.
#[derive(Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ReleaseCheck {
    /// No trusted update key is configured in this build.
    Unconfigured,
    /// Automatic checks are disabled in saved settings.
    Disabled,
    /// The signed release is at or below the installed version.
    UpToDate,
    /// A signed release for this build's platform and channel is newer.
    Available {
        /// Display version from the signed manifest.
        version: String,
        /// Release notes authenticated by the manifest signature.
        notes: String,
        /// Identity of this exact signed offer for the consent request.
        offer_id: String,
    },
}

fn configured_release_feed() -> Option<(&'static str, &'static str)> {
    let key = PUBLIC_KEY.filter(|key| !key.is_empty())?;
    let feed = FEED.filter(|feed| !feed.is_empty()).unwrap_or(DEFAULT_FEED);
    Some((feed, key))
}

fn release_asset_file(file: &str) -> Option<&str> {
    (!file.is_empty()
        && file
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_')))
    .then_some(file)
}

fn release_download_file(path: &str) -> Option<&str> {
    let (version, file) = path.strip_prefix(GITHUB_DOWNLOAD_PATH)?.split_once('/')?;
    let version = version.strip_prefix('v')?;
    semver::Version::parse(version).ok()?;
    release_asset_file(file)
}

fn latest_download_file(path: &str) -> Option<&str> {
    release_asset_file(path.strip_prefix(GITHUB_LATEST_PATH)?)
}

fn secure_redirect(url: &reqwest::Url) -> bool {
    url.scheme() == "https"
        && url.port().is_none()
        && url.username().is_empty()
        && url.password().is_none()
        && url.fragment().is_none()
}

fn allow_github_redirect(url: &reqwest::Url, previous: &[reqwest::Url]) -> bool {
    if !matches!(previous.len(), 1 | 2) || !secure_redirect(url) {
        return false;
    }
    let Some(last) = previous.last() else {
        return false;
    };
    match url.host_str() {
        Some("github.com") => {
            if previous.len() != 1 || last.host_str() != Some("github.com") || url.query().is_some()
            {
                return false;
            }
            let Some(next_file) = release_download_file(url.path()) else {
                return false;
            };
            latest_download_file(last.path()) == Some(next_file)
                || (last.path() != url.path()
                    && release_download_file(last.path()) == Some(next_file))
        }
        Some("release-assets.githubusercontent.com" | "objects.githubusercontent.com") => {
            if !url.path().starts_with("/github-production-release-asset") {
                return false;
            }
            let files: Vec<Option<&str>> = previous
                .iter()
                .map(|origin| {
                    if origin.host_str() != Some("github.com") {
                        return None;
                    }
                    release_download_file(origin.path())
                        .or_else(|| latest_download_file(origin.path()))
                })
                .collect();
            let Some(first) = files.first().copied().flatten() else {
                return false;
            };
            files.iter().all(|file| *file == Some(first))
        }
        _ => false,
    }
}

#[cfg(any(target_os = "linux", test))]
fn unquote(value: &str) -> &str {
    value.trim().trim_matches('"').trim_matches('\'')
}

#[cfg(any(target_os = "linux", test))]
fn linux_package_format(os_release: &str) -> Option<&'static str> {
    let mut ids: Vec<&str> = Vec::new();
    for line in os_release.lines() {
        if let Some(value) = line.strip_prefix("ID=") {
            ids.push(unquote(value));
        } else if let Some(value) = line.strip_prefix("ID_LIKE=") {
            ids.extend(unquote(value).split_whitespace());
        }
    }
    if ids
        .iter()
        .any(|id| matches!(*id, "debian" | "ubuntu" | "linuxmint"))
    {
        Some("deb")
    } else if ids.iter().any(|id| {
        matches!(
            *id,
            "fedora"
                | "rhel"
                | "centos"
                | "rocky"
                | "almalinux"
                | "suse"
                | "opensuse"
                | "opensuse-leap"
                | "opensuse-tumbleweed"
        )
    }) {
        Some("rpm")
    } else {
        None
    }
}

fn target_candidates() -> Vec<String> {
    let os = std::env::consts::OS;
    let arch = std::env::consts::ARCH;
    let mut targets = Vec::new();
    #[cfg(target_os = "linux")]
    if let Ok(text) = std::fs::read_to_string("/etc/os-release") {
        if let Some(format) = linux_package_format(&text) {
            targets.push(format!("{os}-{arch}-{format}"));
        }
    }
    targets.push(format!("{os}-{arch}"));
    targets
}

fn feed_url(base: &str, channel: &str, target: &str) -> Option<reqwest::Url> {
    if !matches!(channel, "stable" | "beta") {
        return None;
    }
    let mut url = https_url(base)?;
    if url.query().is_some() {
        return None;
    }
    url.path_segments_mut()
        .ok()?
        .pop_if_empty()
        .extend([channel, &format!("{target}.json")]);
    Some(url)
}

fn local_proxy(bind: &str) -> Option<reqwest::Proxy> {
    let mut addr: SocketAddr = bind.parse().ok()?;
    if addr.port() == 0 {
        return None;
    }
    if addr.ip().is_unspecified() {
        addr.set_ip(match addr.ip() {
            IpAddr::V4(_) => Ipv4Addr::LOCALHOST.into(),
            IpAddr::V6(_) => Ipv6Addr::LOCALHOST.into(),
        });
    }
    if !addr.ip().is_loopback() {
        return None;
    }
    reqwest::Proxy::all(format!("http://{addr}")).ok()
}

fn release_client(
    proxy: Option<reqwest::Proxy>,
    timeout: Duration,
) -> Result<reqwest::Client, &'static str> {
    // Match the existing daemon HTTPS clients' provider.
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let redirects = reqwest::redirect::Policy::custom(|attempt| {
        if allow_github_redirect(attempt.url(), attempt.previous()) {
            attempt.follow()
        } else {
            attempt.stop()
        }
    });
    let mut client = reqwest::Client::builder()
        .https_only(true)
        .no_proxy()
        .timeout(timeout)
        .connect_timeout(Duration::from_secs(10))
        .read_timeout(READ_TIMEOUT)
        .redirect(redirects)
        .user_agent(concat!("ordonnanz-desktop/", env!("CARGO_PKG_VERSION")));
    if let Some(proxy) = proxy {
        client = client.proxy(proxy);
    }
    client.build().map_err(|_| CHECK_FAILED)
}

async fn fetch_manifest(
    client: &reqwest::Client,
    url: reqwest::Url,
) -> Result<UpdateManifest, &'static str> {
    let mut response = client
        .get(url)
        .header("Accept", "application/json")
        .timeout(Duration::from_secs(12))
        .send()
        .await
        .map_err(|_| CHECK_FAILED)?;
    if !response.status().is_success() {
        return Err(CHECK_FAILED);
    }
    if response
        .content_length()
        .is_some_and(|size| size > MAX_MANIFEST_BYTES as u64)
    {
        return Err(INVALID_RELEASE);
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| CHECK_FAILED)? {
        if chunk.len() > MAX_MANIFEST_BYTES - bytes.len() {
            return Err(INVALID_RELEASE);
        }
        bytes.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&bytes).map_err(|_| INVALID_RELEASE)
}

async fn release_route(
    bridge: DesktopBridge,
    automatic: bool,
) -> Result<Option<(String, Option<reqwest::Proxy>)>, &'static str> {
    tauri::async_runtime::spawn_blocking(move || {
        let settings = bridge.settings().map_err(|_| CHECK_FAILED)?.settings;
        if automatic && !settings.updates.auto_check {
            return Ok(None);
        }
        let state = bridge.status().map_err(|_| CHECK_FAILED)?.state;
        let proxy = match state.as_str() {
            "active" => {
                let bind = bridge.update_proxy().map_err(|_| CHECK_FAILED)?;
                match bind {
                    Some(bind) => Some(local_proxy(&bind).ok_or(CHECK_FAILED)?),
                    None if matches!(
                        settings.connection.mode.as_str(),
                        "tun" | "native" | "optimizer"
                    ) =>
                    {
                        None
                    }
                    None => return Err(CHECK_FAILED),
                }
            }
            "idle" | "error" => None,
            _ => return Err(CHECK_FAILED),
        };
        Ok(Some((settings.updates.channel, proxy)))
    })
    .await
    .map_err(|_| CHECK_FAILED)?
}

async fn verified_manifest(
    client: &reqwest::Client,
    feed: &str,
    key: &str,
    channel: &str,
) -> Result<(UpdateManifest, UpdateDecision), &'static str> {
    let mut last = INVALID_RELEASE;
    for target in target_candidates() {
        match verified_manifest_for(client, feed, key, channel, &target).await {
            Ok(result) => return Ok(result),
            Err(error) => last = error,
        }
    }
    Err(last)
}

async fn verified_manifest_for(
    client: &reqwest::Client,
    feed: &str,
    key: &str,
    channel: &str,
    target: &str,
) -> Result<(UpdateManifest, UpdateDecision), &'static str> {
    let url = feed_url(feed, channel, target).ok_or(INVALID_RELEASE)?;
    let manifest = fetch_manifest(client, url).await?;
    let decision =
        validate_update_manifest(&manifest, env!("CARGO_PKG_VERSION"), channel, target, key)
            .map_err(|_| INVALID_RELEASE)?;
    Ok((manifest, decision))
}

/// Check the saved release channel without accepting network or trust inputs from the UI.
///
/// # Errors
/// Returns a user-facing error when the network path or signed release cannot be verified.
#[tauri::command]
pub async fn check_for_update(
    bridge: tauri::State<'_, DesktopBridge>,
    automatic: bool,
) -> Result<ReleaseCheck, &'static str> {
    let Some((feed, key)) = configured_release_feed() else {
        return Ok(ReleaseCheck::Unconfigured);
    };
    let Some((channel, proxy)) = release_route(bridge.inner().clone(), automatic).await? else {
        return Ok(ReleaseCheck::Disabled);
    };
    let client = release_client(proxy, Duration::from_secs(12))?;
    let (manifest, decision) = verified_manifest(&client, feed, key, &channel).await?;
    match decision {
        UpdateDecision::UpToDate => Ok(ReleaseCheck::UpToDate),
        UpdateDecision::Available => Ok(ReleaseCheck::Available {
            version: manifest.version,
            notes: manifest.notes,
            offer_id: manifest.signature.to_ascii_lowercase(),
        }),
    }
}

/// Download the exact user-approved release into temporary storage and verify its integrity.
///
/// # Errors
/// Returns an error if the offer changed or if the package could not be downloaded and verified.
#[tauri::command]
pub async fn stage_update(
    bridge: tauri::State<'_, DesktopBridge>,
    staging: tauri::State<'_, UpdateStaging>,
    offer_id: String,
) -> Result<StageReceipt, &'static str> {
    const OFFER_CHANGED: &str = "The update offer changed. Check for updates again.";
    if offer_id.len() != 128 || !offer_id.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(OFFER_CHANGED);
    }
    let offer_id = offer_id.to_ascii_lowercase();
    let Some((feed, key)) = configured_release_feed() else {
        return Err(OFFER_CHANGED);
    };
    let mut staged = staging
        .0
        .try_lock()
        .map_err(|_| "An update download is already running.")?;
    let Some((channel, proxy)) = release_route(bridge.inner().clone(), false).await? else {
        return Err(OFFER_CHANGED);
    };
    let client = release_client(proxy, PACKAGE_TIMEOUT)?;
    let (manifest, decision) = verified_manifest(&client, feed, key, &channel).await?;
    if decision != UpdateDecision::Available || !manifest.signature.eq_ignore_ascii_case(&offer_id)
    {
        return Err(OFFER_CHANGED);
    }
    if let Some(update) = staged.as_ref().filter(|update| update.offer_id == offer_id) {
        return Ok(update.receipt.clone());
    }
    let update = download_package(&client, manifest).await?;
    let receipt = update.receipt.clone();
    *staged = Some(update);
    Ok(receipt)
}

async fn download_package(
    client: &reqwest::Client,
    manifest: UpdateManifest,
) -> Result<StagedUpdate, &'static str> {
    const DOWNLOAD_FAILED: &str =
        "The update download failed. Check your connection and try again.";
    let mut response = client
        .get(https_url(&manifest.url).ok_or(INVALID_RELEASE)?)
        .send()
        .await
        .map_err(|_| DOWNLOAD_FAILED)?;
    if response.status() != reqwest::StatusCode::OK {
        return Err(DOWNLOAD_FAILED);
    }
    if response
        .content_length()
        .is_some_and(|size| size > MAX_PACKAGE_BYTES)
    {
        return Err("The update package is too large.");
    }
    let mut writer = PackageWriter::new().await?;
    while let Some(chunk) = response.chunk().await.map_err(|_| DOWNLOAD_FAILED)? {
        writer.write(&chunk).await?;
    }
    writer.finish(manifest).await
}

/// Save the selected verified package to the user's Downloads directory.
///
/// # Errors
/// Refuses a stale offer, an unsupported package type or an incomplete save.
#[tauri::command]
pub async fn save_update_installer(
    app: tauri::AppHandle,
    staging: tauri::State<'_, UpdateStaging>,
    offer_id: String,
) -> Result<String, &'static str> {
    let staged = staging
        .0
        .try_lock()
        .map_err(|_| "Another update operation is running.")?;
    let update = staged
        .as_ref()
        .filter(|update| update.offer_id == offer_id)
        .ok_or("Download and verify the selected update first.")?;
    let downloads = app
        .path()
        .download_dir()
        .map_err(|_| "Could not find Downloads.")?;
    update
        .save_installer(&downloads, std::env::consts::OS, std::env::consts::ARCH)
        .await
}

/// Reverify the approved bytes before handing them to the native installer.
///
/// # Errors
/// Refuses concurrent updates, an unverified offer or an unsafe connection state.
#[tauri::command]
pub async fn install_update(
    app: tauri::AppHandle,
    bridge: tauri::State<'_, DesktopBridge>,
    staging: tauri::State<'_, UpdateStaging>,
    supervisor: tauri::State<'_, std::sync::Arc<crate::core::CoreSupervisor>>,
    offer_id: String,
) -> Result<(), &'static str> {
    let staged = staging
        .0
        .try_lock()
        .map_err(|_| "Another update operation is running.")?;
    let update = staged
        .as_ref()
        .filter(|update| update.offer_id == offer_id)
        .ok_or("Download and verify the selected update first.")?;
    let directory = tokio::task::spawn_blocking(tempfile::tempdir)
        .await
        .map_err(|_| INVALID_RELEASE)?
        .map_err(|_| INVALID_RELEASE)?;
    let filename = update
        .save_installer(
            directory.path(),
            std::env::consts::OS,
            std::env::consts::ARCH,
        )
        .await?;
    let bridge = bridge.inner().clone();
    let supervisor = supervisor.inner().clone();
    let version = update.receipt.version.clone();
    #[cfg(windows)]
    let digest = update.signed_digest();
    let restart = tokio::task::spawn_blocking(move || -> Result<bool, &'static str> {
        const BUSY: &str = "An active connection cannot be replaced safely.";
        let status = bridge.status().map_err(|_| BUSY)?;
        if bridge.update_proxy().map_err(|_| BUSY)?.is_some() {
            return Err(BUSY);
        }
        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
        if status.state == "active" {
            supervisor.install_connected(
                &directory.path().join(filename),
                &version,
                #[cfg(windows)]
                &digest,
            )?;
            return Ok(true);
        }
        if status.state != "idle" {
            return Err(BUSY);
        }
        #[cfg(windows)]
        {
            crate::update_install::schedule_windows(&directory.path().join(&filename), &digest)?;
            let _ = directory.keep();
            supervisor.finish(false);
            Ok(false)
        }
        #[cfg(not(windows))]
        {
            crate::update_install::install(&directory.path().join(filename), &version)?.commit();
            if bridge.status().map_err(|_| BUSY)?.state != "idle"
                || bridge.update_proxy().map_err(|_| BUSY)?.is_some()
            {
                return Err(BUSY);
            }
            supervisor.finish(false);
            Ok(true)
        }
    })
    .await
    .map_err(|_| INVALID_RELEASE)??;
    if restart {
        app.request_restart();
    } else {
        app.exit(0);
    }
    Ok(())
}

#[cfg(test)]
mod synthetic_feed;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn feed_is_scoped_to_the_saved_channel_and_platform() {
        assert_eq!(
            feed_url("https://updates.example/releases/", "beta", "linux-x86_64")
                .unwrap()
                .as_str(),
            "https://updates.example/releases/beta/linux-x86_64.json"
        );
        assert!(feed_url("https://updates.example", "../../private", "linux-x86_64").is_none());
        assert!(feed_url("http://updates.example", "stable", "linux-x86_64").is_none());
        assert!(feed_url("https://user@updates.example", "stable", "linux-x86_64").is_none());
    }

    #[test]
    fn default_feed_reads_signed_manifests_from_the_download_page() {
        assert_eq!(
            feed_url(DEFAULT_FEED, "stable", "macos-aarch64")
                .unwrap()
                .as_str(),
            "https://ordonnanzdev.github.io/download/stable/macos-aarch64.json"
        );
        assert_eq!(
            feed_url(DEFAULT_FEED, "stable", "linux-x86_64-deb")
                .unwrap()
                .as_str(),
            "https://ordonnanzdev.github.io/download/stable/linux-x86_64-deb.json"
        );
    }

    #[test]
    fn linux_distributions_select_a_package_specific_manifest_target() {
        assert_eq!(
            linux_package_format("ID=ubuntu\nID_LIKE=debian\n"),
            Some("deb")
        );
        assert_eq!(
            linux_package_format("ID=\"linuxmint\"\nID_LIKE=\"ubuntu debian\"\n"),
            Some("deb")
        );
        for release in [
            "ID=fedora\n",
            "ID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\n",
            "ID=opensuse-leap\nID_LIKE=\"suse opensuse\"\n",
        ] {
            assert_eq!(linux_package_format(release), Some("rpm"), "{release}");
        }
        assert_eq!(linux_package_format("ID=arch\n"), None);
        assert_eq!(linux_package_format("ID=alpine\n"), None);
    }

    #[test]
    fn github_redirects_allow_only_the_same_asset_and_a_release_cdn() {
        let latest = https_url("https://github.com/ordonnanzdev/ordonnanz/releases/latest/download/ordonnanz-update-macos-aarch64.json").unwrap();
        let same = https_url("https://github.com/ordonnanzdev/ordonnanz/releases/download/v1.2.3/ordonnanz-update-macos-aarch64.json").unwrap();
        let cdn = https_url("https://release-assets.githubusercontent.com/github-production-release-asset/example?token=synthetic").unwrap();
        assert!(allow_github_redirect(&same, std::slice::from_ref(&latest)));
        assert!(allow_github_redirect(&cdn, std::slice::from_ref(&same)));
        assert!(allow_github_redirect(&cdn, &[latest.clone(), same.clone()]));
        assert!(!allow_github_redirect(
            &cdn,
            &[latest.clone(), same.clone(), cdn.clone()]
        ));

        for wrong in [
            "https://github.com/another/ordonnanz/releases/download/v1.2.3/ordonnanz-update-macos-aarch64.json",
            "https://github.com/ordonnanzdev/ordonnanz/releases/download/v1.2.3/wrong.json",
            "https://release-assets.githubusercontent.com.example/github-production-release-asset/example",
            "https://release-assets.githubusercontent.com:8443/github-production-release-asset/example",
            "https://release-assets.githubusercontent.com/unrelated",
            "http://release-assets.githubusercontent.com/github-production-release-asset/example",
        ] {
            let url = reqwest::Url::parse(wrong).unwrap();
            assert!(!allow_github_redirect(&url, std::slice::from_ref(&latest)));
        }
        assert!(!allow_github_redirect(&same, &[latest, cdn]));
    }

    #[test]
    fn only_a_local_listener_can_proxy_update_checks() {
        assert!(local_proxy("127.0.0.1:8080").is_some());
        assert!(local_proxy("0.0.0.0:8080").is_some());
        assert!(local_proxy("[::]:8080").is_some());
        assert!(local_proxy("192.0.2.1:8080").is_none());
        assert!(local_proxy("127.0.0.1:0").is_none());
    }
}

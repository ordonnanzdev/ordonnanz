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
    /// No update feed is configured in this build.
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
    let mut client = reqwest::Client::builder()
        .https_only(true)
        .no_proxy()
        .timeout(timeout)
        .connect_timeout(Duration::from_secs(10))
        .read_timeout(READ_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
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
                    None if matches!(settings.connection.mode.as_str(), "tun" | "native") => None,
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
    let target = format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH);
    let url = feed_url(feed, channel, &target).ok_or(INVALID_RELEASE)?;
    let manifest = fetch_manifest(client, url).await?;
    let decision =
        validate_update_manifest(&manifest, env!("CARGO_PKG_VERSION"), channel, &target, key)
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
    let (Some(feed), Some(key)) = (FEED, PUBLIC_KEY) else {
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
    let (Some(feed), Some(key)) = (FEED, PUBLIC_KEY) else {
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
    #[cfg(not(windows))]
    let version = update.receipt.version.clone();
    #[cfg(windows)]
    let digest = update.signed_digest();
    tokio::task::spawn_blocking(move || -> Result<(), &'static str> {
        const BUSY: &str = "An active connection cannot be replaced safely.";
        let status = bridge.status().map_err(|_| BUSY)?;
        if bridge.update_proxy().map_err(|_| BUSY)?.is_some() {
            return Err(BUSY);
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        if status.state == "active" {
            return supervisor.install_connected(&directory.path().join(filename), &version);
        }
        if status.state != "idle" {
            return Err(BUSY);
        }
        #[cfg(windows)]
        {
            crate::update_install::schedule_windows(&directory.path().join(&filename), &digest)?;
            let _ = directory.keep();
            supervisor.finish(false);
            Ok(())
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
            Ok(())
        }
    })
    .await
    .map_err(|_| INVALID_RELEASE)??;
    #[cfg(windows)]
    app.exit(0);
    #[cfg(not(windows))]
    app.request_restart();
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
    fn only_a_local_listener_can_proxy_update_checks() {
        assert!(local_proxy("127.0.0.1:8080").is_some());
        assert!(local_proxy("0.0.0.0:8080").is_some());
        assert!(local_proxy("[::]:8080").is_some());
        assert!(local_proxy("192.0.2.1:8080").is_none());
        assert!(local_proxy("127.0.0.1:0").is_none());
    }
}

//! Profile hot reload: watch the active profile file, compile router and DNS outside locks,
//! swap the client runtime snapshot atomically and keep the old generation on failure.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use ordonnanz_client_core::Runtime;
use ordonnanz_config::RouteConfig;
use ordonnanz_dns::{DnsPreferences, Pipeline, PipelineConfig};
use ordonnanz_route::Router;

use crate::profile::{DaemonProfile, load_profile_with_options_and_dns};

/// Build a hot-swappable runtime from a profile's routing and DNS.
///
/// # Errors
///
/// Returns an error when the DNS pipeline fails to compile.
pub fn runtime_from_parts(
    router: Router,
    dns: PipelineConfig,
    outbounds: std::collections::BTreeMap<String, ordonnanz_client_core::connector::OutboundConfig>,
    balancers: std::collections::BTreeMap<String, ordonnanz_route::balancer::Balancer>,
    observatory: Option<Arc<ordonnanz_client_core::observatory::ProbeRunner>>,
) -> Result<Runtime> {
    let pipeline = Pipeline::new(dns)
        .map_err(|error| anyhow::anyhow!("cannot compile the profile DNS pipeline: {error}"))?;
    Ok(Runtime::with_observatory(
        router,
        pipeline,
        outbounds,
        balancers,
        observatory,
    ))
}

/// Reload a profile from disk, compiling router and DNS before swapping the runtime.
///
/// On any read, validation, mapping or compile failure the current snapshot and generation
/// stay in place and the error is returned.
///
/// # Errors
///
/// Returns the profile or pipeline error; nothing is swapped on failure.
#[cfg(test)]
pub fn reload_profile(runtime: &Runtime, path: &Path, mark: Option<u32>) -> Result<u64> {
    reload_profile_with_options(runtime, path, mark, None, None)
}

/// Reload a profile while preserving an applied route overlay and rule-set cache.
///
/// # Errors
///
/// Returns the profile or pipeline error; nothing is swapped on failure.
#[cfg(test)]
pub fn reload_profile_with_options(
    runtime: &Runtime,
    path: &Path,
    mark: Option<u32>,
    route_overlay: Option<&RouteConfig>,
    rule_sets_dir: Option<&Path>,
) -> Result<u64> {
    reload_profile_with_options_and_dns(
        runtime,
        path,
        mark,
        route_overlay,
        rule_sets_dir,
        &DnsPreferences::default(),
    )
}

/// Reload a profile with explicit remote/local DNS preferences.
///
/// # Errors
///
/// Returns the profile or pipeline error; nothing is swapped on failure.
pub fn reload_profile_with_options_and_dns(
    runtime: &Runtime,
    path: &Path,
    mark: Option<u32>,
    route_overlay: Option<&RouteConfig>,
    rule_sets_dir: Option<&Path>,
    dns_preferences: &DnsPreferences,
) -> Result<u64> {
    let profile = load_profile_with_options_and_dns(
        path,
        mark,
        route_overlay,
        rule_sets_dir,
        dns_preferences,
        runtime
            .snapshot()
            .outbounds()
            .any(|(_, outbound)| outbound.requires_hybrid_key_exchange()),
        true,
    )?;
    let DaemonProfile {
        dns,
        router,
        outbounds,
        balancers,
        observatory,
        ..
    } = profile;
    if !cfg!(any(target_os = "linux", target_os = "macos"))
        && runtime.snapshot().has_pinned_outbounds()
        && (!balancers.is_empty() || observatory.is_some())
    {
        anyhow::bail!("this tunnel driver cannot activate outbound groups");
    }
    let pipeline = Pipeline::new(dns)
        .map_err(|error| anyhow::anyhow!("cannot compile the profile DNS pipeline: {error}"))?;
    runtime
        .replace_route_policy(router, pipeline, &outbounds, balancers, observatory)
        .ok_or_else(|| {
            anyhow::anyhow!("reconnect to activate an outbound added or changed in the profile")
        })
}

/// Poll the profile file and reload the runtime whenever its bytes change.
///
/// The watcher logs successful generation bumps and failed reloads (charging nothing to the
/// live snapshot), and is aborted when the returned task handle is dropped or aborted.
#[cfg(test)]
pub fn spawn_profile_watcher(
    runtime: Arc<Runtime>,
    path: PathBuf,
    mark: Option<u32>,
    interval: Duration,
) -> tokio::task::JoinHandle<()> {
    spawn_profile_watcher_with_options(
        runtime,
        path,
        mark,
        interval,
        None,
        None,
        DnsPreferences::default(),
    )
}

/// Poll the profile file while preserving a route overlay, rule-set cache and DNS preferences.
pub fn spawn_profile_watcher_with_options(
    runtime: Arc<Runtime>,
    path: PathBuf,
    mark: Option<u32>,
    interval: Duration,
    route_overlay: Option<RouteConfig>,
    rule_sets_dir: Option<PathBuf>,
    dns_preferences: DnsPreferences,
) -> tokio::task::JoinHandle<()> {
    let mut last = std::fs::read(&path).ok();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(interval).await;
            let current = std::fs::read(&path).ok();
            if current == last {
                continue;
            }
            last = current;
            match reload_profile_with_options_and_dns(
                &runtime,
                &path,
                mark,
                route_overlay.as_ref(),
                rule_sets_dir.as_deref(),
                &dns_preferences,
            ) {
                Ok(generation) => {
                    println!("ordonnanzd: profile reloaded; runtime generation {generation}");
                }
                Err(error) => {
                    eprintln!(
                        "ordonnanzd: profile reload failed; keeping runtime generation {}: {}",
                        runtime.generation(),
                        ordonnanz_observe::redaction::redact(&format!("{error:#}"))
                    );
                }
            }
        }
    })
}

/// Read the current runtime snapshot generation for a profile without changing anything.
///
/// # Errors
///
/// Returns an error when the profile cannot be loaded or compiled.
#[cfg(test)]
pub fn load_runtime(path: &Path, mark: Option<u32>) -> Result<Runtime> {
    use anyhow::Context as _;
    let profile = crate::profile::load_profile_with_options(path, mark, None, None)
        .with_context(|| format!("cannot load the initial profile {}", path.display()))?;
    let DaemonProfile {
        dns,
        router,
        outbounds,
        balancers,
        observatory,
        ..
    } = profile;
    runtime_from_parts(router, dns, outbounds, balancers, observatory)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ordonnanz_route::{Network, Query};
    use std::io::Write as _;

    fn profile_text(rule_direct: bool) -> String {
        let rules = if rule_direct {
            r#","rules":[{"outbound":"direct","domain_suffix":[".local.example"]}]"#
        } else {
            ""
        };
        format!(
            r#"{{
              "config_version": 1,
              "outbounds": [
                {{
                  "type": "vless",
                  "tag": "mock",
                  "server": "127.0.0.1",
                  "server_port": 443,
                  "uuid": "00112233-4455-6677-8899-aabbccddeeff",
                  "encryption": "none"
                }}
              ],
              "dns": {{
                "servers": [{{ "tag": "test", "address": "udp://127.0.0.1:53" }}],
                "final": "test"
              }},
              "route": {{ "final": "mock"{rules} }}
            }}"#
        )
    }

    fn temp_profile(name: &str, body: &str) -> PathBuf {
        let directory =
            std::env::temp_dir().join(format!("ordonnanzd-reload-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).expect("temp dir");
        let path = directory.join("profile.ordn");
        let mut file = std::fs::File::create(&path).expect("creates profile");
        file.write_all(body.as_bytes()).expect("writes profile");
        path
    }

    fn route_outbound(runtime: &Runtime, domain: &str) -> String {
        runtime
            .snapshot()
            .route(&Query::domain(domain, 443, Network::Tcp))
            .outbound
    }

    #[test]
    fn reload_swaps_route_and_dns_and_rolls_back_invalid_profiles() {
        let path = temp_profile("swap", &profile_text(false));
        let runtime = load_runtime(&path, None).expect("loads");
        assert_eq!(runtime.generation(), 1);
        assert_eq!(route_outbound(&runtime, "cdn.local.example"), "mock");

        std::fs::write(&path, profile_text(true)).expect("updates");
        let generation = reload_profile(&runtime, &path, None).expect("reloads");
        assert_eq!(generation, 2);
        assert_eq!(route_outbound(&runtime, "cdn.local.example"), "direct");
        assert_eq!(route_outbound(&runtime, "example.com"), "mock");

        let before = runtime.snapshot();
        std::fs::write(&path, "{ not json").expect("writes invalid");
        assert!(reload_profile(&runtime, &path, None).is_err());
        assert_eq!(runtime.generation(), 2);
        assert_eq!(before.generation(), 2);
        assert_eq!(route_outbound(&runtime, "cdn.local.example"), "direct");

        std::fs::write(
            &path,
            profile_text(true).replace("mock", "missing-outbound").replace(
                "\"route\": { \"final\": \"missing-outbound\"",
                "\"route\": { \"rules\": [{\"outbound\": \"missing-outbound\", \"ip_cidr\": [\"not-a-cidr\"]}], \"final\": \"mock\"",
            ),
        )
        .expect("writes invalid route");
        assert!(reload_profile(&runtime, &path, None).is_err());
        assert_eq!(runtime.generation(), 2);
        assert_eq!(route_outbound(&runtime, "cdn.local.example"), "direct");
        let _ = std::fs::remove_dir_all(path.parent().expect("parent"));
    }

    #[test]
    fn reload_keeps_the_active_connector_when_the_endpoint_changes() {
        let path = temp_profile("transport-change", &profile_text(false));
        let runtime = load_runtime(&path, None).expect("loads");
        let before = runtime.snapshot();

        let updated = profile_text(true).replace("\"server_port\": 443", "\"server_port\": 8443");
        std::fs::write(&path, updated).expect("updates profile");
        let error = reload_profile(&runtime, &path, None).expect_err("reconnect required");

        assert!(error.to_string().contains("reconnect"));
        assert_eq!(runtime.generation(), before.generation());
        assert_eq!(
            runtime
                .snapshot()
                .outbound("mock")
                .expect("old connector")
                .port(),
            443
        );
        assert_eq!(route_outbound(&runtime, "cdn.local.example"), "mock");
        let _ = std::fs::remove_dir_all(path.parent().expect("parent"));
    }

    #[test]
    fn unsupported_post_quantum_policy_refuses_startup_and_reload() {
        let path = temp_profile("pq-policy", &profile_text(false));
        let runtime = load_runtime(&path, None).expect("loads existing profile");
        let original_generation = runtime.generation();

        let mut strict: serde_json::Value =
            serde_json::from_str(&profile_text(true)).expect("profile JSON");
        strict["security"] = serde_json::json!({"post_quantum_policy": "require"});
        std::fs::write(&path, strict.to_string()).expect("writes strict policy");

        let Err(startup_error) = load_runtime(&path, None) else {
            panic!("strict profile was accepted at startup");
        };
        let reload_error = reload_profile(&runtime, &path, None).expect_err("refuses reload");
        assert!(format!("{startup_error:#}").contains("ORD3111"));
        assert!(reload_error.to_string().contains("ORD3111"));
        assert_eq!(runtime.generation(), original_generation);
        assert_eq!(route_outbound(&runtime, "cdn.local.example"), "mock");
        let _ = std::fs::remove_dir_all(path.parent().expect("parent"));
    }

    #[tokio::test]
    async fn watcher_reloads_changed_profile_and_ignores_failed_edits() {
        let path = temp_profile("watch", &profile_text(false));
        let runtime = Arc::new(load_runtime(&path, None).expect("loads"));
        let watcher = spawn_profile_watcher(
            Arc::clone(&runtime),
            path.clone(),
            None,
            Duration::from_millis(20),
        );

        std::fs::write(&path, profile_text(true)).expect("updates");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while runtime.generation() < 2 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(runtime.generation(), 2);
        assert_eq!(route_outbound(&runtime, "cdn.local.example"), "direct");

        std::fs::write(&path, "{ broken").expect("writes invalid");
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(runtime.generation(), 2);
        assert_eq!(route_outbound(&runtime, "cdn.local.example"), "direct");

        watcher.abort();
        let _ = std::fs::remove_dir_all(path.parent().expect("parent"));
    }
}

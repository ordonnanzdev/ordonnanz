//! Observe connection transitions independently of webview visibility.
//! Only fixed messages cross the native notification boundary.
mod native;

use crate::bridge::DesktopBridge;
use ordonnanz_control::daemon::{EventEntry, StatusResponse};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Alert {
    Changed,
    Offline,
    Restored,
    Interrupted,
    Failed,
    Reconnected,
    RecoveredNetwork,
}

impl Alert {
    fn body(self, fa: bool) -> &'static str {
        let (en, persian) = match self {
            Self::Changed => (
                "Network changed. Check VPN status.",
                "شبکه تغییر کرد. وضعیت VPN را بررسی کنید.",
            ),
            Self::Offline => ("Network connection lost.", "اتصال شبکه قطع شد."),
            Self::Restored => (
                "Network available again. Check VPN status.",
                "شبکه دوباره در دسترس است. وضعیت VPN را بررسی کنید.",
            ),
            Self::Interrupted => ("VPN connection interrupted.", "اتصال VPN قطع شد."),
            Self::Failed => (
                "VPN reconnect failed. Check Diagnostics.",
                "اتصال مجدد VPN ناموفق بود. عیب‌یابی را بررسی کنید.",
            ),
            Self::Reconnected => ("VPN reconnected.", "VPN دوباره وصل شد."),
            Self::RecoveredNetwork => (
                "VPN reconnected after a network change.",
                "پس از تغییر شبکه، VPN دوباره وصل شد.",
            ),
        };
        if fa { persian } else { en }
    }
}

#[derive(Default)]
struct Monitor {
    previous: Option<StatusResponse>,
    events: Option<Vec<EventEntry>>,
    network: Option<String>,
    changed: bool,
    interrupted: bool,
    failed: bool,
}

impl Monitor {
    fn observe(
        &mut self,
        status: StatusResponse,
        events: Option<Vec<EventEntry>>,
        network: Option<String>,
    ) -> Option<Alert> {
        let active = status.state == "active";
        let previous = self.previous.replace(status.clone());
        let was_active = previous.as_ref().is_some_and(|s| s.state == "active");
        let mut alert = None;
        let mut confirmed = false;
        if let Some(next) = events {
            if let Some(old) = &self.events {
                // The daemon returns a rolling log with second-resolution timestamps.
                let overlap = (0..=old.len().min(next.len()))
                    .rev()
                    .find(|&n| old[old.len() - n..] == next[..n])
                    .unwrap_or_default();
                for event in &next[overlap..] {
                    match event.kind.as_str() {
                        "reconnect" => {
                            self.interrupted = true;
                            self.failed = false;
                            alert = Some(Alert::Interrupted);
                        }
                        "reconnect_failed" if !self.failed => {
                            self.failed = true;
                            alert = Some(Alert::Failed);
                        }
                        "network_change" | "network_offline" | "network_restored" => {
                            self.changed = true;
                            alert = Some(match event.kind.as_str() {
                                "network_offline" => Alert::Offline,
                                "network_restored" => Alert::Restored,
                                _ => Alert::Changed,
                            });
                        }
                        "reconnected" => confirmed = true,
                        "down" => {
                            self.interrupted = false;
                            self.changed = false;
                            confirmed = false;
                            alert = None;
                        }
                        _ => {}
                    }
                }
            }
            self.events = Some(next);
        }
        if was_active && status.state == "starting" {
            self.interrupted = true;
        }
        if was_active && status.state == "error" {
            self.interrupted = true;
            alert.get_or_insert(Alert::Interrupted);
        }
        if let Some(path) = network {
            if let Some(old) = self.network.as_ref().filter(|old| **old != path) {
                if (active && was_active) || self.interrupted {
                    self.changed = true;
                    alert = Some(if path.is_empty() {
                        Alert::Offline
                    } else if old.is_empty() {
                        Alert::Restored
                    } else {
                        Alert::Changed
                    });
                }
            }
            self.network = Some(path);
        }
        if matches!(status.state.as_str(), "idle" | "stopping") {
            self.changed = false;
            self.interrupted = false;
            self.failed = false;
            return None;
        }
        let restarted = was_active
            && previous.as_ref().is_some_and(|s| {
                s.profile == status.profile
                    && s.since.is_some()
                    && status.since.is_some()
                    && s.since != status.since
            });
        if active && (confirmed || restarted || (self.interrupted && !was_active)) {
            alert = Some(if self.changed {
                Alert::RecoveredNetwork
            } else {
                Alert::Reconnected
            });
            self.interrupted = false;
            self.failed = false;
            self.changed = false;
        }
        alert
    }
}

#[derive(Default)]
struct Delivery {
    preferences: Option<(bool, bool)>,
    pending: Vec<Alert>,
    reopening: Option<bool>,
}

/// Session mailbox shared by the tray worker and the main window.
#[derive(Clone, Default)]
pub(crate) struct Alerts(Arc<Mutex<Delivery>>);

impl Alerts {
    /// Record the result even when the window has not loaded yet.
    pub(crate) fn reopening(&self, accepted: bool) {
        if let Ok(mut delivery) = self.0.lock() {
            delivery.reopening = Some(accepted);
        }
    }

    /// Keep monitoring while the window is hidden in the tray.
    pub(crate) fn start(&self, bridge: DesktopBridge) {
        let alerts = self.clone();
        std::thread::spawn(move || {
            let mut monitor = Monitor::default();
            loop {
                let events = bridge.events().ok();
                let status = bridge.status().ok();
                let state = status.as_ref().map(|s| s.state.clone());
                let observed = status.and_then(|status| {
                    let network = if matches!(status.state.as_str(), "active" | "error") {
                        native::network()
                    } else {
                        None
                    };
                    monitor.observe(status, events, network)
                });
                if let Some(body) = alerts.enqueue(observed, state.as_deref()) {
                    native::show(body);
                }
                std::thread::sleep(Duration::from_secs(3));
            }
        });
    }

    fn enqueue(&self, observed: Option<Alert>, state: Option<&str>) -> Option<&'static str> {
        let mut delivery = self.0.lock().ok()?;
        let (enabled, fa) = delivery.preferences?;
        // A successful up request can return while the tunnel is still starting.
        let reopened = match (delivery.reopening, state) {
            (Some(false), _) | (Some(true), Some("error")) => Some(Alert::Failed),
            (Some(true), Some("active")) => Some(Alert::Reconnected),
            _ => None,
        };
        if reopened.is_some() || matches!(state, Some("idle" | "stopping")) {
            delivery.reopening = None;
        }
        let alert = observed.or(reopened)?;
        if delivery.pending.len() == 50 {
            delivery.pending.remove(0);
        }
        delivery.pending.push(alert);
        enabled.then(|| alert.body(fa))
    }
}

/// Configure system delivery and collect application copies, without accepting arbitrary text.
#[tauri::command]
pub(crate) fn connection_notifications(
    alerts: tauri::State<'_, Alerts>,
    enabled: bool,
    persian: bool,
) -> Vec<&'static str> {
    let Ok(mut delivery) = alerts.inner().0.lock() else {
        return Vec::new();
    };
    delivery.preferences = Some((enabled, persian));
    delivery
        .pending
        .drain(..)
        .map(|event| event.body(persian))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    fn status(state: &str) -> StatusResponse {
        StatusResponse {
            state: state.into(),
            ..Default::default()
        }
    }
    fn events(kinds: &[&str]) -> Vec<EventEntry> {
        kinds
            .iter()
            .map(|kind| EventEntry {
                kind: kind.to_string(),
                at: 1,
                detail: "private".into(),
            })
            .collect()
    }
    #[test]
    fn network_return_does_not_confirm_a_tunnel() {
        let mut monitor = Monitor::default();
        let mut step = |state, path: &str| monitor.observe(status(state), None, Some(path.into()));
        assert_eq!(step("active", "a"), None);
        assert_eq!(step("error", ""), Some(Alert::Offline));
        assert_eq!(step("error", "b"), Some(Alert::Restored));
        assert_eq!(step("active", "b"), Some(Alert::RecoveredNetwork));
        assert_eq!(step("active", "b"), None);
        assert_eq!(step("active", "c"), Some(Alert::Changed));
        assert_eq!(step("idle", "c"), None);
        assert_eq!(step("active", "c"), None);
    }
    #[test]
    fn skips_history_and_handles_rolling_same_second_events_and_retries() {
        let mut monitor = Monitor::default();
        let mut step =
            |state, kinds: &[&str]| monitor.observe(status(state), Some(events(kinds)), None);
        assert_eq!(step("active", &["up", "reconnected"]), None);
        assert_eq!(
            step("error", &["reconnected", "reconnect"]),
            Some(Alert::Interrupted)
        );
        assert_eq!(
            step("error", &["reconnect", "reconnect_failed"]),
            Some(Alert::Failed)
        );
        assert_eq!(
            step("error", &["reconnect_failed", "reconnect_failed"]),
            None
        );
        assert_eq!(
            step("active", &["reconnect_failed", "reconnected"]),
            Some(Alert::Reconnected)
        );
        assert_eq!(step("active", &["reconnect_failed", "reconnected"]), None);
    }
    #[test]
    fn accepted_reopen_waits_for_confirmed_state() {
        let alerts = Alerts::default();
        alerts.0.lock().unwrap().preferences = Some((true, false));
        alerts.reopening(true);
        assert_eq!(alerts.enqueue(None, Some("starting")), None);
        assert_eq!(alerts.enqueue(None, None), None);
        assert_eq!(
            alerts.enqueue(None, Some("active")),
            Some("VPN reconnected.")
        );
        assert_eq!(alerts.enqueue(None, Some("active")), None);
        alerts.reopening(true);
        assert_eq!(
            alerts.enqueue(None, Some("error")),
            Some(Alert::Failed.body(false))
        );
    }
    #[test]
    fn muted_delivery_keeps_history_and_only_fixed_text_reaches_os() {
        let alerts = Alerts::default();
        alerts.reopening(true);
        assert_eq!(alerts.enqueue(None, Some("active")), None);
        alerts.0.lock().unwrap().preferences = Some((false, false));
        assert_eq!(alerts.enqueue(None, Some("active")), None);
        assert_eq!(alerts.0.lock().unwrap().pending, vec![Alert::Reconnected]);
        alerts.0.lock().unwrap().preferences = Some((true, true));
        assert_eq!(
            alerts.enqueue(Some(Alert::Reconnected), Some("active")),
            Some("VPN دوباره وصل شد.")
        );
        for alert in [
            Alert::Changed,
            Alert::Offline,
            Alert::Restored,
            Alert::Interrupted,
            Alert::Failed,
            Alert::Reconnected,
            Alert::RecoveredNetwork,
        ] {
            for fa in [false, true] {
                assert!(std::ffi::CString::new(alert.body(fa)).is_ok());
            }
        }
    }
}

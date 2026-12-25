//! The ordonnanz desktop shell host.
//!
//! The Tauri host owns the window/tray lifecycle and a typed bridge to the daemon control
//! socket. The webview receives no shell, filesystem, network or process capability; all
//! privileged tunnel work remains in `ordonnanzd`, the helper and the macOS Network
//! Extension. `--smoke` validates startup wiring headlessly for packaging/CI checks.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod bridge;
mod core;
mod core_install;
mod core_update;
mod deep_link;
#[cfg(any(unix, windows))]
mod instance;
mod log_export;
#[cfg(target_os = "macos")]
mod macos_route_cleanup;
#[cfg(target_os = "macos")]
mod macos_surfaces_agent;
mod macos_tun;
#[cfg(target_os = "macos")]
mod native_surfaces;
mod ne_host;
#[allow(dead_code)]
mod ne_ipc;
mod notifications;
mod release_check;
mod signing;
mod update_install;
mod update_package;
mod updater;
mod windows_elevation;

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use bridge::{BridgeError, DesktopBridge, control_socket_from_env};
use deep_link::{DeepLink, parse_deep_link};
use ordonnanz_control::daemon::DockVisibility;
use serde::{Deserialize, Serialize};
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, LogicalSize, Manager as _};

const ALLOWED_TRAY_ACTIONS: &[&str] =
    &["toggle_connection", "show", "profiles", "settings", "quit"];

struct PendingDeepLink(Mutex<Option<DeepLink>>);

#[derive(Default)]
struct QuitTip {
    ready: AtomicBool,
    confirmed: AtomicBool,
}

#[tauri::command]
fn register_quit_tip(state: tauri::State<'_, QuitTip>) {
    state.ready.store(true, Ordering::SeqCst);
}

#[tauri::command]
fn confirm_quit(app: AppHandle, state: tauri::State<'_, QuitTip>) {
    state.confirmed.store(true, Ordering::SeqCst);
    app.exit(0);
}

#[tauri::command]
async fn open_documentation(window: tauri::WebviewWindow) -> Result<(), &'static str> {
    const DOCS_URL: &str = "https://ordonnanzdev.github.io/docs";
    const OPEN_FAILED: &str = "Could not open documentation in the default browser.";
    if window.label() != "main" {
        return Err(OPEN_FAILED);
    }

    tauri::async_runtime::spawn_blocking(|| {
        use std::process::{Command, Stdio};

        #[cfg(target_os = "macos")]
        let mut browser = Command::new("/usr/bin/open");
        #[cfg(target_os = "linux")]
        let mut browser = Command::new("xdg-open");
        #[cfg(target_os = "windows")]
        let mut browser = {
            use std::os::windows::process::CommandExt as _;
            use std::path::PathBuf;
            use windows::Win32::System::Threading::CREATE_NO_WINDOW;

            let system_root = std::env::var_os("SystemRoot").ok_or(OPEN_FAILED)?;
            let mut command =
                Command::new(PathBuf::from(system_root).join("System32/rundll32.exe"));
            command
                .arg("url.dll,FileProtocolHandler")
                .creation_flags(CREATE_NO_WINDOW.0);
            command
        };

        browser
            .arg(DOCS_URL)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .ok()
            .filter(std::process::ExitStatus::success)
            .map(|_| ())
            .ok_or(OPEN_FAILED)
    })
    .await
    .map_err(|_| OPEN_FAILED)?
}

fn request_quit_tip(app: &AppHandle) -> bool {
    if !app.state::<QuitTip>().ready.load(Ordering::SeqCst) {
        return false;
    }
    let Some(window) = app.get_webview_window("main") else {
        return false;
    };
    if window
        .eval("window.dispatchEvent(new Event('ordonnanz-quit-requested'))")
        .is_err()
    {
        return false;
    }
    show_main(app);
    true
}

#[tauri::command]
fn validate_deep_link(input: String) -> Result<DeepLink, String> {
    parse_deep_link(&input)
}

#[tauri::command]
fn take_pending_deep_link(state: tauri::State<'_, PendingDeepLink>) -> Option<DeepLink> {
    state.0.lock().ok().and_then(|mut guard| guard.take())
}

struct TrayBehavior {
    close_to_tray: AtomicBool,
    start_minimized: AtomicBool,
    tray_available: AtomicBool,
    opening_window: AtomicBool,
    actions: Mutex<Vec<String>>,
}

fn default_tray_actions() -> Vec<String> {
    vec![
        "toggle_connection".to_string(),
        "show".to_string(),
        "quit".to_string(),
    ]
}

impl Default for TrayBehavior {
    fn default() -> Self {
        Self {
            close_to_tray: AtomicBool::new(false),
            start_minimized: AtomicBool::new(false),
            tray_available: AtomicBool::new(false),
            opening_window: AtomicBool::new(false),
            actions: Mutex::new(default_tray_actions()),
        }
    }
}

impl TrayBehavior {
    fn from_window_settings(window: Option<&ordonnanz_control::daemon::WindowSettings>) -> Self {
        let default = Self::default();
        let Some(window) = window else {
            return default;
        };
        let actions =
            validate_tray_actions(&window.tray_actions).unwrap_or_else(|_| default_tray_actions());
        Self {
            close_to_tray: AtomicBool::new(window.close_to_tray),
            start_minimized: AtomicBool::new(window.start_minimized),
            actions: Mutex::new(actions),
            ..default
        }
    }

    fn should_hide_on_close(&self) -> bool {
        self.close_to_tray.load(Ordering::SeqCst) && self.tray_available.load(Ordering::SeqCst)
    }

    fn should_start_minimized(&self) -> bool {
        self.start_minimized.load(Ordering::SeqCst) && self.tray_available.load(Ordering::SeqCst)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct WindowBehaviorRequest {
    #[serde(default)]
    dock_visibility: DockVisibility,
    close_to_tray: bool,
    start_minimized: bool,
    tray_actions: Vec<String>,
}

fn validate_tray_actions(actions: &[String]) -> Result<Vec<String>, BridgeError> {
    if actions.len() > 8 {
        return Err(BridgeError::invalid(
            "tray_actions may contain at most 8 actions",
        ));
    }
    let mut validated = Vec::with_capacity(actions.len());
    for action in actions {
        if !ALLOWED_TRAY_ACTIONS.contains(&action.as_str()) {
            return Err(BridgeError::invalid(format!(
                "unsupported tray action `{action}`"
            )));
        }
        if validated.contains(action) {
            return Err(BridgeError::invalid(
                "tray_actions must not contain duplicates",
            ));
        }
        validated.push(action.clone());
    }
    Ok(validated)
}

#[tauri::command]
fn set_window_behavior(
    app: AppHandle,
    state: tauri::State<'_, TrayBehavior>,
    request: WindowBehaviorRequest,
) -> Result<WindowBehaviorRequest, BridgeError> {
    let actions = validate_tray_actions(&request.tray_actions)?;
    update_dock(&app, Some(request.dock_visibility));
    state
        .close_to_tray
        .store(request.close_to_tray, Ordering::SeqCst);
    state
        .start_minimized
        .store(request.start_minimized, Ordering::SeqCst);
    if let Ok(mut guard) = state.actions.lock() {
        *guard = actions.clone();
    }
    Ok(WindowBehaviorRequest {
        dock_visibility: request.dock_visibility,
        close_to_tray: request.close_to_tray,
        start_minimized: request.start_minimized,
        tray_actions: actions,
    })
}

#[cfg(not(target_os = "macos"))]
fn update_dock(_: &AppHandle, _: Option<DockVisibility>) {}

#[cfg(target_os = "macos")]
fn update_dock(app: &AppHandle, mode: Option<DockVisibility>) {
    unsafe extern "C" {
        fn ordonnanz_dock_update(window: *mut std::ffi::c_void, mode: i32);
    }
    let handle = app.clone();
    let _ = app.run_on_main_thread(move || {
        let Some(window) = handle.get_webview_window("main") else {
            return;
        };
        let Ok(raw) = window.ns_window() else { return };
        if raw.is_null() {
            return;
        }
        let available = handle
            .state::<TrayBehavior>()
            .tray_available
            .load(Ordering::SeqCst);
        let mode = match (available, mode) {
            (false, _) | (_, Some(DockVisibility::Always)) => 0,
            (_, Some(DockVisibility::WhenVisible)) => 1,
            (_, Some(DockVisibility::Never)) => 2,
            (_, None) => -1,
        };
        // SAFETY: Tauri owns this live NSWindow on the main thread. The synchronous
        // Swift call borrows it and stores only a weak reference for notifications.
        unsafe { ordonnanz_dock_update(raw, mode) };
    });
}

#[cfg(any(test, target_os = "macos"))]
fn previous_archive(dir: &std::path::Path, remove: bool) -> Result<bool, std::io::Error> {
    let folder = dir.join("Previous.noindex");
    if folder.is_symlink() {
        return Err(std::io::ErrorKind::InvalidInput.into());
    }
    let archive = folder.join("ordonnanz.app.zip");
    match archive.symlink_metadata() {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
        Ok(meta) if !meta.is_file() => Err(std::io::ErrorKind::InvalidInput.into()),
        Ok(_) if remove => std::fs::remove_file(archive).map(|_| false),
        Ok(_) => Ok(true),
    }
}

#[tauri::command]
fn previous_mac_version(app: AppHandle, remove: bool) -> Result<bool, BridgeError> {
    #[cfg(target_os = "macos")]
    {
        let dir = app
            .path()
            .app_data_dir()
            .map_err(|_| BridgeError::internal("Cannot locate app data"))?;
        previous_archive(&dir, remove)
            .map_err(|_| BridgeError::internal("Cannot access the previous version archive"))
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (app, remove);
        Ok(false)
    }
}

#[tauri::command]
fn hide_to_tray(window: tauri::Window) -> Result<(), BridgeError> {
    window
        .hide()
        .map_err(|error| BridgeError::invalid(format!("cannot hide window: {error}")))?;
    update_dock(window.app_handle(), None);
    Ok(())
}

fn build_main_window(handle: &AppHandle) -> tauri::Result<tauri::WebviewWindow> {
    let config = handle
        .config()
        .app
        .windows
        .iter()
        .find(|window| window.label == "main")
        .ok_or(tauri::Error::WindowNotFound)?;
    tauri::WebviewWindowBuilder::from_config(handle, config)?.build()
}

fn reveal_main_window(window: &tauri::WebviewWindow) {
    let _ = window.unminimize();
    let _ = window.show();
    update_dock(window.app_handle(), None);
    let _ = window.set_focus();
}

fn show_main(handle: &AppHandle) {
    // The background agent may already own a fresh snapshot with no status change.
    #[cfg(target_os = "macos")]
    native_surfaces::request_reload();
    if let Some(window) = handle.get_webview_window("main") {
        reveal_main_window(&window);
        return;
    }
    let behavior = handle.state::<TrayBehavior>();
    if behavior.opening_window.swap(true, Ordering::SeqCst) {
        return;
    }

    // On Windows, building a WebView2 window inside a tray event handler can deadlock.
    let app = handle.clone();
    let spawn = std::thread::Builder::new().spawn(move || {
        match build_main_window(&app) {
            Ok(window) => {
                fit_window_to_monitor(&window);
                reveal_main_window(&window);
            }
            Err(error) => eprintln!("ordonnanz-desktop: cannot open window: {error}"),
        }
        app.state::<TrayBehavior>()
            .opening_window
            .store(false, Ordering::SeqCst);
    });
    if let Err(error) = spawn {
        behavior.opening_window.store(false, Ordering::SeqCst);
        eprintln!("ordonnanz-desktop: cannot start window creation: {error}");
    }
}

const WINDOW_MARGIN_LOGICAL: f64 = 24.0;

/// Clamp an oversized window's inner size into the monitor work area, keeping the margin.
fn clamped_window_size(
    current_width: f64,
    current_height: f64,
    work_width: f64,
    work_height: f64,
) -> Option<(f64, f64)> {
    let max_width = (work_width - WINDOW_MARGIN_LOGICAL * 2.0).max(320.0);
    let max_height = (work_height - WINDOW_MARGIN_LOGICAL * 2.0).max(480.0);
    if current_width <= max_width && current_height <= max_height {
        return None;
    }
    Some((current_width.min(max_width), current_height.min(max_height)))
}

/// Fit the main window inside the current monitor so title-bar controls stay reachable.
fn fit_window_to_monitor(window: &tauri::WebviewWindow) {
    let monitor = window
        .current_monitor()
        .ok()
        .flatten()
        .or_else(|| window.primary_monitor().ok().flatten());
    let Some(monitor) = monitor else {
        return;
    };
    let scale = monitor.scale_factor();
    if !scale.is_finite() || scale <= 0.0 {
        return;
    }
    let Ok(inner) = window.inner_size() else {
        return;
    };
    let work = monitor.work_area();
    let Some((width, height)) = clamped_window_size(
        f64::from(inner.width) / scale,
        f64::from(inner.height) / scale,
        f64::from(work.size.width) / scale,
        f64::from(work.size.height) / scale,
    ) else {
        return;
    };
    if window.set_size(LogicalSize::new(width, height)).is_ok() {
        let _ = window.center();
    }
}

fn tray_toggle_connection(handle: &AppHandle) {
    let bridge = handle.state::<DesktopBridge>().inner().clone();
    std::thread::spawn(move || {
        let Ok(status) = bridge.status() else {
            return;
        };
        if matches!(status.state.as_str(), "active" | "starting") {
            let _ = bridge.down(true);
        } else if status.state != "stopping" {
            let _ = bridge.up(status.profile);
        }
    });
}

fn setup_tray(app: &tauri::App) -> Result<(), Box<dyn std::error::Error>> {
    let show = MenuItem::with_id(app, "show", "Show ordonnanz", true, None::<&str>)?;
    let toggle = MenuItem::with_id(
        app,
        "toggle_connection",
        "Connect / Disconnect",
        true,
        None::<&str>,
    )?;
    let profiles = MenuItem::with_id(app, "profiles", "Profiles", true, None::<&str>)?;
    let settings = MenuItem::with_id(app, "settings", "Settings", true, None::<&str>)?;
    let quit = MenuItem::with_id(app, "quit", "Quit ordonnanz", true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&show, &toggle, &profiles, &settings, &quit])?;
    // Tray uses the same workspace artwork as the Dock/app icon, in color (not a template).
    let icon = tauri::image::Image::from_bytes(include_bytes!("../icons/128x128@2x.png"))?;
    TrayIconBuilder::with_id("main-tray")
        .icon(icon)
        .icon_as_template(false)
        .tooltip("ordonnanz")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id().as_ref() {
            "show" | "profiles" | "settings" => show_main(app),
            "toggle_connection" => tray_toggle_connection(app),
            "quit" => app.exit(0),
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                show_main(tray.app_handle());
            }
        })
        .build(app)?;
    Ok(())
}

fn main() {
    // The desktop host opens a control socket per bridge request and inherits the same
    // launchd soft open-file limit as the daemon it spawns.
    let _ = ordonnanz_control::raise_open_file_limit();
    let arguments: Vec<String> = std::env::args().collect();
    match arguments.get(1).map(String::as_str) {
        Some("--ordonnanz-release-version") => {
            println!("{}", env!("CARGO_PKG_VERSION"));
            return;
        }
        Some("--native-surfaces-agent") => {
            #[cfg(target_os = "macos")]
            {
                if let Err(error) = native_surfaces::run_headless_agent() {
                    eprintln!("ordonnanz surfaces agent: {error}");
                    std::process::exit(1);
                }
                return;
            }
            #[cfg(not(target_os = "macos"))]
            {
                eprintln!("ordonnanz surfaces agent: only available on macOS");
                std::process::exit(1);
            }
        }
        Some("--sign-helper-install") => {
            let result = signing::run_install_helper();
            if let Ok(executable) = std::env::current_exe()
                && executable
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.starts_with("ordonnanz-sign-helper-"))
            {
                let _ = std::fs::remove_file(executable);
            }
            if let Err(error) = result {
                eprintln!("ordonnanz sign helper: {error}");
                std::process::exit(1);
            }
            return;
        }
        Some("--sign-self") => match signing::sign_self_from_env() {
            Ok(message) => {
                println!("{message}");
                return;
            }
            Err(error) => {
                eprintln!("{error}");
                std::process::exit(1);
            }
        },
        _ => {}
    }
    if arguments.iter().any(|argument| argument == "--smoke") {
        println!("ordonnanz-desktop: smoke ok (headless startup check)");
        return;
    }
    let pending_link = arguments
        .iter()
        .skip(1)
        .find(|argument| argument.starts_with("ordonnanz://"))
        .and_then(|raw| parse_deep_link(raw).ok());
    #[cfg(any(unix, windows))]
    let has_deep_link = arguments
        .iter()
        .skip(1)
        .any(|argument| argument.starts_with("ordonnanz://"));
    #[cfg(any(unix, windows))]
    let activation_endpoint = instance::endpoint(&control_socket_from_env());
    #[cfg(any(unix, windows))]
    let mut activation_listener = None;
    #[cfg(any(unix, windows))]
    if !has_deep_link {
        match instance::claim(&activation_endpoint) {
            instance::Launch::Secondary => return,
            instance::Launch::Primary(listener) => activation_listener = Some(listener),
            instance::Launch::Unavailable => {}
        }
    }
    #[cfg(unix)]
    let cleanup_activation_socket = activation_listener.is_some().then_some(activation_endpoint);
    let supervisor = std::sync::Arc::new(core::CoreSupervisor::from_env());
    match supervisor.ensure() {
        core::CoreStart::Unavailable(error) => {
            eprintln!("ordonnanz-desktop: core unavailable: {error}");
        }
        core::CoreStart::Attached { pid } => {
            let _ = pid;
        }
        core::CoreStart::Spawned { pid } => {
            let _ = pid;
        }
    }
    supervisor.spawn_startup_watchdog();
    supervisor.spawn_core_orphan_cleanup();
    let alerts = notifications::Alerts::default();
    let reconnect_supervisor = supervisor.clone();
    let reconnect_alerts = alerts.clone();
    if let Err(error) = std::thread::Builder::new()
        .name("ordonnanz-auto-reconnect-prepare".to_string())
        .spawn(move || reconnect_supervisor.auto_reconnect_after_reopen(reconnect_alerts))
    {
        eprintln!("ordonnanz-desktop: auto-reconnect prepare worker failed: {error}");
    }
    #[cfg(target_os = "macos")]
    std::thread::spawn(crate::macos_tun::request_local_network_permission);
    let startup_window =
        DesktopBridge::with_timeout(control_socket_from_env(), Duration::from_secs(2))
            .settings()
            .ok()
            .map(|response| response.settings.window);
    let bridge = DesktopBridge::from_env().with_supervisor(supervisor.clone());
    #[cfg(target_os = "macos")]
    let surface_bridge = bridge.clone();
    let mut context = tauri::generate_context!();
    if cfg!(any(target_os = "windows", target_os = "linux"))
        && startup_window
            .as_ref()
            .is_some_and(|window| window.start_minimized)
    {
        for window in &mut context.config_mut().app.windows {
            if window.label == "main" {
                window.create = false;
            }
        }
    }
    let app = match tauri::Builder::default()
        .manage(supervisor.clone())
        .manage(bridge)
        .manage(alerts)
        .manage(release_check::UpdateStaging::default())
        .manage(TrayBehavior::from_window_settings(startup_window.as_ref()))
        .manage(QuitTip::default())
        .manage(PendingDeepLink(Mutex::new(pending_link)))
        .invoke_handler(tauri::generate_handler![
            notifications::connection_notifications,
            bridge::bridge_execute,
            bridge::daemon_status,
            bridge::daemon_up,
            bridge::daemon_down,
            bridge::daemon_recover,
            bridge::daemon_recovery,
            bridge::daemon_apply,
            bridge::daemon_profiles,
            bridge::daemon_resolve_route,
            bridge::daemon_dns_status,
            bridge::daemon_dns_flush,
            bridge::daemon_probe,
            bridge::daemon_logs,
            bridge::daemon_routing_logs,
            bridge::daemon_events,
            log_export::save_log_export,
            set_window_behavior,
            previous_mac_version,
            register_quit_tip,
            confirm_quit,
            open_documentation,
            hide_to_tray,
            validate_deep_link,
            take_pending_deep_link,
            release_check::check_for_update,
            release_check::stage_update,
            release_check::save_update_installer,
            release_check::install_update,
            bridge::native_extension_status,
            bridge::native_pick_provisioning_profile,
            bridge::native_choose_widget_icon,
            bridge::windows_helper_status,
            bridge::windows_helper_install,
            bridge::windows_helper_start,
            bridge::native_signing_identities,
            bridge::native_signing_setup,
            bridge::native_open_signing_target,
            bridge::native_sign_and_relaunch,
            bridge::native_open_system_settings,
            bridge::native_install_tun_helper,
            bridge::native_remove_scoped_ipv6_route,
            bridge::native_request_local_network_permission,
            bridge::native_open_local_network_settings,
            bridge::native_extension_activate,
            bridge::native_extension_deactivate,
            bridge::native_profile_install,
            bridge::native_profile_remove,
            bridge::core_install_status,
            bridge::core_install_core,
            bridge::core_uninstall_core,
            bridge::core_configure_path,
            bridge::core_remove_path,
            core_update::core_update_status,
            core_update::core_update_apply,
        ])
        .setup(move |app| {
            app.state::<notifications::Alerts>()
                .start(app.state::<DesktopBridge>().inner().clone());
            #[cfg(target_os = "macos")]
            app.state::<DesktopBridge>().observe_native_sessions();
            match setup_tray(app) {
                Ok(()) => app
                    .state::<TrayBehavior>()
                    .tray_available
                    .store(true, Ordering::SeqCst),
                Err(error) => {
                    eprintln!("ordonnanz-desktop: tray unavailable: {error}");
                }
            }
            if !app.state::<TrayBehavior>().should_start_minimized() {
                let window = match app.get_webview_window("main") {
                    Some(window) => window,
                    None => build_main_window(app.handle())?,
                };
                fit_window_to_monitor(&window);
                reveal_main_window(&window);
                fit_window_to_monitor(&window);
            } else if let Some(window) = app.get_webview_window("main") {
                fit_window_to_monitor(&window);
            }
            update_dock(
                app.handle(),
                Some(
                    startup_window
                        .as_ref()
                        .map(|w| w.dock_visibility)
                        .unwrap_or_default(),
                ),
            );
            #[cfg(any(unix, windows))]
            if let Some(listener) = activation_listener {
                let handle = app.handle().clone();
                listener.spawn(move || show_main(&handle));
            }
            Ok(())
        })
        .on_window_event(|window, event| {
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                let behavior = window.app_handle().state::<TrayBehavior>();
                if behavior.should_hide_on_close() {
                    api.prevent_close();
                    if window.hide().is_ok() {
                        update_dock(window.app_handle(), None);
                    }
                } else if request_quit_tip(window.app_handle()) {
                    api.prevent_close();
                }
            }
        })
        .build(context)
    {
        Ok(app) => app,
        Err(error) => {
            supervisor.finish(supervisor.keep_core_running_in_background());
            #[cfg(unix)]
            if let Some(path) = &cleanup_activation_socket {
                instance::cleanup(path);
            }
            eprintln!("ordonnanz-desktop: {error}");
            std::process::exit(1);
        }
    };
    #[cfg(target_os = "macos")]
    native_surfaces::start(surface_bridge);
    #[cfg(target_os = "macos")]
    native_surfaces::request_reload();
    #[cfg(target_os = "macos")]
    if let Err(error) = std::thread::Builder::new()
        .name("ordonnanz-surfaces-agent".to_string())
        .spawn(|| {
            let _ = macos_surfaces_agent::ensure_installed();
        })
    {
        eprintln!("ordonnanz-desktop: surfaces agent worker failed: {error}");
        let _ = macos_surfaces_agent::ensure_installed();
    }
    app.run(move |handle, event| {
        #[cfg(target_os = "macos")]
        if matches!(&event, tauri::RunEvent::Reopen { .. }) {
            show_main(handle);
        }
        if let tauri::RunEvent::ExitRequested { api, code, .. } = &event
            && matches!(code, None | Some(0))
            && !handle
                .state::<QuitTip>()
                .confirmed
                .swap(false, Ordering::SeqCst)
            && request_quit_tip(handle)
        {
            api.prevent_exit();
        }
        if let tauri::RunEvent::Exit = event {
            #[cfg(target_os = "macos")]
            let keep_core_running =
                supervisor.keep_core_running_in_background() || macos_surfaces_agent::is_active();
            #[cfg(not(target_os = "macos"))]
            let keep_core_running = supervisor.keep_core_running_in_background();
            #[cfg(target_os = "macos")]
            native_surfaces::shutdown();
            supervisor.finish(keep_core_running);
            #[cfg(unix)]
            if let Some(path) = &cleanup_activation_socket {
                instance::cleanup(path);
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn previous_version_only_removes_the_fixed_archive() {
        let root = tempfile::tempdir().unwrap();
        let folder = root.path().join("Previous.noindex");
        std::fs::create_dir(&folder).unwrap();
        let other = folder.join("settings.json");
        std::fs::write(&other, "{}").unwrap();
        let archive = folder.join("ordonnanz.app.zip");
        std::fs::write(&archive, "archive").unwrap();
        assert!(previous_archive(root.path(), false).unwrap());
        assert!(!previous_archive(root.path(), true).unwrap());
        assert!(!archive.exists() && other.exists());
        assert!(!previous_archive(root.path(), true).unwrap());
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&other, &archive).unwrap();
            assert!(previous_archive(root.path(), true).is_err());
            assert!(other.exists());
        }
    }

    #[test]
    fn the_capability_manifest_grants_no_shell_or_filesystem_access() {
        let manifest = include_str!("../capabilities/default.json");
        assert!(manifest.contains("core:default"));
        for forbidden in ["shell:", "fs:", "http:", "process:", "dialog:"] {
            assert!(
                !manifest.contains(forbidden),
                "forbidden permission {forbidden}"
            );
        }
    }

    #[test]
    fn macos_signing_manifest_and_export_template_are_consistent_and_secret_free() {
        let manifest = include_str!("../macos/signing-manifest.json");
        let parsed: serde_json::Value = serde_json::from_str(manifest).expect("manifest json");
        assert_eq!(parsed["schema_version"], 1);
        assert_eq!(parsed["bundle_identifier"], "org.ordonnanz.desktop");
        assert_eq!(parsed["hardened_runtime"], true);
        assert_eq!(parsed["notarization_required"], true);
        assert_eq!(parsed["stapling_required"], true);
        assert!(
            parsed["required_entitlements"]
                .as_array()
                .expect("entitlements")
                .iter()
                .any(|value| value == "com.apple.developer.networking.networkextension")
        );
        for secret_marker in ["BEGIN PRIVATE KEY", "password=", "APPLE_ID="] {
            assert!(!manifest.contains(secret_marker));
        }
        let export_plist = include_str!("../macos/ExportOptions.plist");
        assert!(export_plist.contains("developer-id"));
        assert!(export_plist.contains("hardenedRuntime"));
        assert!(export_plist.contains("${APPLE_TEAM_ID}"));
        assert!(!export_plist.contains("BEGIN PRIVATE KEY"));
    }

    #[test]
    fn network_extension_skeleton_declares_provider_ipc_and_entitlements() {
        let plist = include_str!("../macos/NetworkExtension/Info.plist");
        assert!(plist.contains("com.apple.networkextension.packet-tunnel"));
        assert!(plist.contains("PacketTunnelProvider"));
        assert!(plist.contains("<string>SYSX</string>"));
        assert!(plist.contains("<key>NEMachServiceName</key>"));
        assert!(plist.contains("group.org.ordonnanz.desktop.packet-tunnel"));
        assert!(plist.contains("NSSystemExtensionUsageDescription"));
        let entry = include_str!("../macos/NetworkExtension/main.swift");
        assert!(entry.contains("NEProvider.startSystemExtensionMode()"));
        let entitlements =
            include_str!("../macos/NetworkExtension/PacketTunnelProvider.entitlements");
        assert!(entitlements.contains("com.apple.developer.networking.networkextension"));
        assert!(entitlements.contains("packet-tunnel-provider-systemextension"));
        assert!(entitlements.contains("com.apple.security.app-sandbox"));
        assert!(entitlements.contains("group.org.ordonnanz.desktop"));
        let host_entitlements = include_str!("../macos/ordonnanz-desktop.entitlements");
        assert!(host_entitlements.contains("com.apple.developer.networking.networkextension"));
        assert!(host_entitlements.contains("packet-tunnel-provider-systemextension"));
        assert!(host_entitlements.contains("com.apple.developer.system-extension.install"));
        assert!(host_entitlements.contains("group.org.ordonnanz.desktop"));
        let xpc = include_str!("../macos/NetworkExtension/PacketTunnelXPC.swift");
        assert!(xpc.contains("NEMachServiceName"));
        assert!(xpc.contains("validatePeer"));
        assert!(xpc.contains("xpc_connection_create_mach_service"));
        assert!(!xpc.contains("print("));
        let swift = include_str!("../macos/NetworkExtension/PacketTunnelProvider.swift");
        assert!(swift.contains("NEPacketTunnelProvider"));
        assert!(swift.contains("cancelTunnelWithError"));
        let manager = include_str!("../macos/NetworkExtension/TunnelManager.swift");
        assert!(manager.contains("NETunnelProviderManager"));
        assert!(manager.contains("providerBundleIdentifier"));
        assert!(manager.contains("startVPNTunnel"));
        assert!(manager.contains("stopVPNTunnel"));
        assert!(manager.contains("org.ordonnanz.desktop.packet-tunnel"));
        assert!(manager.contains("startSynchronously"));
        assert!(!manager.contains("print("));
        let bridge = include_str!("../macos/NetworkExtension/NetworkExtensionBridge.swift");
        assert!(bridge.contains("ordonnanz_ne_start"));
        assert!(bridge.contains("ordonnanz_ne_stop"));
        assert!(bridge.contains("ordonnanz_ne_activate_extension"));
        assert!(bridge.contains("ordonnanz_ne_deactivate_extension"));
        assert!(bridge.contains("ordonnanz_ne_extension_status"));
        assert!(bridge.contains("ordonnanz_ne_install_profile"));
        assert!(bridge.contains("ordonnanz_ne_remove_profile"));
        assert!(!bridge.contains("print("));
        let manager = include_str!("../macos/NetworkExtension/SystemExtensionManager.swift");
        assert!(manager.contains("OSSystemExtensionRequest.activationRequest"));
        assert!(manager.contains("OSSystemExtensionRequest.deactivationRequest"));
        assert!(manager.contains("OSSystemExtensionRequest.propertiesRequest"));
        assert!(manager.contains("requestNeedsUserApproval"));
        assert!(!manager.contains("print("));
        assert!(swift.contains("readPackets"));
        assert!(swift.contains("PacketTunnelIPC"));
        assert!(!swift.contains("print("));
        let ipc = include_str!("../macos/NetworkExtension/NetworkExtensionIPC.swift");
        assert!(ipc.contains("PacketTunnelIPC"));
        assert!(ipc.contains("maxPayload = 4096"));
        assert!(!ipc.contains("print("));
        let fixture = include_str!("../../../tests/fixtures/desktop/ne-ipc.json");
        assert!(fixture.contains("packet_frame_hex"));
    }

    #[test]
    fn tray_actions_are_allowlisted_and_validated() {
        assert!(validate_tray_actions(&["show".to_string(), "quit".to_string()]).is_ok());
        assert!(validate_tray_actions(&["shell".to_string()]).is_err());
        assert!(validate_tray_actions(&["show".to_string(), "show".to_string()]).is_err());
        let behavior = TrayBehavior::default();
        assert!(!behavior.close_to_tray.load(Ordering::SeqCst));
        assert!(!behavior.start_minimized.load(Ordering::SeqCst));
        assert!(!behavior.should_hide_on_close());
        behavior.close_to_tray.store(true, Ordering::SeqCst);
        assert!(!behavior.should_hide_on_close());
        behavior.tray_available.store(true, Ordering::SeqCst);
        assert!(behavior.should_hide_on_close());
        behavior.start_minimized.store(true, Ordering::SeqCst);
        assert!(behavior.should_start_minimized());
    }

    #[test]
    fn oversized_windows_are_clamped_to_the_monitor_work_area() {
        assert_eq!(clamped_window_size(1120.0, 760.0, 1920.0, 1040.0), None);
        assert_eq!(
            clamped_window_size(1120.0, 760.0, 1024.0, 720.0),
            Some((976.0, 672.0))
        );
        assert_eq!(
            clamped_window_size(1120.0, 760.0, 960.0, 1080.0),
            Some((912.0, 760.0))
        );
        assert_eq!(clamped_window_size(280.0, 500.0, 300.0, 600.0), None);
    }

    #[test]
    fn window_keeps_native_titlebar_controls_and_reads_saved_behavior() {
        let config: serde_json::Value =
            serde_json::from_str(include_str!("../tauri.conf.json")).expect("tauri config json");
        let window = &config["app"]["windows"][0];
        assert_eq!(window["decorations"], true);
        assert_eq!(window["resizable"], true);
        assert_eq!(window["maximizable"], true);
        assert_eq!(window["minimizable"], true);
        assert_eq!(window["closable"], true);
        let settings = ordonnanz_control::daemon::WindowSettings {
            close_to_tray: true,
            start_minimized: true,
            tray_actions: vec!["show".to_string(), "quit".to_string()],
            ..Default::default()
        };
        let behavior = TrayBehavior::from_window_settings(Some(&settings));
        assert!(behavior.close_to_tray.load(Ordering::SeqCst));
        assert!(behavior.start_minimized.load(Ordering::SeqCst));
        assert!(!behavior.should_hide_on_close());
        behavior.tray_available.store(true, Ordering::SeqCst);
        assert!(behavior.should_hide_on_close());
    }
}

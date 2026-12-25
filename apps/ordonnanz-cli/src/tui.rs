//! Interactive terminal dashboard for `ordonnanz tui`.
//!
//! Invariants: interactive rendering only starts when stdin and stdout are real terminals, while
//! `--once` and `--json` keep deterministic snapshot output for scripts; every action speaks the
//! `/v1` daemon control API through [`DaemonClient`]; key bindings come from
//! `settings.shortcuts` with the shared defaults as fallback; a daemon failure is shown in the
//! dashboard and retried on the next refresh instead of hiding the screen.

use std::collections::BTreeMap;
use std::io::{IsTerminal as _, Write as _};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use clap::Args;
use ordonnanz_control::daemon::{
    ConnectionView, DaemonClient, DaemonClientError, DnsStatusResponse, DownRequest,
    FlowAttribution, FlowDecision, FlowIngress, FlowState, LogEntry, ProfileView,
    ShortcutsSettings, StatusResponse, UpRequest, default_shortcut_bindings,
};
use ratatui::Frame;
use ratatui::crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::Line;
use ratatui::widgets::{
    Block, Borders, Cell, Clear, List, ListItem, Paragraph, Row, Table, TableState, Tabs, Wrap,
};

/// `ordonnanz tui`
#[derive(Debug, Args)]
pub struct TuiArgs {
    /// Control socket path; defaults to the XDG runtime path.
    #[arg(long)]
    pub socket: Option<PathBuf>,
    /// Render one dashboard frame and exit (useful for snapshots and tests).
    #[arg(long)]
    pub once: bool,
    /// Print one JSON snapshot instead of the dashboard.
    #[arg(long)]
    pub json: bool,
    /// Refresh interval in milliseconds for the interactive loop.
    #[arg(long, default_value_t = 1000)]
    pub interval_ms: u64,
}

struct Snapshot {
    status: StatusResponse,
    profiles: Vec<ProfileView>,
    dns: Option<DnsStatusResponse>,
}

fn fetch_snapshot(client: &DaemonClient) -> Result<Snapshot, DaemonClientError> {
    let status = client.status()?;
    let profiles = client.profiles().unwrap_or_default();
    let dns = client.dns_status().ok();
    Ok(Snapshot {
        status,
        profiles,
        dns,
    })
}

fn print_plain_snapshot(snapshot: &Snapshot) {
    let status = &snapshot.status;
    println!("ordonnanz tui  (q or Ctrl-C to quit)");
    println!(
        "state: {}  profile: {}",
        status.state,
        status.profile.as_deref().unwrap_or("(none)")
    );
    println!(
        "generation: {}  resolver: {}",
        status.generation,
        status.resolver.as_deref().unwrap_or("(off)")
    );
    println!("bytes: {} up, {} down", status.bytes_up, status.bytes_down);
    if let Some(reason) = &status.last_exit_reason {
        println!("last exit: {reason}");
    }
    println!("profiles:");
    for profile in &snapshot.profiles {
        let marker = if profile.active { "*" } else { " " };
        println!(" {marker} {} (valid: {})", profile.name, profile.valid);
    }
    if let Some(dns) = &snapshot.dns {
        println!("dns: {} ({} server(s))", dns.mode, dns.servers.len());
    }
}

fn snapshot_json(snapshot: &Snapshot) -> Result<String, serde_json::Error> {
    let document = serde_json::json!({
        "status": snapshot.status,
        "profiles": snapshot.profiles,
        "dns": snapshot.dns,
    });
    serde_json::to_string_pretty(&document)
}

/// Run the `tui` command.
pub fn run(args: &TuiArgs) -> ExitCode {
    let client = match crate::daemon_cli::client(args.socket.as_deref()) {
        Ok(client) => client,
        Err(error) => return crate::daemon_cli::finish_anyhow(error),
    };
    if args.json {
        let snapshot = match fetch_snapshot(&client) {
            Ok(snapshot) => snapshot,
            Err(error) => return crate::daemon_cli::report_error(error),
        };
        return match snapshot_json(&snapshot) {
            Ok(rendered) => {
                println!("{rendered}");
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("ordonnanz: cannot encode TUI snapshot: {error}");
                ExitCode::from(1)
            }
        };
    }
    if args.once || !std::io::stdin().is_terminal() || !std::io::stdout().is_terminal() {
        let snapshot = match fetch_snapshot(&client) {
            Ok(snapshot) => snapshot,
            Err(error) => return crate::daemon_cli::report_error(error),
        };
        print_plain_snapshot(&snapshot);
        let _ = std::io::stdout().flush();
        return ExitCode::SUCCESS;
    }
    match run_interactive(&client, args.interval_ms.max(100)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("ordonnanz: terminal dashboard failed: {error}");
            ExitCode::from(1)
        }
    }
}

/// Tab order shared with the `tui.tab-*` shortcuts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tab {
    Dashboard,
    Profiles,
    Connections,
    Logs,
}

impl Tab {
    const ALL: [Self; 4] = [
        Self::Dashboard,
        Self::Profiles,
        Self::Connections,
        Self::Logs,
    ];

    fn index(self) -> usize {
        match self {
            Self::Dashboard => 0,
            Self::Profiles => 1,
            Self::Connections => 2,
            Self::Logs => 3,
        }
    }

    fn from_index(index: usize) -> Self {
        Self::ALL.get(index).copied().unwrap_or(Self::Dashboard)
    }

    fn title(self) -> &'static str {
        match self {
            Self::Dashboard => "Dashboard",
            Self::Profiles => "Profiles",
            Self::Connections => "Connections",
            Self::Logs => "Logs",
        }
    }
}

/// Effective terminal shortcut bindings: shared defaults merged with daemon settings.
#[derive(Debug, Clone)]
struct ResolvedShortcuts {
    enabled: bool,
    show_hints: bool,
    vim_keys: bool,
    bindings: BTreeMap<String, String>,
}

impl ResolvedShortcuts {
    fn from_settings(settings: &ShortcutsSettings) -> Self {
        let mut bindings = default_shortcut_bindings();
        for (action, chord) in &settings.bindings {
            if chord.is_empty() || ordonnanz_control::daemon::is_valid_shortcut_chord(chord) {
                bindings.insert(action.clone(), chord.clone());
            }
        }
        Self {
            enabled: settings.enabled,
            show_hints: settings.show_hints,
            vim_keys: settings.vim_keys,
            bindings,
        }
    }

    fn binding(&self, action: &str) -> &str {
        self.bindings.get(action).map(String::as_str).unwrap_or("")
    }

    fn actions_for_chord(&self, chord: &str) -> Vec<&str> {
        self.bindings
            .iter()
            .filter(|(action, binding)| {
                action.starts_with("tui.")
                    && (self.vim_keys || !action.starts_with("tui.vim."))
                    && binding.as_str() == chord
            })
            .map(|(action, _)| action.as_str())
            .collect()
    }
}

/// Action returned to the event loop after a key press.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Command {
    Quit,
    Connect(Option<String>),
    Disconnect,
}

/// What the confirmation modal will execute after the user confirms it.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ConfirmAction {
    Connect(Option<String>),
    Disconnect,
}

impl ConfirmAction {
    fn into_command(self) -> Command {
        match self {
            Self::Connect(profile) => Command::Connect(profile),
            Self::Disconnect => Command::Disconnect,
        }
    }
}

/// Detail view shown inside the details modal; indices resolve against current rows.
#[derive(Debug, Clone, PartialEq, Eq)]
enum DetailView {
    Profile(usize),
    Connection(usize),
}

/// One modal dialog layer rendered above the dashboard. While a modal is open it owns the
/// keyboard except for the always-available Ctrl+C quit.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Modal {
    Help,
    Confirm(ConfirmAction),
    Details(DetailView),
    Message {
        title: String,
        body: Vec<String>,
        error: bool,
    },
}

/// Normalize a crossterm key event to the canonical chord grammar shared with desktop settings.
fn key_event_chord(key: &KeyEvent) -> Option<String> {
    if key.kind == KeyEventKind::Release {
        return None;
    }
    let mut code = key.code;
    let mut shift = key.modifiers.contains(KeyModifiers::SHIFT);
    if code == KeyCode::BackTab {
        code = KeyCode::Tab;
        shift = true;
    }
    let token = match code {
        KeyCode::Char(' ') => "space".to_string(),
        KeyCode::Char(character) => {
            let lower = character.to_ascii_lowercase();
            if lower.is_ascii_lowercase() || lower.is_ascii_digit() {
                lower.to_string()
            } else if matches!(
                lower,
                '?' | '/' | ',' | '.' | ';' | '\'' | '[' | ']' | '-' | '=' | '\\' | '`'
            ) {
                shift = false;
                lower.to_string()
            } else {
                return None;
            }
        }
        KeyCode::Enter => "enter".to_string(),
        KeyCode::Esc => "escape".to_string(),
        KeyCode::Tab => "tab".to_string(),
        KeyCode::Backspace => "backspace".to_string(),
        KeyCode::Delete => "delete".to_string(),
        KeyCode::Insert => "insert".to_string(),
        KeyCode::Home => "home".to_string(),
        KeyCode::End => "end".to_string(),
        KeyCode::PageUp => "pageup".to_string(),
        KeyCode::PageDown => "pagedown".to_string(),
        KeyCode::Up => "up".to_string(),
        KeyCode::Down => "down".to_string(),
        KeyCode::Left => "left".to_string(),
        KeyCode::Right => "right".to_string(),
        KeyCode::F(number) if (1..=12).contains(&number) => format!("f{number}"),
        _ => return None,
    };
    let mut modifiers: Vec<&str> = Vec::new();
    if key.modifiers.contains(KeyModifiers::CONTROL) {
        modifiers.push("ctrl");
    }
    if key.modifiers.contains(KeyModifiers::ALT) {
        modifiers.push("alt");
    }
    if shift {
        modifiers.push("shift");
    }
    if key.modifiers.contains(KeyModifiers::SUPER) {
        modifiers.push("meta");
    }
    if modifiers.is_empty() {
        Some(token)
    } else {
        Some(format!("{}+{}", modifiers.join("+"), token))
    }
}

struct AppState {
    tab: Tab,
    status: Option<StatusResponse>,
    profiles: Vec<ProfileView>,
    dns: Option<DnsStatusResponse>,
    connections: Vec<ConnectionView>,
    logs: Vec<LogEntry>,
    selected_profile: usize,
    selected_connection: usize,
    log_scroll: usize,
    modal: Option<Modal>,
    shortcuts: ResolvedShortcuts,
    error: Option<String>,
    notice: Option<String>,
    last_refresh: Instant,
}

impl AppState {
    fn new() -> Self {
        Self {
            tab: Tab::Dashboard,
            status: None,
            profiles: Vec::new(),
            dns: None,
            connections: Vec::new(),
            logs: Vec::new(),
            selected_profile: 0,
            selected_connection: 0,
            log_scroll: 0,
            modal: None,
            shortcuts: ResolvedShortcuts::from_settings(&ShortcutsSettings::default()),
            error: None,
            notice: None,
            last_refresh: Instant::now(),
        }
    }

    fn clamp_selections(&mut self) {
        self.selected_profile = self
            .selected_profile
            .min(self.profiles.len().saturating_sub(1));
        self.selected_connection = self
            .selected_connection
            .min(self.connections.len().saturating_sub(1));
        self.log_scroll = self.log_scroll.min(self.logs.len().saturating_sub(1));
    }

    fn selected_profile_name(&self) -> Option<String> {
        self.profiles
            .get(self.selected_profile)
            .map(|profile| profile.name.clone())
    }

    fn toggle_connection_action(&self) -> ConfirmAction {
        let connected = self
            .status
            .as_ref()
            .is_some_and(|status| status.state == "active" || status.state == "starting");
        if connected {
            ConfirmAction::Disconnect
        } else {
            ConfirmAction::Connect(None)
        }
    }

    fn request_toggle_connection(&mut self) {
        let action = self.toggle_connection_action();
        self.modal = Some(Modal::Confirm(action));
    }

    fn request_activate(&mut self) {
        match self.tab {
            Tab::Dashboard => self.request_toggle_connection(),
            Tab::Profiles => {
                let action = match self.selected_profile_name() {
                    Some(profile) => ConfirmAction::Connect(Some(profile)),
                    None => self.toggle_connection_action(),
                };
                self.modal = Some(Modal::Confirm(action));
            }
            Tab::Connections | Tab::Logs => {}
        }
    }

    fn open_details(&mut self) {
        match self.tab {
            Tab::Profiles | Tab::Dashboard => {
                if self.profiles.get(self.selected_profile).is_some() {
                    self.modal = Some(Modal::Details(DetailView::Profile(self.selected_profile)));
                } else {
                    self.modal = Some(Modal::Message {
                        title: "Profile details".to_string(),
                        body: vec![
                            "No profiles yet. Create or import a profile first, then select it here."
                                .to_string(),
                        ],
                        error: false,
                    });
                }
            }
            Tab::Connections => {
                if self.connections.get(self.selected_connection).is_some() {
                    self.modal = Some(Modal::Details(DetailView::Connection(
                        self.selected_connection,
                    )));
                } else {
                    self.modal = Some(Modal::Message {
                        title: "Connection details".to_string(),
                        body: vec![
                            "No live or recent connections to show. Connect a profile to see flows here."
                                .to_string(),
                        ],
                        error: false,
                    });
                }
            }
            Tab::Logs => {
                self.modal = Some(Modal::Message {
                    title: "Details".to_string(),
                    body: vec![
                        "Open the Dashboard, Profiles or Connections tab and select an item to see its details."
                            .to_string(),
                    ],
                    error: false,
                });
            }
        }
    }

    fn next_tab(&mut self) {
        self.tab = Tab::from_index((self.tab.index() + 1) % Tab::ALL.len());
    }

    fn previous_tab(&mut self) {
        self.tab = Tab::from_index((self.tab.index() + Tab::ALL.len() - 1) % Tab::ALL.len());
    }

    fn move_selection(&mut self, delta: isize) {
        match self.tab {
            Tab::Dashboard => {}
            Tab::Profiles => {
                if self.profiles.is_empty() {
                    self.selected_profile = 0;
                } else {
                    let next = self.selected_profile as isize + delta;
                    self.selected_profile =
                        next.clamp(0, self.profiles.len() as isize - 1) as usize;
                }
            }
            Tab::Connections => {
                if self.connections.is_empty() {
                    self.selected_connection = 0;
                } else {
                    let next = self.selected_connection as isize + delta;
                    self.selected_connection =
                        next.clamp(0, self.connections.len() as isize - 1) as usize;
                }
            }
            Tab::Logs => {
                if delta > 0 {
                    self.log_scroll = (self.log_scroll + 1).min(self.logs.len().saturating_sub(1));
                } else {
                    self.log_scroll = self.log_scroll.saturating_sub(1);
                }
            }
        }
    }

    fn handle_modal_key(&mut self, key: KeyEvent) -> Option<Command> {
        let modal = self.modal.clone()?;
        let plain_modifiers = !key.modifiers.contains(KeyModifiers::CONTROL)
            && !key.modifiers.contains(KeyModifiers::ALT)
            && !key.modifiers.contains(KeyModifiers::SUPER);
        let confirm =
            plain_modifiers && matches!(key.code, KeyCode::Enter | KeyCode::Char('y' | 'Y'));
        let cancel = key.code == KeyCode::Esc
            || (plain_modifiers && matches!(key.code, KeyCode::Char('n' | 'N')));
        match modal {
            Modal::Help => {
                if key.code == KeyCode::Esc
                    || key.code == KeyCode::Enter
                    || cancel
                    || (self.shortcuts.enabled
                        && key_event_chord(&key).is_some_and(|chord| {
                            self.shortcuts
                                .actions_for_chord(&chord)
                                .contains(&"tui.help")
                        }))
                {
                    self.modal = None;
                }
                None
            }
            Modal::Confirm(action) => {
                if confirm {
                    self.modal = None;
                    return Some(action.into_command());
                }
                if cancel {
                    self.modal = None;
                }
                None
            }
            Modal::Details(_) => {
                if key.code == KeyCode::Esc
                    || key.code == KeyCode::Enter
                    || (self.shortcuts.enabled
                        && key_event_chord(&key).is_some_and(|chord| {
                            self.shortcuts
                                .actions_for_chord(&chord)
                                .contains(&"tui.details")
                        }))
                {
                    self.modal = None;
                }
                None
            }
            Modal::Message { .. } => {
                if key.code == KeyCode::Esc || key.code == KeyCode::Enter || cancel {
                    self.modal = None;
                }
                None
            }
        }
    }

    fn handle_key(&mut self, key: KeyEvent) -> Option<Command> {
        if key.kind == KeyEventKind::Release {
            return None;
        }
        let control = key.modifiers.contains(KeyModifiers::CONTROL);
        if control && matches!(key.code, KeyCode::Char('c' | 'C')) {
            return Some(Command::Quit);
        }
        if self.modal.is_some() {
            return self.handle_modal_key(key);
        }
        if key.code == KeyCode::Esc {
            return None;
        }
        // Arrow keys are fixed terminal navigation so movement works on every OS/terminal
        // even when configurable shortcuts are off, unbound or customized.
        let navigation_modifiers_free = !key.modifiers.contains(KeyModifiers::CONTROL)
            && !key.modifiers.contains(KeyModifiers::ALT)
            && !key.modifiers.contains(KeyModifiers::SUPER);
        if navigation_modifiers_free {
            match key.code {
                KeyCode::Up => {
                    self.move_selection(-1);
                    return None;
                }
                KeyCode::Down => {
                    self.move_selection(1);
                    return None;
                }
                KeyCode::Left => {
                    self.previous_tab();
                    return None;
                }
                KeyCode::Right => {
                    self.next_tab();
                    return None;
                }
                _ => {}
            }
        }
        if !self.shortcuts.enabled {
            return None;
        }
        let chord = key_event_chord(&key)?;
        let actions: Vec<String> = self
            .shortcuts
            .actions_for_chord(&chord)
            .into_iter()
            .map(str::to_string)
            .collect();
        for action in &actions {
            match action.as_str() {
                "tui.quit" => return Some(Command::Quit),
                "tui.help" => {
                    self.modal = Some(Modal::Help);
                    return None;
                }
                "tui.details" => {
                    self.open_details();
                    return None;
                }
                "tui.refresh" => {
                    self.last_refresh = Instant::now() - Duration::from_secs(3600);
                    return None;
                }
                "tui.next-tab" => {
                    self.next_tab();
                    return None;
                }
                "tui.prev-tab" => {
                    self.previous_tab();
                    return None;
                }
                "tui.tab-1" => {
                    self.tab = Tab::Dashboard;
                    return None;
                }
                "tui.tab-2" => {
                    self.tab = Tab::Profiles;
                    return None;
                }
                "tui.tab-3" => {
                    self.tab = Tab::Connections;
                    return None;
                }
                "tui.tab-4" => {
                    self.tab = Tab::Logs;
                    return None;
                }
                "tui.up" => {
                    self.move_selection(-1);
                    return None;
                }
                "tui.down" => {
                    self.move_selection(1);
                    return None;
                }
                "tui.activate" => {
                    self.request_activate();
                    return None;
                }
                "tui.toggle-connection" => {
                    self.request_toggle_connection();
                    return None;
                }
                "tui.vim.up" => {
                    self.move_selection(-1);
                    return None;
                }
                "tui.vim.down" => {
                    self.move_selection(1);
                    return None;
                }
                "tui.vim.prev-tab" => {
                    self.previous_tab();
                    return None;
                }
                "tui.vim.next-tab" => {
                    self.next_tab();
                    return None;
                }
                "tui.vim.top" => {
                    self.tab = Tab::Dashboard;
                    return None;
                }
                "tui.vim.bottom" => {
                    self.tab = Tab::Logs;
                    return None;
                }
                _ => {}
            }
        }
        None
    }
}

fn refresh_app(client: &DaemonClient, app: &mut AppState) {
    app.last_refresh = Instant::now();
    match client.status() {
        Ok(status) => {
            app.status = Some(status);
            if app.error.is_some() {
                app.error = None;
            }
        }
        Err(error) => {
            app.error = Some(error.to_string());
        }
    }
    if app.status.is_some() {
        if let Ok(profiles) = client.profiles() {
            app.profiles = profiles;
        }
        if let Ok(dns) = client.dns_status() {
            app.dns = Some(dns);
        }
        if let Ok(connections) = client.connections() {
            app.connections = connections.connections;
        }
        if let Ok(logs) = client.logs(false, None) {
            app.logs = logs;
        }
    }
    if let Ok(response) = client.settings() {
        app.shortcuts = ResolvedShortcuts::from_settings(&response.settings.shortcuts);
    }
    app.clamp_selections();
}

fn execute_command(client: &DaemonClient, command: Command, app: &mut AppState) {
    match command {
        Command::Quit => {}
        Command::Connect(profile) => {
            let request = UpRequest {
                profile,
                wait: Some(false),
                ..UpRequest::default()
            };
            match client.up(&request) {
                Ok(status) => {
                    let profile_name = status
                        .profile
                        .clone()
                        .unwrap_or_else(|| "(current)".to_string());
                    let state = status.state.clone();
                    app.status = Some(status);
                    app.notice = Some("Connection requested.".to_string());
                    app.error = None;
                    app.modal = Some(Modal::Message {
                        title: "Connection requested".to_string(),
                        body: vec![
                            format!("Profile: {profile_name}"),
                            format!("State: {state}"),
                            "The dashboard keeps refreshing; press r to refresh now.".to_string(),
                        ],
                        error: false,
                    });
                }
                Err(error) => {
                    let message = error.to_string();
                    app.error = Some(message.clone());
                    app.modal = Some(Modal::Message {
                        title: "Could not connect".to_string(),
                        body: vec![
                            message,
                            "Fix the problem, then try again. The dashboard keeps the previous state visible."
                                .to_string(),
                        ],
                        error: true,
                    });
                }
            }
        }
        Command::Disconnect => match client.down(&DownRequest {
            force: None,
            reconcile: None,
        }) {
            Ok(status) => {
                let state = status.state.clone();
                app.status = Some(status);
                app.notice = Some("Disconnect requested.".to_string());
                app.error = None;
                app.modal = Some(Modal::Message {
                    title: "Disconnect requested".to_string(),
                    body: vec![
                        format!("State: {state}"),
                        "The tunnel or proxy is stopping and direct networking is restored."
                            .to_string(),
                    ],
                    error: false,
                });
            }
            Err(error) => {
                let message = error.to_string();
                app.error = Some(message.clone());
                app.modal = Some(Modal::Message {
                    title: "Could not disconnect".to_string(),
                    body: vec![
                        message,
                        "The dashboard keeps the previous state visible; try again from the dashboard."
                            .to_string(),
                    ],
                    error: true,
                });
            }
        },
    }
}

fn run_interactive(client: &DaemonClient, interval_ms: u64) -> std::io::Result<()> {
    let interval = Duration::from_millis(interval_ms.max(100));
    ratatui::run(|terminal| {
        let mut app = AppState::new();
        refresh_app(client, &mut app);
        loop {
            terminal.draw(|frame| draw(frame, &mut app))?;
            if event::poll(Duration::from_millis(100))? {
                if let Event::Key(key) = event::read()? {
                    if let Some(command) = app.handle_key(key) {
                        if matches!(command, Command::Quit) {
                            break;
                        }
                        execute_command(client, command, &mut app);
                        refresh_app(client, &mut app);
                    }
                }
            }
            if app.last_refresh.elapsed() >= interval {
                refresh_app(client, &mut app);
            }
        }
        Ok(())
    })
}

fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

fn format_time(at: i64) -> String {
    let seconds = at.rem_euclid(86_400);
    format!(
        "{:02}:{:02}:{:02}",
        seconds / 3600,
        (seconds % 3600) / 60,
        seconds % 60
    )
}

fn state_style(state: &str) -> Style {
    let color = match state {
        "active" => Color::Green,
        "error" => Color::Red,
        "starting" | "stopping" => Color::Yellow,
        "idle" => Color::Cyan,
        _ => Color::DarkGray,
    };
    Style::default().fg(color).add_modifier(Modifier::BOLD)
}

fn decision_label(decision: FlowDecision) -> &'static str {
    match decision {
        FlowDecision::Direct => "direct",
        FlowDecision::Proxy => "proxy",
        FlowDecision::Block => "block",
        FlowDecision::Pending => "pending",
        FlowDecision::Unknown => "unknown",
    }
}

fn flow_state_label(state: FlowState) -> &'static str {
    match state {
        FlowState::Active => "active",
        FlowState::Closed => "closed",
    }
}

fn draw(frame: &mut Frame, app: &mut AppState) {
    let area = frame.area();
    let [header_area, tabs_area, body_area, footer_area] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Length(1),
        Constraint::Min(3),
        Constraint::Length(1),
    ])
    .areas(area);
    draw_header(frame, app, header_area);
    draw_tabs(frame, app, tabs_area);
    match app.tab {
        Tab::Dashboard => draw_dashboard(frame, app, body_area),
        Tab::Profiles => draw_profiles(frame, app, body_area),
        Tab::Connections => draw_connections(frame, app, body_area),
        Tab::Logs => draw_logs(frame, app, body_area),
    }
    draw_footer(frame, app, footer_area);
    draw_modal(frame, app, area);
}

fn draw_header(frame: &mut Frame, app: &AppState, area: Rect) {
    let status = app.status.as_ref();
    let state = status.map_or("unavailable", |status| status.state.as_str());
    let profile = status
        .and_then(|status| status.profile.as_deref())
        .unwrap_or("(none)");
    let header = Line::from(vec![
        ratatui::text::Span::styled(
            " ordonnanz tui ",
            Style::default().add_modifier(Modifier::BOLD | Modifier::REVERSED),
        ),
        ratatui::text::Span::raw(" state: "),
        ratatui::text::Span::styled(state, state_style(state)),
        ratatui::text::Span::raw("  profile: "),
        ratatui::text::Span::styled(profile, Style::default().add_modifier(Modifier::BOLD)),
        ratatui::text::Span::raw(format!(
            "  gen {}  up {}  down {}",
            status.map_or(0, |status| status.generation),
            format_bytes(status.map_or(0, |status| status.bytes_up)),
            format_bytes(status.map_or(0, |status| status.bytes_down)),
        )),
    ]);
    frame.render_widget(Paragraph::new(header), area);
}

fn draw_tabs(frame: &mut Frame, app: &AppState, area: Rect) {
    let titles: Vec<Line> = Tab::ALL
        .iter()
        .enumerate()
        .map(|(index, tab)| Line::from(format!(" {} {} ", index + 1, tab.title())))
        .collect();
    let tabs = Tabs::new(titles).select(app.tab.index()).highlight_style(
        Style::default()
            .fg(Color::Black)
            .bg(Color::Cyan)
            .add_modifier(Modifier::BOLD),
    );
    frame.render_widget(tabs, area);
}

fn draw_dashboard(frame: &mut Frame, app: &mut AppState, area: Rect) {
    let [connection_area, profiles_area, dns_area] = Layout::vertical([
        Constraint::Length(8),
        Constraint::Min(4),
        Constraint::Length(4),
    ])
    .areas(area);
    let status = app.status.as_ref();
    let state = status.map_or("unavailable", |status| status.state.as_str());
    let profile = status
        .and_then(|status| status.profile.as_deref())
        .unwrap_or("(none)");
    let resolver = status
        .and_then(|status| status.resolver.as_deref())
        .unwrap_or("(off)");
    let mut lines = vec![
        Line::from(vec![
            ratatui::text::Span::raw("State: "),
            ratatui::text::Span::styled(state, state_style(state)),
            ratatui::text::Span::raw(format!("   Profile: {profile}")),
        ]),
        Line::from(format!(
            "Generation: {}   Resolver: {resolver}",
            status.map_or(0, |status| status.generation)
        )),
        Line::from(format!(
            "Traffic: {} up / {} down   Lifetime: {} up / {} down",
            format_bytes(status.map_or(0, |status| status.bytes_up)),
            format_bytes(status.map_or(0, |status| status.bytes_down)),
            format_bytes(status.map_or(0, |status| status.lifetime_bytes_up)),
            format_bytes(status.map_or(0, |status| status.lifetime_bytes_down)),
        )),
        Line::from(format!(
            "Open local-proxy connections: {}",
            status.map_or(0, |status| status.active_connections)
        )),
    ];
    if let Some(reason) = status.and_then(|status| status.last_exit_reason.as_deref()) {
        lines.push(Line::from(format!("Last exit reason: {reason}")));
    }
    let connection = Paragraph::new(lines)
        .block(Block::default().borders(Borders::ALL).title("Connection"))
        .wrap(Wrap { trim: true });
    frame.render_widget(connection, connection_area);

    let profile_items: Vec<ListItem> = if app.profiles.is_empty() {
        vec![ListItem::new(
            "No profiles yet. Create or import a profile, then connect it here.",
        )]
    } else {
        app.profiles
            .iter()
            .map(|profile| {
                let marker = if profile.active { "*" } else { " " };
                let validity = if profile.valid { "valid" } else { "invalid" };
                let outbound = profile.outbound.as_deref().unwrap_or("-");
                let detail = profile
                    .error
                    .as_deref()
                    .map_or_else(|| format!("outbound {outbound}"), str::to_string);
                ListItem::new(format!(
                    " {marker} {}  [{validity}]  {detail}",
                    profile.name
                ))
            })
            .collect()
    };
    let profiles =
        List::new(profile_items).block(Block::default().borders(Borders::ALL).title("Profiles"));
    frame.render_widget(profiles, profiles_area);

    let dns_lines = match &app.dns {
        Some(dns) => vec![
            Line::from(format!(
                "Mode: {}   Cache entries: {}",
                dns.mode, dns.cache_entries
            )),
            Line::from(format!(
                "Servers: {}   Final: {}",
                if dns.servers.is_empty() {
                    "(none)".to_string()
                } else {
                    dns.servers
                        .iter()
                        .map(|server| server.address.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                },
                dns.final_server.as_deref().unwrap_or("(none)")
            )),
        ],
        None => vec![Line::from(
            "DNS status is unavailable while the daemon is unreachable.",
        )],
    };
    let dns = Paragraph::new(dns_lines)
        .block(Block::default().borders(Borders::ALL).title("DNS"))
        .wrap(Wrap { trim: true });
    frame.render_widget(dns, dns_area);
}

fn draw_profiles(frame: &mut Frame, app: &mut AppState, area: Rect) {
    let header = Row::new(vec![
        Cell::from(" "),
        Cell::from("Name"),
        Cell::from("Group"),
        Cell::from("Status"),
        Cell::from("Outbound"),
        Cell::from("Details"),
    ])
    .style(Style::default().add_modifier(Modifier::BOLD));
    let rows: Vec<Row> = app
        .profiles
        .iter()
        .map(|profile| {
            Row::new(vec![
                Cell::from(if profile.active { "*" } else { " " }),
                Cell::from(profile.name.clone()),
                Cell::from(profile.group.clone()),
                Cell::from(if profile.valid { "valid" } else { "invalid" }),
                Cell::from(profile.outbound.clone().unwrap_or_else(|| "-".to_string())),
                Cell::from(profile.error.clone().unwrap_or_default()),
            ])
        })
        .collect();
    let table = Table::new(
        rows,
        [
            Constraint::Length(2),
            Constraint::Min(12),
            Constraint::Length(10),
            Constraint::Length(8),
            Constraint::Length(12),
            Constraint::Min(10),
        ],
    )
    .header(header)
    .block(Block::default().borders(Borders::ALL).title("Profiles"))
    .row_highlight_style(
        Style::default()
            .bg(Color::DarkGray)
            .add_modifier(Modifier::BOLD),
    )
    .highlight_symbol("> ");
    let mut state = TableState::default();
    state.select(if app.profiles.is_empty() {
        None
    } else {
        Some(app.selected_profile)
    });
    frame.render_stateful_widget(table, area, &mut state);
    if app.profiles.is_empty() {
        let hint = Paragraph::new("No profiles yet. Create or import a profile to connect it.")
            .block(Block::default().borders(Borders::ALL).title("Profiles"));
        frame.render_widget(hint, area);
    }
}

fn draw_connections(frame: &mut Frame, app: &mut AppState, area: Rect) {
    if app.connections.is_empty() {
        let empty =
            Paragraph::new("No live or recent connections. Connect a profile to see flows here.")
                .block(Block::default().borders(Borders::ALL).title("Connections"))
                .wrap(Wrap { trim: true });
        frame.render_widget(empty, area);
        return;
    }
    let header = Row::new(vec![
        Cell::from("ID"),
        Cell::from("App / transport"),
        Cell::from("Destination"),
        Cell::from("Outbound"),
        Cell::from("Decision"),
        Cell::from("State"),
        Cell::from("Up"),
        Cell::from("Down"),
    ])
    .style(Style::default().add_modifier(Modifier::BOLD));
    let rows: Vec<Row> = app
        .connections
        .iter()
        .map(|connection| {
            let app_name = connection
                .app
                .as_ref()
                .map_or(connection.transport.clone(), |app| app.name.clone());
            let destination = connection
                .domain
                .clone()
                .unwrap_or_else(|| connection.destination.clone());
            Row::new(vec![
                Cell::from(connection.id.to_string()),
                Cell::from(app_name),
                Cell::from(destination),
                Cell::from(connection.outbound.clone()),
                Cell::from(decision_label(connection.decision)),
                Cell::from(flow_state_label(connection.state)),
                Cell::from(format_bytes(connection.bytes_up)),
                Cell::from(format_bytes(connection.bytes_down)),
            ])
        })
        .collect();
    let table = Table::new(
        rows,
        [
            Constraint::Length(5),
            Constraint::Length(10),
            Constraint::Min(12),
            Constraint::Length(10),
            Constraint::Length(8),
            Constraint::Length(7),
            Constraint::Length(8),
            Constraint::Length(8),
        ],
    )
    .header(header)
    .block(Block::default().borders(Borders::ALL).title("Connections"))
    .row_highlight_style(
        Style::default()
            .bg(Color::DarkGray)
            .add_modifier(Modifier::BOLD),
    )
    .highlight_symbol("> ");
    let mut state = TableState::default();
    state.select(Some(app.selected_connection));
    frame.render_stateful_widget(table, area, &mut state);
}

fn draw_logs(frame: &mut Frame, app: &AppState, area: Rect) {
    let block = Block::default()
        .borders(Borders::ALL)
        .title("Logs & events");
    if app.logs.is_empty() {
        let empty = Paragraph::new("No log entries reported by the daemon yet.")
            .block(block)
            .wrap(Wrap { trim: true });
        frame.render_widget(empty, area);
        return;
    }
    let lines: Vec<Line> = app
        .logs
        .iter()
        .rev()
        .skip(app.log_scroll)
        .map(|entry| {
            Line::from(format!(
                "{}  {:<5}  {}",
                format_time(entry.at),
                entry.level,
                entry.message
            ))
        })
        .collect();
    let logs = Paragraph::new(lines)
        .block(block)
        .wrap(Wrap { trim: false });
    frame.render_widget(logs, area);
}

fn draw_footer(frame: &mut Frame, app: &AppState, area: Rect) {
    if let Some(error) = &app.error {
        let line = Line::from(format!(" Error: {error}")).style(Style::default().fg(Color::Red));
        frame.render_widget(Paragraph::new(line), area);
        return;
    }
    if let Some(notice) = &app.notice {
        let line = Line::from(format!(" {notice}")).style(Style::default().fg(Color::Green));
        frame.render_widget(Paragraph::new(line), area);
        return;
    }
    if !app.shortcuts.show_hints {
        return;
    }
    let text = if app.shortcuts.enabled {
        let binding = |action: &str| app.shortcuts.binding(action);
        format!(
            " {} quit  {} help  {} details  {}/{} tabs  {} refresh  {} connect/disconnect  {} activate  arrows move",
            binding("tui.quit"),
            binding("tui.help"),
            binding("tui.details"),
            binding("tui.next-tab"),
            binding("tui.prev-tab"),
            binding("tui.refresh"),
            binding("tui.toggle-connection"),
            binding("tui.activate"),
        )
    } else {
        " Shortcuts are turned off in Settings -> Shortcuts. Arrow keys and Ctrl+C still work."
            .to_string()
    };
    frame.render_widget(Paragraph::new(Line::from(text)), area);
}

fn centered_rect(percent_x: u16, percent_y: u16, area: Rect) -> Rect {
    let vertical = Layout::vertical([
        Constraint::Percentage((100 - percent_y) / 2),
        Constraint::Percentage(percent_y),
        Constraint::Percentage((100 - percent_y) / 2),
    ])
    .split(area);
    let horizontal = Layout::horizontal([
        Constraint::Percentage((100 - percent_x) / 2),
        Constraint::Percentage(percent_x),
        Constraint::Percentage((100 - percent_x) / 2),
    ])
    .split(vertical[1]);
    horizontal[1]
}

fn attribution_label(attribution: FlowAttribution) -> &'static str {
    match attribution {
        FlowAttribution::Resolved => "resolved",
        FlowAttribution::Pending => "pending",
        FlowAttribution::Unknown => "unknown",
        FlowAttribution::Unsupported => "unsupported",
    }
}

fn ingress_label(ingress: Option<FlowIngress>) -> &'static str {
    match ingress {
        Some(FlowIngress::Tun) => "tun",
        Some(FlowIngress::LocalProxy) => "local-proxy",
        None => "(unknown)",
    }
}

fn help_modal_lines(app: &AppState) -> Vec<Line<'static>> {
    let binding = |action: &str| app.shortcuts.binding(action).to_string();
    let mut lines = vec![Line::from("")];
    if !app.shortcuts.enabled {
        lines.push(Line::from(
            "Shortcuts are turned off. Turn them on in the desktop app: Settings -> Shortcuts.",
        ));
        lines.push(Line::from(
            "Up/Down arrows still move the selection and Left/Right arrows switch tabs.",
        ));
        lines.push(Line::from("Ctrl+C always quits. Esc closes this help."));
        return lines;
    }
    lines.push(Line::from(format!("  {}   Quit", binding("tui.quit"))));
    lines.push(Line::from(format!(
        "  {}   Toggle this help",
        binding("tui.help")
    )));
    lines.push(Line::from(format!(
        "  {}   Show details for the selected profile or connection",
        binding("tui.details")
    )));
    lines.push(Line::from(format!(
        "  {}   Refresh daemon data",
        binding("tui.refresh")
    )));
    lines.push(Line::from(format!(
        "  {}/{}   Next / previous tab",
        binding("tui.next-tab"),
        binding("tui.prev-tab")
    )));
    lines.push(Line::from(format!(
        "  {} {} {} {}   Jump to Dashboard, Profiles, Connections, Logs",
        binding("tui.tab-1"),
        binding("tui.tab-2"),
        binding("tui.tab-3"),
        binding("tui.tab-4")
    )));
    lines.push(Line::from(format!(
        "  {}/{}   Move selection (Up/Down arrows always work)",
        binding("tui.up"),
        binding("tui.down")
    )));
    lines.push(Line::from(
        "  Left/Right arrows   Previous / next tab (always work)",
    ));
    lines.push(Line::from(format!(
        "  {}   Activate the selected profile (Dashboard toggles connection)",
        binding("tui.activate")
    )));
    lines.push(Line::from(format!(
        "  {}   Connect or disconnect",
        binding("tui.toggle-connection")
    )));
    if app.shortcuts.vim_keys {
        lines.push(Line::from(format!(
            "  {}{}{}{}   Vim-style: down / up / previous tab / next tab",
            binding("tui.vim.down"),
            binding("tui.vim.up"),
            binding("tui.vim.prev-tab"),
            binding("tui.vim.next-tab")
        )));
        lines.push(Line::from(format!(
            "  {}/{}   Vim-style: first / last tab",
            binding("tui.vim.top"),
            binding("tui.vim.bottom")
        )));
    } else {
        lines.push(Line::from(
            "  Vim-style keys (j/k/h/l/g/G) are turned off in Settings -> Shortcuts.",
        ));
    }
    lines.push(Line::from(""));
    lines.push(Line::from(
        "Connect, disconnect and profile activation ask for confirmation in a modal.",
    ));
    lines.push(Line::from(
        "Change these keys in the desktop app: Settings -> Shortcuts.",
    ));
    lines.push(Line::from("Ctrl+C always quits. Esc closes this help."));
    lines
}

fn confirm_modal_text(action: &ConfirmAction) -> (String, Vec<Line<'static>>) {
    match action {
        ConfirmAction::Connect(None) => (
            "Connect".to_string(),
            vec![
                Line::from("Connect using the current or selected profile?"),
                Line::from(""),
                Line::from(
                    "The daemon starts the tunnel or proxy. If no profile is selected, it uses the last or only profile.",
                ),
            ],
        ),
        ConfirmAction::Connect(Some(profile)) => (
            "Connect profile".to_string(),
            vec![
                Line::from(format!("Connect profile `{profile}`?")),
                Line::from(""),
                Line::from("The daemon activates this profile and starts the connection."),
            ],
        ),
        ConfirmAction::Disconnect => (
            "Disconnect".to_string(),
            vec![
                Line::from("Disconnect the active connection?"),
                Line::from(""),
                Line::from("This stops the tunnel or proxy and restores the direct network path."),
            ],
        ),
    }
}

fn profile_details_text(profile: &ProfileView) -> (String, Vec<Line<'static>>) {
    let mut lines = vec![
        Line::from(format!("Name: {}", profile.name)),
        Line::from(format!("Group: {}", profile.group)),
        Line::from(format!(
            "Active: {}",
            if profile.active { "yes" } else { "no" }
        )),
        Line::from(format!(
            "Validity: {}",
            if profile.valid { "valid" } else { "invalid" }
        )),
        Line::from(format!(
            "Outbound: {}",
            profile.outbound.as_deref().unwrap_or("(none)")
        )),
        Line::from(format!("Path: {}", profile.path)),
    ];
    if let Some(error) = &profile.error {
        lines.push(Line::from(format!("Error: {error}")));
    }
    (format!("Profile: {}", profile.name), lines)
}

fn connection_details_text(connection: &ConnectionView) -> (String, Vec<Line<'static>>) {
    let app_line = match &connection.app {
        Some(app) => match app.pid {
            Some(pid) => format!("{} (pid {pid})", app.name),
            None => app.name.clone(),
        },
        None => "(unknown)".to_string(),
    };
    let mut lines = vec![
        Line::from(format!("ID: {}", connection.id)),
        Line::from(format!("State: {}", flow_state_label(connection.state))),
        Line::from(format!("Decision: {}", decision_label(connection.decision))),
        Line::from(format!("Outbound: {}", connection.outbound)),
        Line::from(format!(
            "Rule: {}",
            connection
                .rule
                .map_or_else(|| "(none)".to_string(), |rule| rule.to_string())
        )),
        Line::from(format!("Transport: {}", connection.transport)),
        Line::from(format!("Application: {app_line}")),
    ];
    if let Some(app) = &connection.app {
        if let Some(path) = &app.executable_path {
            lines.push(Line::from(format!("Executable: {path}")));
        }
        if let Some(bundle) = &app.bundle_id {
            lines.push(Line::from(format!("Bundle: {bundle}")));
        }
    }
    lines.push(Line::from(format!(
        "Attribution: {}",
        attribution_label(connection.attribution)
    )));
    lines.push(Line::from(format!(
        "Destination: {}",
        connection.destination
    )));
    if let Some(domain) = &connection.domain {
        lines.push(Line::from(format!("Domain: {domain}")));
    }
    lines.push(Line::from(format!("Source: {}", connection.source)));
    lines.push(Line::from(format!(
        "Ingress: {}",
        ingress_label(connection.ingress)
    )));
    if let Some(stage) = &connection.stage {
        lines.push(Line::from(format!("Stage: {stage}")));
    }
    lines.push(Line::from(format!(
        "Bytes: {} up / {} down",
        format_bytes(connection.bytes_up),
        format_bytes(connection.bytes_down)
    )));
    lines.push(Line::from(format!(
        "Started: {}",
        format_time(connection.started_at)
    )));
    if let Some(closed_at) = connection.closed_at {
        lines.push(Line::from(format!("Closed: {}", format_time(closed_at))));
    }
    if let Some(reason) = &connection.close_reason {
        lines.push(Line::from(format!("Close reason: {reason}")));
    }
    (format!("Connection #{}", connection.id), lines)
}

fn details_modal_text(app: &AppState, view: &DetailView) -> (String, Vec<Line<'static>>) {
    match view {
        DetailView::Profile(index) => match app.profiles.get(*index) {
            Some(profile) => profile_details_text(profile),
            None => (
                "Profile details".to_string(),
                vec![Line::from(
                    "The selected profile is no longer available. Press Esc and refresh with r.",
                )],
            ),
        },
        DetailView::Connection(index) => match app.connections.get(*index) {
            Some(connection) => connection_details_text(connection),
            None => (
                "Connection details".to_string(),
                vec![Line::from(
                    "The selected connection is no longer available. Press Esc and refresh with r.",
                )],
            ),
        },
    }
}

fn draw_modal(frame: &mut Frame, app: &AppState, area: Rect) {
    let Some(modal) = app.modal.as_ref() else {
        return;
    };
    let (percent_x, percent_y) = match modal {
        Modal::Help => (68, 82),
        Modal::Confirm(_) => (62, 40),
        Modal::Details(_) => (72, 78),
        Modal::Message { .. } => (64, 42),
    };
    let (title, lines, is_error, footer) = match modal {
        Modal::Help => (
            "Keyboard shortcuts".to_string(),
            help_modal_lines(app),
            false,
            "Esc or ? closes this help".to_string(),
        ),
        Modal::Confirm(action) => {
            let (title, lines) = confirm_modal_text(action);
            (
                title,
                lines,
                false,
                "Enter or y: confirm   Esc or n: cancel".to_string(),
            )
        }
        Modal::Details(view) => {
            let (title, lines) = details_modal_text(app, view);
            (title, lines, false, "Esc closes".to_string())
        }
        Modal::Message { title, body, error } => (
            title.clone(),
            body.iter().map(|line| Line::from(line.clone())).collect(),
            *error,
            "Enter or Esc closes".to_string(),
        ),
    };
    let popup = centered_rect(percent_x, percent_y, area);
    frame.render_widget(Clear, popup);
    let mut content = lines;
    content.push(Line::from(""));
    content.push(Line::from(footer).style(Style::default().fg(Color::DarkGray)));
    let border_style = if is_error {
        Style::default().fg(Color::Red)
    } else {
        Style::default()
    };
    let widget = Paragraph::new(content)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(title)
                .border_style(border_style),
        )
        .wrap(Wrap { trim: false });
    frame.render_widget(widget, popup);
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;
    use ratatui::buffer::Buffer;

    fn buffer_text(buffer: &Buffer) -> String {
        let area = buffer.area;
        let mut output = String::new();
        for y in area.y..area.y + area.height {
            for x in area.x..area.x + area.width {
                output.push_str(buffer[(x, y)].symbol());
            }
            output.push('\n');
        }
        output
    }

    fn joined_line_text(lines: &[Line]) -> String {
        lines
            .iter()
            .map(|line| {
                line.spans
                    .iter()
                    .map(|span| span.content.as_ref())
                    .collect::<String>()
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    fn key_chords_match_the_shared_canonical_grammar() {
        let cases = [
            (
                KeyEvent::new(KeyCode::Char('1'), KeyModifiers::ALT),
                Some("alt+1"),
            ),
            (
                KeyEvent::new(KeyCode::Char('?'), KeyModifiers::SHIFT),
                Some("?"),
            ),
            (
                KeyEvent::new(KeyCode::BackTab, KeyModifiers::SHIFT),
                Some("shift+tab"),
            ),
            (KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE), Some("tab")),
            (
                KeyEvent::new(
                    KeyCode::Char('C'),
                    KeyModifiers::CONTROL | KeyModifiers::SHIFT,
                ),
                Some("ctrl+shift+c"),
            ),
            (
                KeyEvent::new(KeyCode::Char('q'), KeyModifiers::NONE),
                Some("q"),
            ),
            (
                KeyEvent::new(KeyCode::Char(' '), KeyModifiers::NONE),
                Some("space"),
            ),
            (
                KeyEvent::new(KeyCode::Char('G'), KeyModifiers::SHIFT),
                Some("shift+g"),
            ),
            (KeyEvent::new(KeyCode::F(1), KeyModifiers::NONE), Some("f1")),
            (KeyEvent::new(KeyCode::Up, KeyModifiers::NONE), Some("up")),
            (
                KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE),
                Some("escape"),
            ),
        ];
        for (event, expected) in cases {
            assert_eq!(key_event_chord(&event).as_deref(), expected);
        }
        let release = KeyEvent::new_with_kind(
            KeyCode::Char('q'),
            KeyModifiers::NONE,
            KeyEventKind::Release,
        );
        assert_eq!(key_event_chord(&release), None);
    }

    #[test]
    fn terminal_shortcuts_navigate_and_confirm_actions() {
        let mut app = AppState::new();
        assert_eq!(
            app.handle_key(KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE)),
            None
        );
        assert_eq!(app.tab, Tab::Profiles);
        app.handle_key(KeyEvent::new(KeyCode::Char('3'), KeyModifiers::NONE));
        assert_eq!(app.tab, Tab::Connections);
        app.handle_key(KeyEvent::new(KeyCode::BackTab, KeyModifiers::SHIFT));
        assert_eq!(app.tab, Tab::Profiles);
        app.profiles = vec![ProfileView {
            name: "work".to_string(),
            path: "/tmp/work.ordn".to_string(),
            group: "default".to_string(),
            active: false,
            valid: true,
            outbound: None,
            error: None,
        }];
        app.status = Some(StatusResponse {
            state: "idle".to_string(),
            ..StatusResponse::default()
        });
        assert_eq!(
            app.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE)),
            None
        );
        assert_eq!(
            app.modal,
            Some(Modal::Confirm(ConfirmAction::Connect(Some(
                "work".to_string()
            ))))
        );
        assert_eq!(
            app.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE)),
            Some(Command::Connect(Some("work".to_string())))
        );
        assert_eq!(app.modal, None);
        app.handle_key(KeyEvent::new(KeyCode::Char('?'), KeyModifiers::NONE));
        assert_eq!(app.modal, Some(Modal::Help));
        app.handle_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
        assert_eq!(app.modal, None);
        assert_eq!(
            app.handle_key(KeyEvent::new(KeyCode::Char('q'), KeyModifiers::NONE)),
            Some(Command::Quit)
        );
    }

    #[test]
    fn confirmation_modal_requires_confirm_or_cancel_and_blocks_other_keys() {
        let mut app = AppState::new();
        app.status = Some(StatusResponse {
            state: "active".to_string(),
            ..StatusResponse::default()
        });
        assert_eq!(
            app.handle_key(KeyEvent::new(KeyCode::Char(' '), KeyModifiers::NONE)),
            None
        );
        assert_eq!(app.modal, Some(Modal::Confirm(ConfirmAction::Disconnect)));
        app.handle_key(KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE));
        assert_eq!(app.tab, Tab::Dashboard);
        assert!(matches!(app.modal, Some(Modal::Confirm(_))));
        assert_eq!(
            app.handle_key(KeyEvent::new(KeyCode::Char('n'), KeyModifiers::NONE)),
            None
        );
        assert_eq!(app.modal, None);

        app.handle_key(KeyEvent::new(KeyCode::Char(' '), KeyModifiers::NONE));
        assert_eq!(
            app.handle_key(KeyEvent::new(KeyCode::Char('y'), KeyModifiers::NONE)),
            Some(Command::Disconnect)
        );
        assert_eq!(app.modal, None);

        app.status = Some(StatusResponse {
            state: "idle".to_string(),
            ..StatusResponse::default()
        });
        app.handle_key(KeyEvent::new(KeyCode::Char(' '), KeyModifiers::NONE));
        assert_eq!(
            app.modal,
            Some(Modal::Confirm(ConfirmAction::Connect(None)))
        );
        app.handle_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
        assert_eq!(app.modal, None);
        app.handle_key(KeyEvent::new(KeyCode::Char(' '), KeyModifiers::NONE));
        assert_eq!(
            app.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE)),
            Some(Command::Connect(None))
        );
        assert_eq!(app.modal, None);
    }

    fn detail_fixtures() -> AppState {
        let mut app = AppState::new();
        app.profiles = vec![ProfileView {
            name: "work".to_string(),
            path: "/tmp/work.ordn".to_string(),
            group: "default".to_string(),
            active: true,
            valid: true,
            outbound: Some("proxy".to_string()),
            error: None,
        }];
        app.connections = vec![ConnectionView {
            id: 7,
            transport: "tcp".to_string(),
            source: "127.0.0.1:5000".to_string(),
            destination: "example.com:443".to_string(),
            outbound: "proxy".to_string(),
            rule: Some(2),
            bytes_up: 10,
            bytes_down: 20,
            started_at: 3_600,
            decision: FlowDecision::Proxy,
            app: None,
            attribution: FlowAttribution::Resolved,
            domain: Some("example.com".to_string()),
            ingress: Some(FlowIngress::Tun),
            stage: Some("domain".to_string()),
            state: FlowState::Active,
            closed_at: None,
            close_reason: None,
        }];
        app
    }

    #[test]
    fn details_shortcut_opens_profile_and_connection_modals() {
        let mut app = detail_fixtures();
        app.tab = Tab::Profiles;
        app.handle_key(KeyEvent::new(KeyCode::Char('d'), KeyModifiers::NONE));
        assert_eq!(app.modal, Some(Modal::Details(DetailView::Profile(0))));
        let (title, lines) = details_modal_text(&app, &DetailView::Profile(0));
        assert_eq!(title, "Profile: work");
        let rendered = joined_line_text(&lines);
        assert!(rendered.contains("Outbound: proxy"), "{rendered}");
        assert!(rendered.contains("Path: /tmp/work.ordn"), "{rendered}");
        app.handle_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
        assert_eq!(app.modal, None);

        app.tab = Tab::Connections;
        app.handle_key(KeyEvent::new(KeyCode::Char('d'), KeyModifiers::NONE));
        assert_eq!(app.modal, Some(Modal::Details(DetailView::Connection(0))));
        let (title, lines) = details_modal_text(&app, &DetailView::Connection(0));
        assert_eq!(title, "Connection #7");
        let rendered = joined_line_text(&lines);
        for expected in [
            "Destination: example.com:443",
            "Decision: proxy",
            "Ingress: tun",
            "Attribution: resolved",
            "Started: 01:00:00",
        ] {
            assert!(
                rendered.contains(expected),
                "missing {expected}:\n{rendered}"
            );
        }
        app.handle_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
        assert_eq!(app.modal, None);

        app.tab = Tab::Logs;
        app.handle_key(KeyEvent::new(KeyCode::Char('d'), KeyModifiers::NONE));
        assert!(matches!(app.modal, Some(Modal::Message { .. })));
        app.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
        assert_eq!(app.modal, None);
    }

    #[test]
    fn arrow_keys_move_selection_and_switch_tabs_even_when_shortcuts_are_off() {
        let mut app = detail_fixtures();
        app.profiles.push(ProfileView {
            name: "home".to_string(),
            path: "/tmp/home.ordn".to_string(),
            group: "default".to_string(),
            active: false,
            valid: true,
            outbound: None,
            error: None,
        });
        app.tab = Tab::Profiles;
        app.handle_key(KeyEvent::new(KeyCode::Down, KeyModifiers::NONE));
        assert_eq!(app.selected_profile, 1);
        app.handle_key(KeyEvent::new(KeyCode::Up, KeyModifiers::NONE));
        assert_eq!(app.selected_profile, 0);
        app.handle_key(KeyEvent::new(KeyCode::Right, KeyModifiers::NONE));
        assert_eq!(app.tab, Tab::Connections);
        app.handle_key(KeyEvent::new(KeyCode::Right, KeyModifiers::NONE));
        assert_eq!(app.tab, Tab::Logs);
        app.handle_key(KeyEvent::new(KeyCode::Left, KeyModifiers::NONE));
        assert_eq!(app.tab, Tab::Connections);
        app.shortcuts = ResolvedShortcuts::from_settings(&ShortcutsSettings {
            enabled: false,
            show_hints: true,
            vim_keys: true,
            bindings: BTreeMap::new(),
        });
        app.tab = Tab::Profiles;
        app.handle_key(KeyEvent::new(KeyCode::Down, KeyModifiers::NONE));
        assert_eq!(app.selected_profile, 1);
        app.handle_key(KeyEvent::new(KeyCode::Right, KeyModifiers::NONE));
        assert_eq!(app.tab, Tab::Connections);
        // Modified arrow combinations are left to the terminal/OS (for example Option+arrow).
        app.handle_key(KeyEvent::new(KeyCode::Left, KeyModifiers::ALT));
        assert_eq!(app.tab, Tab::Connections);
    }

    #[test]
    fn disabled_shortcuts_keep_safety_keys_and_ignore_bindings() {
        let mut app = AppState::new();
        app.shortcuts = ResolvedShortcuts::from_settings(&ShortcutsSettings {
            enabled: false,
            show_hints: true,
            vim_keys: true,
            bindings: BTreeMap::new(),
        });
        assert_eq!(
            app.handle_key(KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE)),
            None
        );
        assert_eq!(app.tab, Tab::Dashboard);
        assert_eq!(
            app.handle_key(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL)),
            Some(Command::Quit)
        );
    }

    #[test]
    fn custom_bindings_override_defaults_for_the_tui() {
        let mut bindings = BTreeMap::new();
        bindings.insert("tui.quit".to_string(), "x".to_string());
        bindings.insert("tui.tab-3".to_string(), "f3".to_string());
        let mut app = AppState::new();
        app.shortcuts = ResolvedShortcuts::from_settings(&ShortcutsSettings {
            enabled: true,
            show_hints: true,
            vim_keys: true,
            bindings,
        });
        app.handle_key(KeyEvent::new(KeyCode::F(3), KeyModifiers::NONE));
        assert_eq!(app.tab, Tab::Connections);
        assert_eq!(
            app.handle_key(KeyEvent::new(KeyCode::Char('q'), KeyModifiers::NONE)),
            None
        );
        assert_eq!(
            app.handle_key(KeyEvent::new(KeyCode::Char('x'), KeyModifiers::NONE)),
            Some(Command::Quit)
        );
    }

    #[test]
    fn vim_keys_navigate_the_terminal_and_can_be_disabled() {
        let mut app = detail_fixtures();
        app.profiles.push(ProfileView {
            name: "home".to_string(),
            path: "/tmp/home.ordn".to_string(),
            group: "default".to_string(),
            active: false,
            valid: true,
            outbound: None,
            error: None,
        });
        app.tab = Tab::Profiles;
        app.handle_key(KeyEvent::new(KeyCode::Char('j'), KeyModifiers::NONE));
        assert_eq!(app.selected_profile, 1);
        app.handle_key(KeyEvent::new(KeyCode::Char('k'), KeyModifiers::NONE));
        assert_eq!(app.selected_profile, 0);
        app.handle_key(KeyEvent::new(KeyCode::Char('l'), KeyModifiers::NONE));
        assert_eq!(app.tab, Tab::Connections);
        app.handle_key(KeyEvent::new(KeyCode::Char('h'), KeyModifiers::NONE));
        assert_eq!(app.tab, Tab::Profiles);
        app.handle_key(KeyEvent::new(KeyCode::Char('G'), KeyModifiers::SHIFT));
        assert_eq!(app.tab, Tab::Logs);
        app.handle_key(KeyEvent::new(KeyCode::Char('g'), KeyModifiers::NONE));
        assert_eq!(app.tab, Tab::Dashboard);

        app.modal = None;
        app.tab = Tab::Profiles;
        app.shortcuts = ResolvedShortcuts::from_settings(&ShortcutsSettings {
            enabled: true,
            show_hints: true,
            vim_keys: false,
            bindings: BTreeMap::new(),
        });
        app.handle_key(KeyEvent::new(KeyCode::Char('j'), KeyModifiers::NONE));
        assert_eq!(app.selected_profile, 0);
        app.handle_key(KeyEvent::new(KeyCode::Char('l'), KeyModifiers::NONE));
        assert_eq!(app.tab, Tab::Profiles);
        // Fixed arrow navigation keeps working with Vim keys turned off.
        app.handle_key(KeyEvent::new(KeyCode::Right, KeyModifiers::NONE));
        assert_eq!(app.tab, Tab::Connections);
    }

    #[test]
    fn renders_dashboard_and_help_overlay() {
        let mut app = AppState::new();
        app.status = Some(StatusResponse {
            state: "active".to_string(),
            profile: Some("work".to_string()),
            bytes_up: 2048,
            bytes_down: 4096,
            resolver: Some("captured-local".to_string()),
            generation: 4,
            active_connections: 2,
            ..StatusResponse::default()
        });
        app.profiles = vec![ProfileView {
            name: "work".to_string(),
            path: "/tmp/work.ordn".to_string(),
            group: "default".to_string(),
            active: true,
            valid: true,
            outbound: Some("proxy".to_string()),
            error: None,
        }];
        app.dns = Some(DnsStatusResponse {
            mode: "captured-local".to_string(),
            servers: Vec::new(),
            final_server: Some("remote".to_string()),
            cache_entries: 5,
            generation: 4,
            udp_dns_available: true,
            encrypted_dns_fallback: false,
            remote_preference: "auto".to_string(),
            local_preference: "system".to_string(),
            resolver_options: Vec::new(),
            local_server: None,
            remote_server: Some("remote".to_string()),
            rules: Vec::new(),
        });
        app.connections = vec![ConnectionView {
            id: 7,
            transport: "tcp".to_string(),
            source: "127.0.0.1:5000".to_string(),
            destination: "example.com:443".to_string(),
            outbound: "proxy".to_string(),
            rule: None,
            bytes_up: 10,
            bytes_down: 20,
            started_at: 1,
            decision: FlowDecision::Proxy,
            app: None,
            attribution: Default::default(),
            domain: Some("example.com".to_string()),
            ingress: None,
            stage: None,
            state: FlowState::Active,
            closed_at: None,
            close_reason: None,
        }];
        app.logs = vec![LogEntry {
            at: 3_600,
            level: "info".to_string(),
            message: "connected".to_string(),
        }];
        let backend = TestBackend::new(110, 32);
        let mut terminal = Terminal::new(backend).expect("test terminal");
        terminal
            .draw(|frame| draw(frame, &mut app))
            .expect("draws dashboard");
        let rendered = buffer_text(terminal.backend().buffer());
        for expected in [
            "ordonnanz tui",
            "state: active",
            "profile: work",
            "Connection",
            "Profiles",
            "DNS",
            "q quit",
            "? help",
        ] {
            assert!(
                rendered.contains(expected),
                "dashboard missing `{expected}`:\n{rendered}"
            );
        }
        app.tab = Tab::Connections;
        terminal
            .draw(|frame| draw(frame, &mut app))
            .expect("draws connections");
        let connections = buffer_text(terminal.backend().buffer());
        assert!(connections.contains("example.com"), "{connections}");
        assert!(connections.contains("proxy"), "{connections}");
        app.tab = Tab::Logs;
        terminal
            .draw(|frame| draw(frame, &mut app))
            .expect("draws logs");
        let logs = buffer_text(terminal.backend().buffer());
        assert!(logs.contains("connected"), "{logs}");
        app.modal = Some(Modal::Help);
        terminal
            .draw(|frame| draw(frame, &mut app))
            .expect("draws help");
        let help = buffer_text(terminal.backend().buffer());
        assert!(help.contains("Keyboard shortcuts"), "{help}");
        assert!(help.contains("Settings -> Shortcuts"), "{help}");
        assert!(help.contains("Show details"), "{help}");
        assert!(help.contains("Vim-style"), "{help}");

        app.modal = Some(Modal::Confirm(ConfirmAction::Connect(Some(
            "work".to_string(),
        ))));
        terminal
            .draw(|frame| draw(frame, &mut app))
            .expect("draws confirm modal");
        let confirm = buffer_text(terminal.backend().buffer());
        assert!(confirm.contains("Connect profile"), "{confirm}");
        assert!(confirm.contains("work"), "{confirm}");
        assert!(confirm.contains("Enter or y: confirm"), "{confirm}");
        assert!(confirm.contains("Esc or n: cancel"), "{confirm}");

        app.modal = Some(Modal::Message {
            title: "Connection requested".to_string(),
            body: vec!["State: starting".to_string()],
            error: false,
        });
        terminal
            .draw(|frame| draw(frame, &mut app))
            .expect("draws message modal");
        let message = buffer_text(terminal.backend().buffer());
        assert!(message.contains("Connection requested"), "{message}");
        assert!(message.contains("State: starting"), "{message}");
        assert!(message.contains("Enter or Esc closes"), "{message}");

        app.modal = None;
        app.tab = Tab::Profiles;
        app.handle_key(KeyEvent::new(KeyCode::Char('d'), KeyModifiers::NONE));
        terminal
            .draw(|frame| draw(frame, &mut app))
            .expect("draws details modal");
        let details = buffer_text(terminal.backend().buffer());
        assert!(details.contains("Profile: work"), "{details}");
        assert!(details.contains("Outbound: proxy"), "{details}");
        assert!(details.contains("Esc closes"), "{details}");
    }
}

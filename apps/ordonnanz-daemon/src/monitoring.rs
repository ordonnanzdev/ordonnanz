//! Read-only System Monitoring collector: storage footprint and component processes.
//!
//! Storage sizes come from filesystem metadata only. Process metrics are sampled from the
//! standard `ps` process table (and `/proc/<pid>/io` on Linux) or native Windows process
//! APIs; GPU data comes from `nvidia-smi` when present. Unavailable measurements stay
//! absent and are explained in `notes` instead of being invented. Command arguments and
//! file contents are never read into the report.

use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::path::Path;
use std::process::Command;
#[cfg(not(target_os = "windows"))]
use std::process::Stdio;
use std::time::{SystemTime, UNIX_EPOCH};

use ordonnanz_control::daemon::{
    ComponentProcessView, GpuMonitoringView, StorageFileView, StorageLocationView,
    StorageMonitoringView, SystemMonitoringResponse,
};

const MAX_WALK_ENTRIES: usize = 20_000;
const MAX_FILE_ROWS: usize = 500;

/// Collect one monitoring snapshot for the configured profiles and state directories.
///
/// # Errors
///
/// Returns a message only when the platform process table cannot be queried at all; partial
/// storage or metric failures are reported through notes and location flags.
pub(crate) fn collect_monitoring(
    profiles_dir: &Path,
    state_dir: &Path,
) -> Result<SystemMonitoringResponse, String> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs() as i64);
    let mut notes = Vec::new();
    let hostname = match command_output("hostname", &[]) {
        Ok(value) if !value.trim().is_empty() => value.trim().to_string(),
        Ok(_) => {
            notes.push("hostname returned an empty value".to_string());
            "unknown".to_string()
        }
        Err(error) => {
            notes.push(format!("hostname unavailable: {error}"));
            "unknown".to_string()
        }
    };
    let storage = collect_storage(profiles_dir, state_dir, &mut notes);
    let processes = match collect_processes(&mut notes) {
        Ok(processes) => processes,
        Err(error) => {
            notes.push(format!("process table unavailable: {error}"));
            Vec::new()
        }
    };
    let gpus = collect_gpus(&mut notes);
    let total_cpu_percent = processes.iter().map(|process| process.cpu_percent).sum();
    let total_memory_bytes = processes
        .iter()
        .map(|process| process.memory_bytes)
        .fold(0_u64, u64::saturating_add);
    Ok(SystemMonitoringResponse {
        platform: platform_name().to_string(),
        hostname,
        generated_at: now,
        storage,
        processes,
        gpus,
        total_cpu_percent,
        total_memory_bytes,
        notes,
    })
}

fn platform_name() -> &'static str {
    if cfg!(target_os = "macos") {
        "macos"
    } else if cfg!(target_os = "linux") {
        "linux"
    } else if cfg!(target_os = "windows") {
        "windows"
    } else {
        "unknown"
    }
}

fn command_output(program: &str, args: &[&str]) -> Result<String, String> {
    let mut command = Command::new(program);
    ordonnanz_platform::windows::hide_console_window(&mut command);
    let output = command
        .args(args)
        .env("LC_ALL", "C")
        .output()
        .map_err(|error| format!("{program}: {error}"))?;
    if !output.status.success() {
        let detail = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(if detail.is_empty() {
            format!("{program} exited with {}", output.status)
        } else {
            format!("{program}: {detail}")
        });
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn modified_at(metadata: &fs::Metadata) -> Option<i64> {
    metadata
        .modified()
        .ok()
        .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
        .map(|duration| duration.as_secs() as i64)
}

fn recursive_usage(path: &Path) -> (u64, u64, bool) {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(_) => return (0, 0, false),
    };
    if metadata.is_file() {
        return (metadata.len(), 1, false);
    }
    if !metadata.is_dir() {
        return (0, 0, false);
    }
    let mut bytes = 0_u64;
    let mut files = 0_u64;
    let mut visited = 0_usize;
    let mut truncated = false;
    let mut stack = vec![path.to_path_buf()];
    while let Some(directory) = stack.pop() {
        let Ok(entries) = fs::read_dir(&directory) else {
            continue;
        };
        for entry in entries {
            let Ok(entry) = entry else {
                continue;
            };
            visited += 1;
            if visited > MAX_WALK_ENTRIES {
                truncated = true;
                break;
            }
            let Ok(metadata) = fs::symlink_metadata(entry.path()) else {
                continue;
            };
            if metadata.is_dir() {
                stack.push(entry.path());
            } else if metadata.is_file() {
                bytes = bytes.saturating_add(metadata.len());
                files = files.saturating_add(1);
            }
        }
        if truncated {
            break;
        }
    }
    (bytes, files, truncated)
}

fn location(category: &str, label: &str, path: &Path, note: Option<String>) -> StorageLocationView {
    let exists = fs::symlink_metadata(path).is_ok();
    let (bytes, files, truncated) = recursive_usage(path);
    let note = match (truncated, note) {
        (true, Some(note)) => Some(format!("{note}; directory walk truncated")),
        (true, None) => Some("directory walk truncated".to_string()),
        (false, note) => note,
    };
    StorageLocationView {
        category: category.to_string(),
        label: label.to_string(),
        path: path.display().to_string(),
        bytes,
        files,
        exists,
        note,
    }
}

fn push_file(
    files: &mut Vec<StorageFileView>,
    notes: &mut Vec<String>,
    category: &str,
    path: &Path,
) {
    let Ok(metadata) = fs::symlink_metadata(path) else {
        return;
    };
    if !metadata.is_file() {
        return;
    }
    if files.len() >= MAX_FILE_ROWS {
        if !notes
            .iter()
            .any(|note| note.contains("file list truncated"))
        {
            notes.push(format!(
                "configuration file list truncated at {MAX_FILE_ROWS} entries"
            ));
        }
        return;
    }
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.display().to_string());
    files.push(StorageFileView {
        category: category.to_string(),
        name,
        path: path.display().to_string(),
        bytes: metadata.len(),
        modified_at: modified_at(&metadata),
    });
}

fn collect_ordn_files(
    directory: &Path,
    recursive: bool,
    files: &mut Vec<StorageFileView>,
    notes: &mut Vec<String>,
) {
    let mut stack = vec![directory.to_path_buf()];
    while let Some(current) = stack.pop() {
        let Ok(entries) = fs::read_dir(&current) else {
            continue;
        };
        let mut children: Vec<_> = entries.flatten().collect();
        children.sort_by_key(|entry| entry.path());
        for entry in children {
            let path = entry.path();
            let Ok(metadata) = fs::symlink_metadata(&path) else {
                continue;
            };
            if metadata.is_dir() {
                if recursive {
                    stack.push(path);
                }
                continue;
            }
            if metadata.is_file()
                && path.extension().and_then(|extension| extension.to_str()) == Some("ordn")
            {
                let category = if current == directory {
                    "profile"
                } else {
                    "subscription-profile"
                };
                push_file(files, notes, category, &path);
            }
        }
    }
}

fn collect_storage(
    profiles_dir: &Path,
    state_dir: &Path,
    notes: &mut Vec<String>,
) -> StorageMonitoringView {
    let subscription_dir = state_dir.join("subscription-profiles");
    let rule_sets_dir = state_dir.join("rule-sets");
    let state_file = state_dir.join("daemon-state.json");
    let seed_file = state_dir.join("subscriptions.json");

    let profiles = location("profiles", "Profile configurations", profiles_dir, None);
    let subscriptions = location(
        "subscription-profiles",
        "Subscription profile configurations",
        &subscription_dir,
        None,
    );
    let rule_sets = location("rule-sets", "Cached rule-sets", &rule_sets_dir, None);
    let state = location("daemon-state", "Daemon state", &state_file, None);
    let seed = location("subscriptions", "Subscription seed", &seed_file, None);
    let (state_bytes, state_files, state_truncated) = recursive_usage(state_dir);
    let accounted_bytes = subscriptions
        .bytes
        .saturating_add(rule_sets.bytes)
        .saturating_add(state.bytes)
        .saturating_add(seed.bytes);
    let accounted_files = subscriptions
        .files
        .saturating_add(rule_sets.files)
        .saturating_add(state.files)
        .saturating_add(seed.files);
    let other = StorageLocationView {
        category: "other-state".to_string(),
        label: "Other state files".to_string(),
        path: state_dir.display().to_string(),
        bytes: state_bytes.saturating_sub(accounted_bytes),
        files: state_files.saturating_sub(accounted_files),
        exists: state_dir.exists(),
        note: if state_truncated {
            Some("directory walk truncated".to_string())
        } else {
            Some("Remaining daemon state files outside the listed categories.".to_string())
        },
    };
    let locations = vec![
        profiles.clone(),
        subscriptions.clone(),
        rule_sets,
        state,
        seed,
        other,
    ];
    let total_bytes = locations
        .iter()
        .map(|item| item.bytes)
        .fold(0_u64, u64::saturating_add);

    let mut files = Vec::new();
    collect_ordn_files(profiles_dir, false, &mut files, notes);
    collect_ordn_files(&subscription_dir, true, &mut files, notes);
    files.sort_by(|left, right| left.path.cmp(&right.path));
    let config_bytes = files
        .iter()
        .filter(|file| file.category == "profile" || file.category == "subscription-profile")
        .map(|file| file.bytes)
        .fold(0_u64, u64::saturating_add);
    let config_files = files
        .iter()
        .filter(|file| file.category == "profile" || file.category == "subscription-profile")
        .count();
    for (category, path) in [
        ("daemon-state", &state_file),
        ("subscription-seed", &seed_file),
    ] {
        if path.is_file() {
            push_file(&mut files, notes, category, path);
        }
    }

    StorageMonitoringView {
        profiles_dir: profiles_dir.display().to_string(),
        state_dir: state_dir.display().to_string(),
        total_bytes,
        config_bytes,
        config_files,
        locations,
        files,
    }
}

#[derive(Debug)]
struct RawProcess {
    pid: u32,
    ppid: u32,
    cpu_percent: f64,
    memory_kib: u64,
    virtual_kib: u64,
    state: String,
    elapsed: Option<u64>,
    comm: String,
    disk_read_bytes: Option<u64>,
    disk_write_bytes: Option<u64>,
}

#[cfg(any(not(target_os = "windows"), test))]
fn parse_elapsed(text: &str) -> Option<u64> {
    let (days, time) = match text.split_once('-') {
        Some((days, rest)) => (days.parse::<u64>().ok()?, rest),
        None => (0, text),
    };
    let parts: Vec<u64> = time
        .split(':')
        .map(str::parse::<u64>)
        .collect::<Result<_, _>>()
        .ok()?;
    let seconds = match parts.as_slice() {
        [minutes, seconds] => minutes.checked_mul(60)?.checked_add(*seconds)?,
        [hours, minutes, seconds] => hours
            .checked_mul(3600)?
            .checked_add(minutes.checked_mul(60)?)?
            .checked_add(*seconds)?,
        _ => return None,
    };
    days.checked_mul(86_400)?.checked_add(seconds)
}

#[cfg(any(not(target_os = "windows"), test))]
fn parse_ps_table(text: &str) -> Vec<RawProcess> {
    let mut processes = Vec::new();
    for line in text.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 8 {
            continue;
        }
        let Ok(pid) = parts[0].parse::<u32>() else {
            continue;
        };
        let Ok(ppid) = parts[1].parse::<u32>() else {
            continue;
        };
        let Ok(cpu_percent) = parts[2].replace(',', ".").parse::<f64>() else {
            continue;
        };
        let Ok(memory_kib) = parts[3].parse::<u64>() else {
            continue;
        };
        let Ok(virtual_kib) = parts[4].parse::<u64>() else {
            continue;
        };
        processes.push(RawProcess {
            pid,
            ppid,
            cpu_percent,
            memory_kib,
            virtual_kib,
            state: parts[5].to_string(),
            elapsed: parse_elapsed(parts[6]),
            comm: parts[7..].join(" "),
            disk_read_bytes: None,
            disk_write_bytes: None,
        });
    }
    processes
}

#[cfg(any(not(target_os = "windows"), test))]
fn parse_ps_table_excluding(text: &str, excluded_pid: u32) -> Vec<RawProcess> {
    let mut processes = parse_ps_table(text);
    processes.retain(|process| process.pid != excluded_pid);
    processes
}

fn virtual_memory_bytes(macos: bool, virtual_kib: u64) -> Option<u64> {
    if macos {
        None
    } else {
        Some(virtual_kib.saturating_mul(1024))
    }
}

fn process_basename(comm: &str) -> String {
    comm.rsplit(['/', '\\']).next().unwrap_or(comm).to_string()
}

fn is_component(process: &RawProcess) -> bool {
    let lower = process.comm.to_ascii_lowercase();
    lower.contains("ordonnanz")
}

fn component_role(process: &RawProcess) -> &'static str {
    let lower = process_basename(&process.comm).to_ascii_lowercase();
    if lower.starts_with("ordonnanz-session-") {
        "tunnel-session"
    } else if lower.contains("ordonnanzd") {
        "daemon"
    } else if lower.contains("ordonnanz-desktop")
        || lower.contains("ordonnanz-deskt")
        || lower == "ordonnanz"
        || lower == "ordonnanz.exe"
        || lower.contains("ordonnanz_desktop")
    {
        "desktop"
    } else if lower.contains("ordonnanz-hel") {
        "helper"
    } else {
        "component"
    }
}

#[cfg(target_os = "linux")]
fn read_linux_io(pid: u32) -> (Option<u64>, Option<u64>) {
    let Ok(text) = fs::read_to_string(format!("/proc/{pid}/io")) else {
        return (None, None);
    };
    let mut read = None;
    let mut write = None;
    for line in text.lines() {
        if let Some(value) = line.strip_prefix("read_bytes:") {
            read = value.trim().parse::<u64>().ok();
        } else if let Some(value) = line.strip_prefix("write_bytes:") {
            write = value.trim().parse::<u64>().ok();
        }
    }
    (read, write)
}

fn process_executable(process: &RawProcess) -> String {
    if Path::new(&process.comm).is_absolute() {
        return process.comm.clone();
    }
    #[cfg(target_os = "linux")]
    if let Ok(path) = fs::read_link(format!("/proc/{}/exe", process.pid)) {
        return path.display().to_string();
    }
    process.comm.clone()
}

fn collect_raw_processes(_notes: &mut Vec<String>) -> Result<Vec<RawProcess>, String> {
    #[cfg(target_os = "windows")]
    {
        collect_windows_processes()
    }
    #[cfg(not(target_os = "windows"))]
    {
        collect_unix_processes()
    }
}

#[cfg(not(target_os = "windows"))]
fn collect_unix_processes() -> Result<Vec<RawProcess>, String> {
    let child = Command::new("ps")
        .args(["-axo", "pid=,ppid=,%cpu=,rss=,vsz=,stat=,etime=,comm="])
        .env("LC_ALL", "C")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("ps: {error}"))?;
    let child_pid = child.id();
    let output = child
        .wait_with_output()
        .map_err(|error| format!("ps: {error}"))?;
    if !output.status.success() {
        let detail = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(if detail.is_empty() {
            format!("ps exited with {}", output.status)
        } else {
            format!("ps: {detail}")
        });
    }
    let table = String::from_utf8_lossy(&output.stdout).into_owned();
    let raw = parse_ps_table_excluding(&table, child_pid);
    #[cfg(target_os = "linux")]
    let raw = {
        let mut raw = raw;
        for process in &mut raw {
            if let Ok(path) = fs::read_link(format!("/proc/{}/exe", process.pid)) {
                let path = path.display().to_string();
                if !path.is_empty() && Path::new(&path).is_absolute() {
                    process.comm = path;
                }
            }
            let (read, write) = read_linux_io(process.pid);
            process.disk_read_bytes = read;
            process.disk_write_bytes = write;
        }
        raw
    };
    Ok(raw)
}

#[cfg(any(target_os = "windows", test))]
fn cpu_percent_from_times(cpu_100ns: u64, elapsed_100ns: u64) -> f64 {
    if elapsed_100ns == 0 {
        return 0.0;
    }
    let percent = (cpu_100ns as f64 / elapsed_100ns as f64) * 100.0;
    if percent.is_finite() { percent } else { 0.0 }
}

#[cfg(target_os = "windows")]
fn wide_to_string(buffer: &[u16]) -> String {
    let len = buffer
        .iter()
        .position(|&unit| unit == 0)
        .unwrap_or(buffer.len());
    String::from_utf16_lossy(&buffer[..len])
}

#[cfg(target_os = "windows")]
fn filetime_to_u64(time: windows_sys::Win32::Foundation::FILETIME) -> u64 {
    (u64::from(time.dwHighDateTime) << 32) | u64::from(time.dwLowDateTime)
}

#[cfg(target_os = "windows")]
fn system_time_to_filetime(now: SystemTime) -> u64 {
    now.duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            duration
                .as_secs()
                .saturating_mul(10_000_000)
                .saturating_add(u64::from(duration.subsec_nanos()) / 100)
        })
        .saturating_add(116_444_736_000_000_000)
}

#[cfg(target_os = "windows")]
pub(crate) fn windows_process_names() -> Result<Vec<crate::detected_apps::RunningProcess>, String> {
    use std::mem::size_of;
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
        TH32CS_SNAPPROCESS,
    };
    // SAFETY: CreateToolhelp32Snapshot has no pointer preconditions; its handle is checked.
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snapshot == INVALID_HANDLE_VALUE {
        return Err(format!(
            "CreateToolhelp32Snapshot: {}",
            std::io::Error::last_os_error()
        ));
    }
    let mut entry = PROCESSENTRY32W {
        dwSize: size_of::<PROCESSENTRY32W>() as u32,
        ..PROCESSENTRY32W::default()
    };
    let mut rows = Vec::new();
    // SAFETY: `entry` is a valid initialized PROCESSENTRY32W and snapshot is a valid handle.
    let mut has_entry = unsafe { Process32FirstW(snapshot, &mut entry) } != 0;
    while has_entry {
        rows.push(crate::detected_apps::RunningProcess {
            pid: entry.th32ProcessID,
            ppid: entry.th32ParentProcessID,
            command: wide_to_string(&entry.szExeFile),
        });
        // SAFETY: Process32NextW reuses the valid entry buffer and valid snapshot handle.
        has_entry = unsafe { Process32NextW(snapshot, &mut entry) } != 0;
    }
    // SAFETY: snapshot is the valid handle returned above and is no longer used.
    unsafe { CloseHandle(snapshot) };

    if rows.is_empty() {
        return Err("Process snapshot unavailable".into());
    }
    Ok(rows)
}

#[cfg(target_os = "windows")]
fn collect_windows_processes() -> Result<Vec<RawProcess>, String> {
    use std::mem::size_of;
    use windows_sys::Win32::Foundation::{CloseHandle, FILETIME};
    use windows_sys::Win32::System::ProcessStatus::{
        K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS,
    };
    use windows_sys::Win32::System::Threading::{
        GetProcessIoCounters, GetProcessTimes, IO_COUNTERS, OpenProcess, PROCESS_QUERY_INFORMATION,
        PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_VM_READ, QueryFullProcessImageNameW,
    };

    let rows = windows_process_names()?;
    let now_100ns = system_time_to_filetime(SystemTime::now());
    let mut processes = Vec::with_capacity(rows.len());
    for crate::detected_apps::RunningProcess {
        pid,
        ppid,
        command: exe_name,
    } in rows
    {
        // SAFETY: OpenProcess has no pointer preconditions and returns a handle or null.
        let mut handle =
            unsafe { OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, 0, pid) };
        if handle.is_null() {
            // SAFETY: OpenProcess with limited query rights is still pointer-free and checked.
            handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        }
        let opened = !handle.is_null();
        let mut comm = exe_name;
        let mut cpu_percent = 0.0;
        let mut memory_kib = 0_u64;
        let mut virtual_kib = 0_u64;
        let mut elapsed = None;
        let mut disk_read_bytes = None;
        let mut disk_write_bytes = None;
        if opened {
            let mut buffer = vec![0_u16; 32_768];
            let mut len = buffer.len() as u32;
            // SAFETY: handle is valid and buffer is writable for `len` UTF-16 units.
            if unsafe { QueryFullProcessImageNameW(handle, 0, buffer.as_mut_ptr(), &mut len) } != 0
            {
                let path = String::from_utf16_lossy(&buffer[..len as usize]);
                if !path.is_empty() {
                    comm = path;
                }
            }
            let mut creation = FILETIME::default();
            let mut exit = FILETIME::default();
            let mut kernel = FILETIME::default();
            let mut user = FILETIME::default();
            // SAFETY: handle is valid and all four FILETIME pointers are valid outputs.
            if unsafe { GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user) }
                != 0
            {
                let creation_100ns = filetime_to_u64(creation);
                let elapsed_100ns = now_100ns.saturating_sub(creation_100ns);
                elapsed = Some(elapsed_100ns / 10_000_000);
                cpu_percent = cpu_percent_from_times(
                    filetime_to_u64(kernel).saturating_add(filetime_to_u64(user)),
                    elapsed_100ns,
                );
            }
            let mut counters = PROCESS_MEMORY_COUNTERS {
                cb: size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
                ..PROCESS_MEMORY_COUNTERS::default()
            };
            // SAFETY: handle is valid and counters is writable with cb set to its size.
            if unsafe { K32GetProcessMemoryInfo(handle, &mut counters, counters.cb) } != 0 {
                memory_kib = (counters.WorkingSetSize / 1024) as u64;
                virtual_kib = (counters.PagefileUsage / 1024) as u64;
            }
            let mut io = IO_COUNTERS::default();
            // SAFETY: handle is valid and io is a writable IO_COUNTERS output.
            if unsafe { GetProcessIoCounters(handle, &mut io) } != 0 {
                disk_read_bytes = Some(io.ReadTransferCount);
                disk_write_bytes = Some(io.WriteTransferCount);
            }
            // SAFETY: handle is valid and owned by this function.
            unsafe { CloseHandle(handle) };
        }
        processes.push(RawProcess {
            pid,
            ppid,
            cpu_percent,
            memory_kib,
            virtual_kib,
            state: if opened {
                "running".to_string()
            } else {
                "unknown".to_string()
            },
            elapsed,
            comm,
            disk_read_bytes,
            disk_write_bytes,
        });
    }
    Ok(processes)
}

fn collect_processes(notes: &mut Vec<String>) -> Result<Vec<ComponentProcessView>, String> {
    let raw = collect_raw_processes(notes)?;
    let mut children: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
    for process in &raw {
        children.entry(process.ppid).or_default().push(process.pid);
    }
    let mut roots = Vec::new();
    for process in &raw {
        if is_component(process) {
            roots.push(process.pid);
        }
    }
    let mut selected = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    let mut queue: VecDeque<(u32, &'static str)> = roots.iter().map(|pid| (*pid, "root")).collect();
    while let Some((pid, source)) = queue.pop_front() {
        if !seen.insert(pid) {
            continue;
        }
        let Some(process) = raw.iter().find(|process| process.pid == pid) else {
            continue;
        };
        if source == "child"
            && cfg!(target_os = "windows")
            && process_basename(&process.comm).eq_ignore_ascii_case("conhost.exe")
        {
            continue;
        }
        let role = if source == "root" || is_component(process) {
            component_role(process).to_string()
        } else {
            "helper".to_string()
        };
        selected.push((process, role));
        if let Some(children) = children.get(&pid) {
            for child in children {
                queue.push_back((*child, "child"));
            }
        }
    }
    let disk_supported = cfg!(any(target_os = "linux", target_os = "windows"));
    let mut processes = Vec::new();
    for (process, role) in selected {
        let executable = process_executable(process);
        let executable_bytes = if Path::new(&executable).is_absolute() {
            fs::metadata(&executable)
                .ok()
                .map(|metadata| metadata.len())
        } else {
            None
        };
        let disk_read_bytes = process.disk_read_bytes;
        let disk_write_bytes = process.disk_write_bytes;
        let mut process_notes = Vec::new();
        let macos = cfg!(target_os = "macos");
        if macos {
            process_notes.push(
                "virtual memory unavailable on macOS (reserved address-space guards are omitted)"
                    .to_string(),
            );
        }
        if cfg!(target_os = "windows") && process.memory_kib == 0 {
            process_notes.push(
                "memory and CPU metrics unavailable (process access denied or protected)"
                    .to_string(),
            );
        }
        if !disk_supported {
            process_notes.push("disk read/write counters unavailable on this platform".to_string());
        }
        process_notes.push("per-process GPU utilization unavailable".to_string());
        processes.push(ComponentProcessView {
            pid: process.pid,
            ppid: process.ppid,
            name: process_basename(&process.comm),
            role,
            executable,
            executable_bytes,
            state: process.state.clone(),
            cpu_percent: process.cpu_percent,
            memory_bytes: process.memory_kib.saturating_mul(1024),
            virtual_memory_bytes: virtual_memory_bytes(macos, process.virtual_kib),
            disk_read_bytes,
            disk_write_bytes,
            gpu_percent: None,
            uptime_secs: process.elapsed,
            notes: process_notes,
        });
    }
    let role_rank = |role: &str| match role {
        "daemon" => 0,
        "desktop" => 1,
        "component" => 2,
        _ => 3,
    };
    processes.sort_by(|left, right| {
        role_rank(&left.role)
            .cmp(&role_rank(&right.role))
            .then_with(|| left.pid.cmp(&right.pid))
    });
    if processes.is_empty() {
        notes.push("no running ordonnanz component processes were found".to_string());
    } else if !disk_supported {
        notes.push(
            "Per-process disk read/write counters are not exposed on this platform without elevated APIs; GPU per-process counters are unavailable."
                .to_string(),
        );
    }
    if cfg!(target_os = "macos") {
        notes.push(
            "Virtual memory is omitted on macOS: system tools include hundreds of GiB of reserved address-space guards, so the inflated OS virtual size is not shown as memory usage."
                .to_string(),
        );
    }
    Ok(processes)
}

fn parse_nvidia_smi(text: &str) -> Vec<GpuMonitoringView> {
    let mut gpus = Vec::new();
    for line in text.lines() {
        let parts: Vec<&str> = line.split(',').map(str::trim).collect();
        if parts.len() < 4 || parts[0].is_empty() {
            continue;
        }
        let utilization = parts[1].parse::<f64>().ok();
        let used_mib = parts[2].parse::<u64>().ok();
        let total_mib = parts[3].parse::<u64>().ok();
        gpus.push(GpuMonitoringView {
            name: parts[0].to_string(),
            utilization_percent: utilization,
            memory_used_bytes: used_mib.map(|value| value.saturating_mul(1024 * 1024)),
            memory_total_bytes: total_mib.map(|value| value.saturating_mul(1024 * 1024)),
            source: "nvidia-smi".to_string(),
        });
    }
    gpus
}

fn collect_gpus(notes: &mut Vec<String>) -> Vec<GpuMonitoringView> {
    match command_output(
        "nvidia-smi",
        &[
            "--query-gpu=name,utilization.gpu,memory.used,memory.total",
            "--format=csv,noheader,nounits",
        ],
    ) {
        Ok(text) => {
            let gpus = parse_nvidia_smi(&text);
            if gpus.is_empty() {
                notes.push("nvidia-smi returned no GPU rows".to_string());
            }
            gpus
        }
        Err(_) => {
            if cfg!(target_os = "macos") {
                notes.push(
                    "GPU utilization is not exposed by macOS without elevated platform counters; GPU values are reported as unavailable rather than estimated."
                        .to_string(),
                );
            } else {
                notes.push(
                    "GPU utilization unavailable: nvidia-smi was not found or failed".to_string(),
                );
            }
            Vec::new()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ps_rows_elapsed_times_and_keeps_only_component_processes() {
        assert_eq!(parse_elapsed("01:18"), Some(78));
        assert_eq!(parse_elapsed("1:02:03"), Some(3723));
        assert_eq!(
            parse_elapsed("2-09:19:05"),
            Some(2 * 86_400 + 9 * 3600 + 19 * 60 + 5)
        );
        assert_eq!(parse_elapsed("bad"), None);

        let table = "  101     1  12.5  2048 4096 S 01:18 /usr/local/bin/ordonnanzd
  102   101   3.0  1024 2048 S 00:10 /usr/local/bin/ordonnanzd
  201     1  40.0 65536 131072 S 2-09:19:05 /Applications/ordonnanz.app/Contents/MacOS/ordonnanz-desktop
  202   201   1.5  4096  8192 S 00:05 /usr/libexec/WebKitHelper
  999     1  90.0  9999  9999 R 10:00 /usr/bin/unrelated
";
        let raw = parse_ps_table(table);
        assert_eq!(raw.len(), 5);
        let filtered = parse_ps_table_excluding(table, 999);
        assert_eq!(filtered.len(), 4);
        assert!(filtered.iter().all(|process| process.pid != 999));
        let components: Vec<&RawProcess> =
            raw.iter().filter(|process| is_component(process)).collect();
        assert_eq!(components.len(), 3);
        assert_eq!(component_role(components[0]), "daemon");
        assert_eq!(component_role(components[2]), "desktop");
        assert_eq!(components[2].cpu_percent, 40.0);
        assert_eq!(
            components[2].elapsed,
            Some(2 * 86_400 + 9 * 3600 + 19 * 60 + 5)
        );
        assert_eq!(components[0].comm, "/usr/local/bin/ordonnanzd");
        assert_eq!(components[0].memory_kib, 2048);
        let raw = parse_ps_table(
            "  1 0 0.5 10 20 S 00:01 /sbin/launchd
",
        );
        assert_eq!(raw.len(), 1);
    }

    #[test]
    fn omits_inflated_macos_reserved_virtual_size() {
        assert_eq!(virtual_memory_bytes(true, 488_820_992), None);
        assert_eq!(virtual_memory_bytes(false, 2048), Some(2 * 1024 * 1024));
    }

    #[test]
    fn classifies_windows_and_truncated_process_names() {
        let process = |comm: &str| RawProcess {
            pid: 1,
            ppid: 0,
            cpu_percent: 0.0,
            memory_kib: 0,
            virtual_kib: 0,
            state: "S".to_string(),
            elapsed: None,
            comm: comm.to_string(),
            disk_read_bytes: None,
            disk_write_bytes: None,
        };
        assert_eq!(
            process_basename(r"C:\Program Files\Ordonnanz\ordonnanzd.exe"),
            "ordonnanzd.exe"
        );
        assert_eq!(
            component_role(&process(r"C:\Program Files\Ordonnanz\ordonnanzd.exe")),
            "daemon"
        );
        assert_eq!(
            component_role(&process(
                r"C:\Program Files\Ordonnanz\ordonnanz-desktop.exe"
            )),
            "desktop"
        );
        assert_eq!(
            component_role(&process(r"C:\Program Files\Ordonnanz\ordonnanz-helper.exe")),
            "helper"
        );
        assert_eq!(
            component_role(&process("ordonnanz-session-abc.exe")),
            "tunnel-session"
        );
        assert_eq!(component_role(&process("ordonnanz-deskt")), "desktop");
        assert_eq!(component_role(&process("ordonnanz-helpe")), "helper");
        assert!(is_component(&process("ordonnanz-helper.exe")));
        assert_eq!(cpu_percent_from_times(0, 0), 0.0);
        assert!((cpu_percent_from_times(50, 100) - 50.0).abs() < f64::EPSILON);
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn windows_collector_reports_current_process_metrics() {
        let raw = collect_windows_processes().expect("windows process table");
        let current = raw
            .iter()
            .find(|process| process.pid == std::process::id())
            .expect("current process listed");
        assert!(current.memory_kib > 0, "{current:?}");
        assert!(current.virtual_kib > 0, "{current:?}");
        assert!(current.cpu_percent.is_finite());
        assert!(current.elapsed.is_some());
        assert!(!current.comm.is_empty());
        assert!(current.disk_read_bytes.is_some());
        assert!(current.disk_write_bytes.is_some());
        let mut notes = Vec::new();
        let processes = collect_processes(&mut notes).expect("component process selection");
        let component = processes
            .iter()
            .find(|process| process.pid == std::process::id())
            .expect("current component selected");
        assert_eq!(component.role, "daemon");
        assert!(component.memory_bytes > 0, "{component:?}");
    }

    #[test]
    fn parses_nvidia_smi_gpu_rows_and_rejects_malformed() {
        let text = "NVIDIA GeForce RTX 4090, 37, 2048, 24564
bad row
, , , \n";
        let gpus = parse_nvidia_smi(text);
        assert_eq!(gpus.len(), 1);
        assert_eq!(gpus[0].name, "NVIDIA GeForce RTX 4090");
        assert_eq!(gpus[0].utilization_percent, Some(37.0));
        assert_eq!(gpus[0].memory_used_bytes, Some(2048 * 1024 * 1024));
        assert_eq!(gpus[0].memory_total_bytes, Some(24564 * 1024 * 1024));
        assert_eq!(gpus[0].source, "nvidia-smi");
    }

    #[test]
    fn storage_inventory_reports_exact_sizes_locations_and_config_files() {
        let base =
            std::env::temp_dir().join(format!("ordonnanz-monitoring-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let profiles = base.join("profiles");
        let state = base.join("state");
        fs::create_dir_all(profiles.join("nested")).expect("profiles");
        fs::create_dir_all(state.join("subscription-profiles/group")).expect("subscription dir");
        fs::create_dir_all(state.join("rule-sets")).expect("rule sets");
        fs::write(profiles.join("work.ordn"), b"1234567890").expect("profile");
        fs::write(profiles.join("notes.txt"), b"not a profile").expect("notes");
        fs::write(profiles.join("nested/ignored.ordn"), b"nested ignored").expect("nested");
        fs::write(state.join("daemon-state.json"), b"12345").expect("state");
        fs::write(state.join("subscriptions.json"), b"12").expect("seed");
        fs::write(state.join("subscription-profiles/group/item.ordn"), b"abc")
            .expect("sub profile");
        fs::write(state.join("rule-sets/index.json"), b"1234").expect("rule set");
        fs::write(state.join("other.log"), b"x").expect("other");

        let mut notes = Vec::new();
        let storage = collect_storage(&profiles, &state, &mut notes);
        assert_eq!(storage.profiles_dir, profiles.display().to_string());
        assert_eq!(storage.state_dir, state.display().to_string());
        assert_eq!(storage.config_files, 2);
        assert_eq!(storage.config_bytes, 13);
        let categories: Vec<&str> = storage
            .locations
            .iter()
            .map(|location| location.category.as_str())
            .collect();
        assert_eq!(
            categories,
            vec![
                "profiles",
                "subscription-profiles",
                "rule-sets",
                "daemon-state",
                "subscriptions",
                "other-state"
            ]
        );
        let profiles_location = &storage.locations[0];
        assert_eq!(profiles_location.bytes, 10 + 14 + 13);
        assert_eq!(profiles_location.files, 3);
        let other = &storage.locations[5];
        assert_eq!(other.bytes, 1, "remaining state bytes only");
        assert_eq!(other.files, 1);
        assert_eq!(
            storage.total_bytes,
            storage
                .locations
                .iter()
                .map(|location| location.bytes)
                .sum::<u64>()
        );
        let file_paths: Vec<&str> = storage
            .files
            .iter()
            .map(|file| file.path.as_str())
            .collect();
        assert!(file_paths.contains(&profiles.join("work.ordn").display().to_string().as_str()));
        assert!(file_paths.iter().any(|path| path.ends_with("item.ordn")));
        assert!(
            file_paths
                .iter()
                .any(|path| path.ends_with("daemon-state.json"))
        );
        assert!(
            file_paths
                .iter()
                .any(|path| path.ends_with("subscriptions.json"))
        );
        assert!(!file_paths.iter().any(|path| path.ends_with("ignored.ordn")));
        let _ = fs::remove_dir_all(&base);
    }
}

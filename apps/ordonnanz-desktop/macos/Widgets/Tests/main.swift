// Swift surface store test harness (compiled with NativeSurfaceStore.swift, not embedded
// in the app extension). Run with ORDONNANZ_NATIVE_SURFACES_DIR set to a temp directory.

import Foundation

func expect(_ condition: @autoclosure () -> Bool, _ message: String) {
    if !condition() {
        fputs("FAIL: \(message)\n", stderr)
        exit(1)
    }
}

let directory = URL(fileURLWithPath: ProcessInfo.processInfo.environment["ORDONNANZ_NATIVE_SURFACES_DIR"] ?? "", isDirectory: true)
let manager = FileManager.default
try manager.createDirectory(at: directory.appendingPathComponent("commands", isDirectory: true), withIntermediateDirectories: true)

let now = Date()
let activeJSON: [String: Any] = [
    "schema_version": 1,
    "updated_at": Int64(now.timeIntervalSince1970),
    "state": "active",
    "profile": "work",
    "generation": 3,
    "error_code": NSNull(),
    "error_message": NSNull(),
    "host_running": true,
    "stale_after_seconds": 45,
    "target_profile": "work",
    "allow_actions": true,
    "show_profile_name": true,
    "refresh_minutes": 30,
    "widget_icon": "shield",
    "bytes_up": 1_200_000,
    "bytes_down": 8_400_000,
    "lifetime_bytes_up": 12_000_000,
    "lifetime_bytes_down": 67_000_000,
    "active_connections": 4,
    "profiles": [" work ", "home", "home", ""],
]
try JSONSerialization.data(withJSONObject: activeJSON).write(to: directory.appendingPathComponent("status.json"))
let active = NativeSurfaceStore.loadSnapshot(now: now)
expect(active.state == .active, "active state loads")
expect(active.isConnected, "active is connected")
expect(active.profile == "work", "profile loads")
expect(active.displayProfile == "work", "display profile loads")
expect(active.refreshMinutes == 30, "refresh interval loads")
expect(active.refreshMinutesForTimeline == 30, "fresh status respects the requested interval")
let entryTime = now.addingTimeInterval(2)
let window = active.refreshWindow(from: entryTime)
expect(window.lowerBound == entryTime, "countdown starts at timeline creation")
expect(window.upperBound == entryTime.addingTimeInterval(1800), "countdown matches the scheduled request")
expect(active.allowActions, "actions allowed by default")
expect(active.widgetIcon == .systemSymbol("checkmark.shield.fill"), "system widget icon loads")
expect(active.bytesUp == 1_200_000, "session upload traffic loads")
expect(active.bytesDown == 8_400_000, "session download traffic loads")
expect(active.lifetimeBytesUp == 12_000_000, "lifetime upload traffic loads")
expect(active.lifetimeBytesDown == 67_000_000, "lifetime download traffic loads")
expect(active.activeConnections == 4, "active connections load")
expect(active.profiles == ["work", "home"], "profiles are sanitized and deduplicated")
expect(active.canChooseProfile, "multiple visible profiles allow selection")
expect(active.selectedProfile == "work", "selected profile prefers the target profile")
expect(active.hasTimestamp, "updated timestamp is present")
expect(NativeSurfaceFormat.bytes(512) == "512 B", "small byte values stay in bytes")
expect(NativeSurfaceFormat.bytes(1024).contains("KB"), "larger byte values use units")
expect(NativeSurfaceStore.enqueue(.toggle, now: now), "fresh snapshot queues a command")
let commandFiles = try manager.contentsOfDirectory(at: directory.appendingPathComponent("commands", isDirectory: true), includingPropertiesForKeys: nil).filter { $0.pathExtension == "json" }
expect(commandFiles.count == 1, "one command file exists")
let commandData = try Data(contentsOf: commandFiles[0])
let commandObject = try JSONSerialization.jsonObject(with: commandData) as? [String: Any]
expect(commandObject?["command"] as? String == "toggle", "command kind is toggle")
expect(commandObject?["schema_version"] as? Int == 1, "command schema is 1")
expect((commandObject?["request_id"] as? String ?? "").count <= 64, "request id bounded")

expect(!NativeSurfaceStore.enqueue(.selectProfile, now: now), "select_profile requires a profile")
expect(!NativeSurfaceStore.enqueue(.selectProfile, profile: "removed", now: now), "a stale picker cannot select a removed profile")
expect(NativeSurfaceStore.enqueue(.selectProfile, profile: " home ", now: now), "select profile queues a command")
let switchFiles = try manager.contentsOfDirectory(at: directory.appendingPathComponent("commands", isDirectory: true), includingPropertiesForKeys: nil).filter { $0.pathExtension == "json" }
expect(switchFiles.count == 2, "second command file exists")
var switchProfileQueued = false
for file in switchFiles {
    let object = try JSONSerialization.jsonObject(with: Data(contentsOf: file)) as? [String: Any]
    if object?["command"] as? String == "select_profile", object?["profile"] as? String == "home" {
        switchProfileQueued = true
    }
}
expect(switchProfileQueued, "select_profile command carries the sanitized profile")

expect(NativeSurfaceStore.recordPendingConnection(false, now: now), "pending connection writes")
expect(NativeSurfaceStore.pendingConnection(now: now) == false, "pending off loads")
expect(NativeSurfaceStore.effectiveConnected(now: now) == false, "pending off wins over active snapshot")
expect(NativeSurfaceStore.effectiveConnected(now: now.addingTimeInterval(30)) == true, "expired pending falls back to snapshot")
expect(NativeSurfaceStore.recordPendingConnection(true, now: now), "pending connection resets")
expect(NativeSurfaceStore.effectiveConnected(now: now) == true, "matching pending clears to snapshot state")
let pendingPath = directory.appendingPathComponent("pending.json").path
expect(!manager.fileExists(atPath: pendingPath), "matching snapshot clears pending file")

var picker = activeJSON
picker["profiles"] = (1...11).map { "profile-\($0)" } + ["work"]
try JSONSerialization.data(withJSONObject: picker).write(to: directory.appendingPathComponent("status.json"))
let medium = NativeSurfaceStore.loadSnapshot(now: now).visibleProfiles(limit: 10)
expect(medium.count == 10 && medium.last == "work" && medium.first == "profile-1", "selected profile stays visible")
picker["show_profile_name"] = false
try JSONSerialization.data(withJSONObject: picker).write(to: directory.appendingPathComponent("status.json"))
expect(NativeSurfaceStore.loadSnapshot(now: now).visibleProfiles(limit: 12).isEmpty, "hidden list stays private")
expect(!NativeSurfaceStore.enqueue(.selectProfile, profile: "work", now: now), "old picker cannot queue a hidden profile")

var noActionsJSON = activeJSON
noActionsJSON["allow_actions"] = false
noActionsJSON["show_profile_name"] = false
noActionsJSON.removeValue(forKey: "widget_icon")
try JSONSerialization.data(withJSONObject: noActionsJSON).write(to: directory.appendingPathComponent("status.json"))
let noActions = NativeSurfaceStore.loadSnapshot(now: now)
expect(!noActions.allowActions, "disabled actions load")
expect(noActions.displayProfile == nil, "hidden profile name")
expect(noActions.widgetIcon == .appIcon, "missing widget icon defaults to app icon")
expect(!noActions.canChooseProfile, "disabled actions hide profile selection")
expect(!NativeSurfaceStore.enqueue(.connect, now: now), "disabled actions do not queue commands")
expect(NativeSurfaceStore.recordPendingConnection(false, now: now), "inject prior toggle")
expect(NativeSurfaceStore.effectiveConnected(now: now) == true, "disabled actions show the last confirmed state")
var failed = activeJSON
failed["state"] = "error"
try JSONSerialization.data(withJSONObject: failed).write(to: directory.appendingPathComponent("status.json"))
expect(NativeSurfaceStore.recordPendingConnection(true, now: now), "inject failed connect")
expect(NativeSurfaceStore.effectiveConnected(now: now) == false, "error overrides optimistic connect")

var customIconJSON = activeJSON
customIconJSON["widget_icon"] = "custom"
try JSONSerialization.data(withJSONObject: customIconJSON).write(to: directory.appendingPathComponent("status.json"))
expect(NativeSurfaceStore.loadSnapshot(now: now).widgetIcon == .customImage, "custom widget icon loads")

customIconJSON["widget_icon"] = "not-a-real-icon"
try JSONSerialization.data(withJSONObject: customIconJSON).write(to: directory.appendingPathComponent("status.json"))
expect(NativeSurfaceStore.loadSnapshot(now: now).widgetIcon == .appIcon, "unknown widget icon falls back")

var staleJSON = activeJSON
staleJSON["updated_at"] = Int64(now.timeIntervalSince1970) - 120
try JSONSerialization.data(withJSONObject: staleJSON).write(to: directory.appendingPathComponent("status.json"))
let stale = NativeSurfaceStore.loadSnapshot(now: now)
expect(stale.state == .stale, "old snapshot is stale")
expect(stale.refreshMinutesForTimeline == 1, "stale snapshot requests an early retry")
expect(!stale.isConnected, "stale is not connected")
expect(NativeSurfaceStore.recordPendingConnection(true, now: now), "simulate delayed connect")
expect(NativeSurfaceStore.effectiveConnected(now: now) == nil, "stale snapshot overrides pending connect")
expect(NativeSurfaceStore.pendingConnection(now: now) == nil, "stale snapshot clears pending intent")
expect(!NativeSurfaceStore.enqueue(.connect, now: now), "stale snapshot does not queue commands")

var stoppedJSON = activeJSON
stoppedJSON["host_running"] = false
try JSONSerialization.data(withJSONObject: stoppedJSON).write(to: directory.appendingPathComponent("status.json"))
let stopped = NativeSurfaceStore.loadSnapshot(now: now)
expect(stopped.state == .stale, "stopped host snapshot is stale")

try manager.removeItem(at: directory.appendingPathComponent("status.json"))
let missing = NativeSurfaceStore.loadSnapshot(now: now)
expect(missing.state == .unavailable, "missing snapshot is unavailable")
expect(missing.refreshMinutesForTimeline == 1, "missing snapshot requests an early retry")
expect(missing.refreshWindow(from: now).upperBound == now.addingTimeInterval(60), "retry timer uses seconds")
expect(!missing.isConnected, "missing snapshot is not connected")
expect(NativeSurfaceStore.effectiveConnected(now: now) == nil, "missing snapshot has no control value")

let statusURL = directory.appendingPathComponent("status.json")
try Data("{}".utf8).write(to: statusURL, options: .atomic)
expect(NativeSurfaceStore.loadSnapshot(now: now).state == .unavailable, "invalid snapshot stays unavailable")
try JSONSerialization.data(withJSONObject: activeJSON).write(to: statusURL, options: .atomic)
let recovered = NativeSurfaceStore.loadSnapshot(now: now)
expect(recovered.state == .active, "a fresh snapshot recovers without a connection change")
expect(recovered.refreshMinutesForTimeline == 30, "recovery restores the normal refresh interval")

let indexURL = directory.appendingPathComponent("profile-groups.json")
let index = ["A": ["work"], "B": ["p1", "p2", "p3", "p4", "p5"],
             "C": ["home"], "D": ["test"], "E": ["other"]]
try JSONEncoder().encode(index).write(to: indexURL)
expect(NativeSurfaceStore.groupPicker(stale) == nil, "old status hides groups")
expect(NativeSurfaceStore.groupPicker(noActions) == nil, "private status hides groups")
let commands = directory.appendingPathComponent("commands")
let before = try manager.contentsOfDirectory(atPath: commands.path).count
expect(NativeSurfaceStore.navigatePicker(group: nil, page: 0, now: now), "open groups")
expect(NativeSurfaceStore.groupPicker(recovered)?.rows == ["A", "B", "C", "D"], "first group page")
expect(NativeSurfaceStore.navigatePicker(group: nil, page: 1, now: now), "next group page")
expect(NativeSurfaceStore.groupPicker(recovered)?.rows == ["E"], "last group page")
expect(NativeSurfaceStore.navigatePicker(group: "B", page: 0, now: now), "open group")
expect(NativeSurfaceStore.groupPicker(recovered)?.rows == ["p1", "p2", "p3", "p4"], "only group members")
expect(NativeSurfaceStore.navigatePicker(group: "B", page: 1, now: now), "next profile page")
expect(NativeSurfaceStore.groupPicker(recovered)?.rows == ["p5"], "last profile page")
expect(!NativeSurfaceStore.navigatePicker(group: "B", page: 0, profile: "work", now: now), "reject wrong group")
let afterBrowsing = try manager.contentsOfDirectory(atPath: commands.path).count
expect(before == afterBrowsing, "browsing groups never queues a VPN command")
expect(NativeSurfaceStore.navigatePicker(group: "B", page: 0, profile: "p5", now: now), "select beyond summary")
expect(NativeSurfaceStore.groupPicker(recovered)?.page == -1, "selection returns to status")
let afterPicking = try manager.contentsOfDirectory(atPath: commands.path).count
expect(afterPicking == before + 1, "one selection queues one command")
expect(NativeSurfaceStore.navigatePicker(group: "B", page: 1, now: now), "reopen group")
try JSONEncoder().encode(["A": ["work"]]).write(to: indexURL)
expect(NativeSurfaceStore.groupPicker(recovered)?.rows == ["A"], "removed group returns to valid groups")
expect(!NativeSurfaceStore.navigatePicker(group: "B", page: 0, profile: "p5", now: now), "removed profile rejected")
expect(NativeSurfaceStore.navigatePicker(group: nil, page: -1), "close picker")
try manager.removeItem(at: indexURL)
expect(NativeSurfaceStore.groupPicker(recovered) == nil, "old host without index keeps status view")

try manager.removeItem(at: directory.appendingPathComponent("commands"))
print("swift surface tests ok")

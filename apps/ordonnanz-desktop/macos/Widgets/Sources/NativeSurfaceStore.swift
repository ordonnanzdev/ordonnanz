// NativeSurfaceStore.swift — bounded, non-secret snapshot reader and command writer shared
// by the sandboxed WidgetKit widget and control. It only touches the extension's own data
// container (or an App Group when explicitly configured) and never logs payloads.

import Foundation
import OSLog

enum SurfaceConnectionState: String, Sendable {
    case idle
    case starting
    case active
    case stopping
    case error
    case unavailable
    case stale
}

enum SurfaceWidgetIcon: Sendable, Equatable {
    case appIcon
    case systemSymbol(String)
    case customImage

    static func from(raw: String?) -> SurfaceWidgetIcon {
        switch raw {
        case "shield": return .systemSymbol("checkmark.shield.fill")
        case "lock": return .systemSymbol("lock.fill")
        case "globe": return .systemSymbol("globe.americas.fill")
        case "network": return .systemSymbol("network")
        case "bolt": return .systemSymbol("bolt.fill")
        case "moon": return .systemSymbol("moon.stars.fill")
        case "custom": return .customImage
        default: return .appIcon
        }
    }
}

struct SurfaceSnapshot: Sendable, Equatable {
    let state: SurfaceConnectionState
    let profile: String?
    let targetProfile: String?
    let generation: UInt64
    let errorCode: String?
    let errorMessage: String?
    let updatedAt: Date
    let allowActions: Bool
    let showProfileName: Bool
    let refreshMinutes: Int
    let widgetIcon: SurfaceWidgetIcon
    let bytesUp: Int64
    let bytesDown: Int64
    let lifetimeBytesUp: Int64
    let lifetimeBytesDown: Int64
    let activeConnections: UInt64
    let profiles: [String]

    var displayProfile: String? {
        guard showProfileName else { return nil }
        if let profile, !profile.isEmpty { return profile }
        return targetProfile
    }

    var isConnected: Bool {
        state == .active || state == .starting
    }

    var isStaleOrUnavailable: Bool {
        state == .stale || state == .unavailable
    }

    // WidgetKit decides when the requested refresh actually runs.
    var refreshMinutesForTimeline: Int {
        isStaleOrUnavailable ? 1 : min(60, max(5, refreshMinutes))
    }

    func refreshWindow(from date: Date) -> ClosedRange<Date> {
        date...date.addingTimeInterval(TimeInterval(refreshMinutesForTimeline * 60))
    }

    var hasTimestamp: Bool {
        updatedAt.timeIntervalSince1970 > 1
    }

    /// Profile highlighted in the widget picker: the selected target, otherwise active/last.
    var selectedProfile: String? {
        if let targetProfile, profiles.contains(targetProfile) {
            return targetProfile
        }
        if let profile, profiles.contains(profile) {
            return profile
        }
        return targetProfile ?? profile
    }

    var canChooseProfile: Bool {
        !isStaleOrUnavailable && allowActions && showProfileName && profiles.count > 1
    }

    /// Keep a selected profile visible when the widget has fewer rows than the snapshot.
    func visibleProfiles(limit: Int) -> [String] {
        guard limit > 0, allowActions, showProfileName, !isStaleOrUnavailable else { return [] }
        var visible = Array(profiles.prefix(limit))
        if let selectedProfile, profiles.contains(selectedProfile), !visible.contains(selectedProfile) {
            visible[visible.count - 1] = selectedProfile
        }
        return visible
    }

    static let unavailable = SurfaceSnapshot(
        state: .unavailable,
        profile: nil,
        targetProfile: nil,
        generation: 0,
        errorCode: "EUNAVAILABLE",
        errorMessage: nil,
        updatedAt: .distantPast,
        allowActions: false,
        showProfileName: true,
        refreshMinutes: 15,
        widgetIcon: .appIcon,
        bytesUp: 0,
        bytesDown: 0,
        lifetimeBytesUp: 0,
        lifetimeBytesDown: 0,
        activeConnections: 0,
        profiles: []
    )

    static let preview = SurfaceSnapshot(
        state: .active,
        profile: "work",
        targetProfile: "work",
        generation: 0,
        errorCode: nil,
        errorMessage: nil,
        updatedAt: Date(),
        allowActions: true,
        showProfileName: true,
        refreshMinutes: 15,
        widgetIcon: .appIcon,
        bytesUp: 12_400_000,
        bytesDown: 84_300_000,
        lifetimeBytesUp: 420_000_000,
        lifetimeBytesDown: 2_100_000_000,
        activeConnections: 3,
        profiles: ["work", "home"]
    )
}

enum SurfaceCommandKind: String, Sendable {
    case connect
    case disconnect
    case toggle
    case switchProfile = "switch_profile"
    case selectProfile = "select_profile"
}

enum NativeSurfaceKind {
    static let widget = "org.ordonnanz.desktop.widget.connection"
    static let control = "org.ordonnanz.desktop.control.connection"
}

enum NativeSurfacePaths {
    static let snapshotSizeLimit = 8 * 1024
    static let commandSizeLimit = 4 * 1024
    static let pendingSizeLimit = 512
    static let pendingLifetimeSeconds: Int64 = 20
    static let appGroupInfoKey = "OrdonnanzAppGroup"

    static var dataDirectory: URL {
        if let override = ProcessInfo.processInfo.environment["ORDONNANZ_NATIVE_SURFACES_DIR"],
           !override.isEmpty {
            return URL(fileURLWithPath: override, isDirectory: true)
        }
        if let group = Bundle.main.object(forInfoDictionaryKey: appGroupInfoKey) as? String,
           !group.isEmpty,
           let container = FileManager.default.containerURL(
               forSecurityApplicationGroupIdentifier: group
           ) {
            return container
                .appendingPathComponent("Library/Application Support/org.ordonnanz.desktop/native-surfaces", isDirectory: true)
        }
        // Ask Foundation for the extension's sandbox location in the current process.
        return URL.applicationSupportDirectory
            .appendingPathComponent("org.ordonnanz.desktop/native-surfaces", isDirectory: true)
    }

    static var statusURL: URL {
        dataDirectory.appendingPathComponent("status.json", isDirectory: false)
    }

    static var commandsDirectory: URL {
        dataDirectory.appendingPathComponent("commands", isDirectory: true)
    }

    static var pendingConnectionURL: URL {
        dataDirectory.appendingPathComponent("pending.json", isDirectory: false)
    }

    static var customIconURL: URL {
        dataDirectory.appendingPathComponent("widget-custom-icon.png", isDirectory: false)
    }
}

// Only the visible page crosses the WidgetKit timeline boundary.
struct GroupPickerPage: Sendable {
    let group: String?
    let page: Int
    let pages: Int
    let rows: [String]
}

private struct GroupCursor: Codable {
    let group: String?
    let page: Int
}

private struct WireSnapshot: Decodable {
    let schema_version: Int
    let updated_at: Int64
    let state: String
    let profile: String?
    let generation: UInt64?
    let error_code: String?
    let error_message: String?
    let host_running: Bool
    let stale_after_seconds: Int64
    let target_profile: String?
    let allow_actions: Bool?
    let show_profile_name: Bool?
    let refresh_minutes: Int?
    let widget_icon: String?
    let bytes_up: Int64?
    let bytes_down: Int64?
    let lifetime_bytes_up: Int64?
    let lifetime_bytes_down: Int64?
    let active_connections: UInt64?
    let profiles: [String]?
}

private struct WireCommand: Encodable {
    let schema_version: Int
    let command: String
    let request_id: String
    let created_at: Int64
    let profile: String?
}

private struct WirePendingConnection: Codable {
    let schema_version: Int
    let connected: Bool
    let expires_at: Int64
}

enum NativeSurfaceStore {
    private static let log = Logger(subsystem: "org.ordonnanz.desktop.widgets", category: "snapshot")
    private static let allowedStates: Set<String> = [
        "idle", "starting", "active", "stopping", "error", "unavailable",
    ]

    static func loadSnapshot(now: Date = Date()) -> SurfaceSnapshot {
        let data: Data
        do {
            data = try Data(contentsOf: NativeSurfacePaths.statusURL)
        } catch {
            // Never log a filesystem path, the raw error or any snapshot content.
            log.error("Snapshot read failed, code \((error as NSError).code, privacy: .public)")
            return .unavailable
        }
        guard !data.isEmpty,
              data.count <= NativeSurfacePaths.snapshotSizeLimit,
              let wire = try? JSONDecoder().decode(WireSnapshot.self, from: data),
              wire.schema_version == 1,
              wire.stale_after_seconds > 0,
              wire.stale_after_seconds <= 3600,
              allowedStates.contains(wire.state)
        else {
            log.error("Snapshot validation failed")
            return .unavailable
        }
        let profile = sanitizeProfile(wire.profile)
        let targetProfile = sanitizeProfile(wire.target_profile)
        let allowActions = wire.allow_actions ?? true
        let showProfileName = wire.show_profile_name ?? true
        let refreshMinutes = min(60, max(5, wire.refresh_minutes ?? 15))
        let widgetIcon = SurfaceWidgetIcon.from(raw: wire.widget_icon)
        let bytesUp = max(0, wire.bytes_up ?? 0)
        let bytesDown = max(0, wire.bytes_down ?? 0)
        let lifetimeBytesUp = max(0, wire.lifetime_bytes_up ?? 0)
        let lifetimeBytesDown = max(0, wire.lifetime_bytes_down ?? 0)
        let activeConnections = wire.active_connections ?? 0
        let profiles = sanitizeProfiles(wire.profiles)
        let updatedAt = Date(timeIntervalSince1970: TimeInterval(wire.updated_at))
        if !wire.host_running {
            return SurfaceSnapshot(
                state: .stale,
                profile: profile,
                targetProfile: targetProfile,
                generation: wire.generation ?? 0,
                errorCode: sanitizeToken(wire.error_code, max: 32),
                errorMessage: sanitizeError(wire.error_message),
                updatedAt: updatedAt,
                allowActions: allowActions,
                showProfileName: showProfileName,
                refreshMinutes: refreshMinutes,
                widgetIcon: widgetIcon,
                bytesUp: bytesUp,
                bytesDown: bytesDown,
                lifetimeBytesUp: lifetimeBytesUp,
                lifetimeBytesDown: lifetimeBytesDown,
                activeConnections: activeConnections,
                profiles: profiles
            )
        }
        let nowSeconds = now.timeIntervalSince1970
        let age = nowSeconds - Double(wire.updated_at)
        if age > Double(wire.stale_after_seconds) || age < -300 {
            return SurfaceSnapshot(
                state: .stale,
                profile: profile,
                targetProfile: targetProfile,
                generation: wire.generation ?? 0,
                errorCode: sanitizeToken(wire.error_code, max: 32),
                errorMessage: sanitizeError(wire.error_message),
                updatedAt: updatedAt,
                allowActions: allowActions,
                showProfileName: showProfileName,
                refreshMinutes: refreshMinutes,
                widgetIcon: widgetIcon,
                bytesUp: bytesUp,
                bytesDown: bytesDown,
                lifetimeBytesUp: lifetimeBytesUp,
                lifetimeBytesDown: lifetimeBytesDown,
                activeConnections: activeConnections,
                profiles: profiles
            )
        }
        return SurfaceSnapshot(
            state: SurfaceConnectionState(rawValue: wire.state) ?? .unavailable,
            profile: profile,
            targetProfile: targetProfile,
            generation: wire.generation ?? 0,
            errorCode: sanitizeToken(wire.error_code, max: 32),
            errorMessage: sanitizeError(wire.error_message),
            updatedAt: updatedAt,
            allowActions: allowActions,
            showProfileName: showProfileName,
            refreshMinutes: refreshMinutes,
            widgetIcon: widgetIcon,
            bytesUp: bytesUp,
            bytesDown: bytesDown,
            lifetimeBytesUp: lifetimeBytesUp,
            lifetimeBytesDown: lifetimeBytesDown,
            activeConnections: activeConnections,
            profiles: profiles
        )
    }

    private static var cursorURL: URL {
        NativeSurfacePaths.dataDirectory.appendingPathComponent("small-picker.json")
    }

    private static func readIndex(_ snapshot: SurfaceSnapshot) -> [String: [String]] {
        guard snapshot.showProfileName, snapshot.allowActions, !snapshot.isStaleOrUnavailable else { return [:] }
        let url = NativeSurfacePaths.dataDirectory.appendingPathComponent("profile-groups.json")
        guard let file = try? FileHandle(forReadingFrom: url) else { return [:] }
        defer { try? file.close() }
        let limit = 256 * 1024
        guard let data = try? file.read(upToCount: limit + 1), data.count <= limit,
              let groups = try? JSONDecoder().decode([String: [String]].self, from: data),
              groups.values.reduce(0, { $0 + $1.count }) <= 2048,
              groups.allSatisfy({ group, names in
                  sanitizeProfile(group) == group && !names.isEmpty &&
                  names.allSatisfy { sanitizeProfile($0) == $0 }
              }) else { return [:] }
        return groups
    }

    // A negative page denotes the normal status view. No cursor means closed.
    static func groupPicker(_ snapshot: SurfaceSnapshot) -> GroupPickerPage? {
        let groups = readIndex(snapshot)
        guard !groups.isEmpty else { return nil }
        guard let data = try? Data(contentsOf: cursorURL), data.count <= 1024,
              let cursor = try? JSONDecoder().decode(GroupCursor.self, from: data) else {
            return GroupPickerPage(group: nil, page: -1, pages: 0, rows: [])
        }
        let group = cursor.group.flatMap { groups[$0] == nil ? nil : $0 }
        let names = group.flatMap { groups[$0] } ?? groups.keys.sorted {
            $0.localizedStandardCompare($1) == .orderedAscending
        }
        let pages = (names.count + 3) / 4
        let page = min(max(0, cursor.page), pages - 1)
        return GroupPickerPage(group: group, page: page, pages: pages,
                               rows: Array(names.dropFirst(page * 4).prefix(4)))
    }

    static func navigatePicker(group: String?, page: Int, profile: String? = nil, now: Date = Date()) -> Bool {
        if let profile {
            guard let group, enqueue(.selectProfile, profile: profile, group: group, now: now) else { return false }
        }
        if profile != nil || page < 0 {
            try? FileManager.default.removeItem(at: cursorURL)
            return true
        }
        let groups = readIndex(loadSnapshot(now: now))
        guard !groups.isEmpty, page < 512, group.map({ groups[$0] != nil }) ?? true else { return false }
        do {
            let data = try JSONEncoder().encode(GroupCursor(group: group, page: page))
            try data.write(to: cursorURL, options: .atomic)
            return true
        } catch { return false }
    }

    /// Queue one command when the host snapshot is fresh. Returns false when the host is
    /// not running or the snapshot is stale so callers never claim success in that state.
    @discardableResult
    static func enqueue(
        _ kind: SurfaceCommandKind,
        profile: String? = nil,
        group: String? = nil,
        now: Date = Date()
    ) -> Bool {
        let snapshot = loadSnapshot(now: now)
        guard !snapshot.isStaleOrUnavailable, snapshot.allowActions else { return false }
        let usesProfile = kind == .switchProfile || kind == .selectProfile
        let targetProfile = usesProfile ? sanitizeProfile(profile) : nil
        if kind == .selectProfile {
            guard snapshot.showProfileName, let targetProfile else { return false }
            if let group {
                guard readIndex(snapshot)[group]?.contains(targetProfile) == true else { return false }
            } else if !snapshot.profiles.contains(targetProfile) { return false }
        }
        if kind == .switchProfile, profile != nil, targetProfile == nil {
            return false
        }
        let manager = FileManager.default
        let directory = NativeSurfacePaths.commandsDirectory
        do {
            try manager.createDirectory(
                at: directory,
                withIntermediateDirectories: true,
                attributes: [.posixPermissions: 0o700]
            )
        } catch {
            return false
        }
        let millis = Int64(now.timeIntervalSince1970 * 1000)
        let identifier = UUID().uuidString.lowercased()
        let requestId = "req-\(millis)-\(identifier)"
        guard requestId.count <= 64,
              requestId.unicodeScalars.allSatisfy({
                  CharacterSet.alphanumerics.contains($0) || $0 == "-" || $0 == "_"
              })
        else {
            return false
        }
        let payload = WireCommand(
            schema_version: 1,
            command: kind.rawValue,
            request_id: requestId,
            created_at: max(1, Int64(now.timeIntervalSince1970)),
            profile: targetProfile
        )
        guard let data = try? JSONEncoder().encode(payload),
              data.count <= NativeSurfacePaths.commandSizeLimit
        else {
            return false
        }
        let target = directory.appendingPathComponent("cmd-\(millis)-\(identifier).json")
        do {
            try data.write(to: target, options: [.atomic])
            try manager.setAttributes([.posixPermissions: 0o600], ofItemAtPath: target.path)
            return true
        } catch {
            return false
        }
    }

    /// Record an immediate optimistic Control Center state until the host writes the real
    /// snapshot or the short pending window expires. Only a boolean and expiry cross the wire.
    @discardableResult
    static func recordPendingConnection(_ connected: Bool, now: Date = Date()) -> Bool {
        let payload = WirePendingConnection(
            schema_version: 1,
            connected: connected,
            expires_at: Int64(now.timeIntervalSince1970) + NativeSurfacePaths.pendingLifetimeSeconds
        )
        guard let data = try? JSONEncoder().encode(payload),
              data.count <= NativeSurfacePaths.pendingSizeLimit
        else {
            return false
        }
        let manager = FileManager.default
        let directory = NativeSurfacePaths.dataDirectory
        do {
            try manager.createDirectory(
                at: directory,
                withIntermediateDirectories: true,
                attributes: [.posixPermissions: 0o700]
            )
            let target = NativeSurfacePaths.pendingConnectionURL
            try data.write(to: target, options: [.atomic])
            try manager.setAttributes([.posixPermissions: 0o600], ofItemAtPath: target.path)
            return true
        } catch {
            return false
        }
    }

    static func pendingConnection(now: Date = Date()) -> Bool? {
        let url = NativeSurfacePaths.pendingConnectionURL
        guard let data = try? Data(contentsOf: url, options: [.mappedIfSafe]),
              !data.isEmpty,
              data.count <= NativeSurfacePaths.pendingSizeLimit,
              let wire = try? JSONDecoder().decode(WirePendingConnection.self, from: data),
              wire.schema_version == 1,
              wire.expires_at > Int64(now.timeIntervalSince1970),
              wire.expires_at <= Int64(now.timeIntervalSince1970) + NativeSurfacePaths.pendingLifetimeSeconds
        else {
            return nil
        }
        return wire.connected
    }

    static func clearPendingConnection() {
        try? FileManager.default.removeItem(at: NativeSurfacePaths.pendingConnectionURL)
    }

    /// Only a live, actionable snapshot may display a pending toggle.
    static func effectiveConnected(now: Date = Date()) -> Bool? {
        let snapshot = loadSnapshot(now: now)
        if snapshot.isStaleOrUnavailable || snapshot.state == .error || !snapshot.allowActions {
            clearPendingConnection()
            return snapshot.isStaleOrUnavailable ? nil : snapshot.isConnected
        }
        guard let pending = pendingConnection(now: now) else {
            return snapshot.isConnected
        }
        if snapshot.isConnected == pending {
            clearPendingConnection()
            return snapshot.isConnected
        }
        return pending
    }

    private static func sanitizeProfiles(_ raw: [String]?) -> [String] {
        guard let raw else { return [] }
        var result: [String] = []
        for item in raw {
            guard let cleaned = sanitizeProfile(item) else { continue }
            if result.contains(cleaned) { continue }
            result.append(cleaned)
            if result.count >= 12 { break }
        }
        return result
    }

    private static func sanitizeProfile(_ raw: String?) -> String? {
        guard let raw else { return nil }
        let cleaned = String(
            raw.trimmingCharacters(in: .whitespacesAndNewlines)
                .filter { !$0.isNewline && !$0.isControlCharacter }
                .prefix(96)
        ).trimmingCharacters(in: .whitespacesAndNewlines)
        return cleaned.isEmpty ? nil : cleaned
    }

    private static func sanitizeError(_ raw: String?) -> String? {
        guard let raw else { return nil }
        let cleaned = String(
            raw.filter { !$0.isNewline && !$0.isControlCharacter }.prefix(180)
        ).trimmingCharacters(in: .whitespacesAndNewlines)
        return cleaned.isEmpty ? nil : cleaned
    }

    private static func sanitizeToken(_ raw: String?, max: Int) -> String? {
        guard let raw else { return nil }
        let cleaned = String(
            raw.filter { $0.isASCII && ($0.isLetter || $0.isNumber) }.prefix(max)
        ).uppercased()
        return cleaned.isEmpty ? nil : cleaned
    }
}

private extension Character {
    var isControlCharacter: Bool {
        unicodeScalars.contains { CharacterSet.controlCharacters.contains($0) }
    }
}

enum NativeSurfaceFormat {
    static func bytes(_ value: Int64) -> String {
        let clamped = max(0, value)
        if clamped < 1024 {
            return "\(clamped) B"
        }
        let units = ["KB", "MB", "GB", "TB"]
        var amount = Double(clamped)
        var index = -1
        while amount >= 1024, index < units.count - 1 {
            amount /= 1024
            index += 1
        }
        let digits = amount >= 100 ? 0 : (amount >= 10 ? 1 : 2)
        return String(format: "%.\(digits)f %@", amount, units[index])
    }
}

enum NativeSurfaceCopy {
    private static var isPersian: Bool {
        Locale.preferredLanguages.first?.lowercased().hasPrefix("fa") == true
    }

    static var widgetTitle: String { isPersian ? "اتصال ordonnanz" : "ordonnanz connection" }
    static var widgetDescription: String {
        isPersian ? "وضعیت اتصال، ترافیک، انتخاب پروفایل و اقدام‌های سریع" : "Connection status, traffic, profile picker and quick actions."
    }
    static var controlTitle: String { isPersian ? "ordonnanz" : "ordonnanz" }
    static var controlDescription: String {
        isPersian ? "اتصال ordonnanz را روشن یا خاموش کن" : "Connect or disconnect ordonnanz."
    }
    static var connect: String { isPersian ? "اتصال" : "Connect" }
    static var disconnect: String { isPersian ? "قطع" : "Disconnect" }
    static var connected: String { isPersian ? "متصل" : "Connected" }
    static var disconnected: String { isPersian ? "قطع" : "Disconnected" }
    static var updated: String { isPersian ? "به‌روزرسانی" : "Updated" }
    static var refresh: String { isPersian ? "تازه‌سازی" : "Refresh" }
    static var nextCheck: String { isPersian ? "بررسی بعدی" : "Next check" }
    static var sessionTraffic: String { isPersian ? "نشست" : "Session" }
    static var totalTraffic: String { isPersian ? "کل" : "Total" }
    static var upload: String { isPersian ? "ارسال" : "Upload" }
    static var download: String { isPersian ? "دریافت" : "Download" }
    static var profiles: String { isPersian ? "پروفایل‌ها" : "Profiles" }
    static var group: String { isPersian ? "گروه" : "Group" }
    static var close: String { isPersian ? "بستن" : "Close" }
    static var previousPage: String { isPersian ? "صفحهٔ قبل" : "Previous page" }
    static var nextPage: String { isPersian ? "صفحهٔ بعد" : "Next page" }
    static var selectProfile: String { isPersian ? "انتخاب پروفایل" : "Select profile" }
    static var moreProfilesHint: String { isPersian ? "پروفایل‌های بیشتر در برنامه" : "More profiles in app" }
    static var switchProfile: String { isPersian ? "تغییر پروفایل" : "Switch profile" }
    static var switchShort: String { isPersian ? "تغییر" : "Switch" }
    static var openShort: String { isPersian ? "بازکردن" : "Open" }
    static var actionUnavailable: String {
        isPersian ? "وضعیت سطح هنوز آماده نیست؛ ordonnanz را باز کن" : "The surface is not ready yet. Open ordonnanz or retry shortly."
    }
    static var staleHint: String {
        isPersian ? "برای مشاهده وضعیت، ordonnanz را باز کن" : "Open ordonnanz to refresh"
    }
    static var openApp: String { isPersian ? "بازکردن ordonnanz" : "Open ordonnanz" }
    static var manageInApp: String {
        isPersian ? "تغییر اتصال از برنامه ordonnanz" : "Manage connection in ordonnanz"
    }

    static func activeConnections(_ count: UInt64) -> String {
        if isPersian {
            return "\(count) اتصال باز"
        }
        return count == 1 ? "1 open connection" : "\(count) open connections"
    }

    static func statusLabel(_ state: SurfaceConnectionState) -> String {
        switch state {
        case .idle: return isPersian ? "آماده اتصال" : "Ready"
        case .starting: return isPersian ? "در حال اتصال" : "Connecting"
        case .active: return connected
        case .stopping: return isPersian ? "در حال قطع" : "Disconnecting"
        case .error: return isPersian ? "خطا" : "Error"
        case .unavailable: return isPersian ? "در دسترس نیست" : "Unavailable"
        case .stale: return isPersian ? "وضعیت قدیمی" : "Status stale"
        }
    }

    static func errorText(_ code: String?, _ message: String?) -> String? {
        if let message, !message.isEmpty { return message }
        if let code, !code.isEmpty { return code }
        return nil
    }
}

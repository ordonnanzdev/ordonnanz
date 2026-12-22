// OrdonnanzConnectionWidget.swift — WidgetKit desktop/Notification Center widget. The
// deployment target is macOS 14 (desktop + interactive widgets); newer surfaces are guarded.

import AppKit
import SwiftUI
import WidgetKit

struct ConnectionEntry: TimelineEntry {
    let date: Date
    let snapshot: SurfaceSnapshot
}

struct ConnectionProvider: TimelineProvider {
    func placeholder(in context: Context) -> ConnectionEntry {
        ConnectionEntry(date: Date(), snapshot: .preview)
    }

    func getSnapshot(in context: Context, completion: @escaping (ConnectionEntry) -> Void) {
        let snapshot = context.isPreview ? SurfaceSnapshot.preview : NativeSurfaceStore.loadSnapshot()
        completion(ConnectionEntry(date: Date(), snapshot: snapshot))
    }

    func getTimeline(in context: Context, completion: @escaping (Timeline<ConnectionEntry>) -> Void) {
        let now = Date()
        let snapshot = NativeSurfaceStore.loadSnapshot(now: now)
        let entry = ConnectionEntry(date: now, snapshot: snapshot)
        let minutes = min(60, max(5, snapshot.refreshMinutes))
        let next = now.addingTimeInterval(Double(minutes) * 60)
        completion(Timeline(entries: [entry], policy: .after(next)))
    }
}

struct OrdonnanzConnectionWidget: Widget {
    static let kind = NativeSurfaceKind.widget

    var body: some WidgetConfiguration {
        StaticConfiguration(kind: Self.kind, provider: ConnectionProvider()) { entry in
            OrdonnanzConnectionWidgetView(entry: entry)
                .containerBackground(for: .widget) {
                    WidgetPalette.background
                }
        }
        .configurationDisplayName(NativeSurfaceCopy.widgetTitle)
        .description(NativeSurfaceCopy.widgetDescription)
        .supportedFamilies([.systemSmall, .systemMedium, .systemLarge])
    }
}

struct OrdonnanzConnectionWidgetView: View {
    @Environment(\.widgetFamily) private var family
    @Environment(\.colorScheme) private var colorScheme
    var entry: ConnectionEntry

    private var snapshot: SurfaceSnapshot { entry.snapshot }
    private let deepLink = URL(string: "ordonnanz://show/connection")

    var body: some View {
        Group {
            switch family {
            case .systemMedium:
                mediumContent
            case .systemLarge:
                largeContent
            default:
                smallContent
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        .widgetURL(deepLink)
    }

    private var smallContent: some View {
        VStack(alignment: .leading, spacing: 5) {
            HStack(alignment: .center, spacing: 4) {
                header
                Spacer(minLength: 2)
                WidgetCornerIcon(snapshot: snapshot, size: 22)
            }
            Spacer(minLength: 0)
            Text(NativeSurfaceCopy.statusLabel(snapshot.state))
                .font(.system(size: 15, weight: .semibold, design: .rounded))
                .foregroundStyle(WidgetPalette.text)
                .lineLimit(1)
                .minimumScaleFactor(0.85)
            if let profile = snapshot.displayProfile {
                Text(profile)
                    .font(.system(size: 11, weight: .medium, design: .rounded))
                    .foregroundStyle(WidgetPalette.muted)
                    .lineLimit(1)
            }
            if !snapshot.isStaleOrUnavailable {
                HStack(spacing: 8) {
                    trafficMetric("arrow.up", snapshot.bytesUp, label: NativeSurfaceCopy.upload)
                    trafficMetric("arrow.down", snapshot.bytesDown, label: NativeSurfaceCopy.download)
                }
            }
            if snapshot.hasTimestamp {
                updatedLabel(fontSize: 9)
            }
            smallActions
        }
        .padding(2)
    }

    private var mediumContent: some View {
        HStack(alignment: .top, spacing: 8) {
            VStack(alignment: .leading, spacing: 4) {
                header
                if snapshot.hasTimestamp {
                    updatedLabel(fontSize: 9)
                }
                Spacer(minLength: 0)
                Text(NativeSurfaceCopy.statusLabel(snapshot.state))
                    .font(.system(size: 16, weight: .semibold, design: .rounded))
                    .foregroundStyle(WidgetPalette.text)
                    .lineLimit(1)
                    .minimumScaleFactor(0.85)
                if let profile = snapshot.displayProfile {
                    Text(profile)
                        .font(.system(size: 10, weight: .medium, design: .rounded))
                        .foregroundStyle(WidgetPalette.muted)
                        .lineLimit(1)
                        .truncationMode(.middle)
                }
                if snapshot.state == .active && snapshot.activeConnections > 0 {
                    Text(NativeSurfaceCopy.activeConnections(snapshot.activeConnections))
                        .font(.system(size: 8, weight: .medium))
                        .foregroundStyle(WidgetPalette.muted)
                        .lineLimit(1)
                }
                if !snapshot.isStaleOrUnavailable {
                    trafficSection
                }
                Spacer(minLength: 0)
                if snapshot.isStaleOrUnavailable || !snapshot.allowActions {
                    compactHint
                } else {
                    primaryToggleButton(compact: true)
                }
            }
            .frame(maxWidth: 118, alignment: .leading)
            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 4) {
                    Spacer(minLength: 0)
                    WidgetCornerIcon(snapshot: snapshot, size: 22)
                }
                profilePicker(maxProfiles: 10, columns: 2, fontSize: 8.5)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .padding(2)
    }

    private var largeContent: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(alignment: .center, spacing: 6) {
                header
                Spacer(minLength: 4)
                if snapshot.hasTimestamp {
                    updatedLabel(fontSize: 10)
                }
                WidgetCornerIcon(snapshot: snapshot, size: 30)
            }
            HStack(alignment: .top, spacing: 12) {
                VStack(alignment: .leading, spacing: 5) {
                    Spacer(minLength: 0)
                    Text(NativeSurfaceCopy.statusLabel(snapshot.state))
                        .font(.system(size: 22, weight: .semibold, design: .rounded))
                        .foregroundStyle(WidgetPalette.text)
                        .lineLimit(1)
                        .minimumScaleFactor(0.8)
                    if let profile = snapshot.displayProfile {
                        Text(profile)
                            .font(.system(size: 13, weight: .medium, design: .rounded))
                            .foregroundStyle(WidgetPalette.muted)
                            .lineLimit(2)
                            .truncationMode(.middle)
                    }
                    if snapshot.state == .active && snapshot.activeConnections > 0 {
                        Text(NativeSurfaceCopy.activeConnections(snapshot.activeConnections))
                            .font(.system(size: 10, weight: .medium))
                            .foregroundStyle(WidgetPalette.muted)
                            .lineLimit(1)
                    }
                    if !snapshot.isStaleOrUnavailable {
                        trafficSection
                    }
                    Spacer(minLength: 0)
                    HStack(spacing: 6) {
                        if snapshot.isStaleOrUnavailable || !snapshot.allowActions {
                            compactHint
                        } else {
                            primaryToggleButton(compact: false)
                        }
                        openAppLink()
                    }
                }
                .frame(width: 128, alignment: .leading)
                VStack(alignment: .leading, spacing: 4) {
                    profilePicker(maxProfiles: 12, columns: 2, fontSize: 10.5)
                    Spacer(minLength: 0)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }
        }
        .padding(2)
    }

    private var header: some View {
        HStack(spacing: 6) {
            Circle()
                .fill(WidgetPalette.statusColor(snapshot.state, colorScheme: colorScheme))
                .frame(width: 8, height: 8)
            Text("ordonnanz")
                .font(.system(size: 11, weight: .semibold, design: .rounded))
                .foregroundStyle(WidgetPalette.muted)
                .lineLimit(1)
        }
    }

    private func updatedLabel(fontSize: CGFloat) -> some View {
        HStack(spacing: 3) {
            Text(NativeSurfaceCopy.updated)
                .font(.system(size: fontSize, weight: .medium))
                .foregroundStyle(WidgetPalette.muted)
            Text(snapshot.updatedAt, style: .relative)
                .font(.system(size: fontSize, weight: .medium))
                .foregroundStyle(WidgetPalette.muted)
                .monospacedDigit()
        }
        .lineLimit(1)
        .minimumScaleFactor(0.8)
        .accessibilityElement(children: .combine)
    }

    private var trafficSection: some View {
        VStack(alignment: .leading, spacing: 3) {
            HStack(spacing: 8) {
                Text(NativeSurfaceCopy.sessionTraffic)
                    .font(.system(size: 8, weight: .semibold))
                    .foregroundStyle(WidgetPalette.muted)
                    .textCase(.uppercase)
                trafficMetric("arrow.up", snapshot.bytesUp, label: NativeSurfaceCopy.upload)
                trafficMetric("arrow.down", snapshot.bytesDown, label: NativeSurfaceCopy.download)
            }
            HStack(spacing: 8) {
                Text(NativeSurfaceCopy.totalTraffic)
                    .font(.system(size: 8, weight: .semibold))
                    .foregroundStyle(WidgetPalette.muted)
                    .textCase(.uppercase)
                trafficMetric(
                    "arrow.up",
                    snapshot.lifetimeBytesUp,
                    label: NativeSurfaceCopy.upload
                )
                trafficMetric(
                    "arrow.down",
                    snapshot.lifetimeBytesDown,
                    label: NativeSurfaceCopy.download
                )
            }
        }
    }

    private func trafficMetric(_ systemImage: String, _ value: Int64, label: String) -> some View {
        HStack(spacing: 2) {
            Image(systemName: systemImage)
                .font(.system(size: 8, weight: .semibold))
                .foregroundStyle(WidgetPalette.accent)
            Text(NativeSurfaceFormat.bytes(value))
                .font(.system(size: 9, weight: .medium, design: .rounded))
                .foregroundStyle(WidgetPalette.text)
                .monospacedDigit()
                .lineLimit(1)
                .minimumScaleFactor(0.8)
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("\(label) \(NativeSurfaceFormat.bytes(value))")
    }

    @ViewBuilder
    private func profilePicker(maxProfiles: Int, columns: Int, fontSize: CGFloat) -> some View {
        if snapshot.isStaleOrUnavailable {
            Text(NativeSurfaceCopy.staleHint)
                .font(.system(size: fontSize, weight: .medium))
                .foregroundStyle(WidgetPalette.muted)
                .lineLimit(2)
        } else if !snapshot.allowActions {
            Text(NativeSurfaceCopy.manageInApp)
                .font(.system(size: fontSize, weight: .medium))
                .foregroundStyle(WidgetPalette.muted)
                .lineLimit(2)
        } else if !snapshot.showProfileName {
            Text(NativeSurfaceCopy.manageInApp)
                .font(.system(size: fontSize, weight: .medium))
                .foregroundStyle(WidgetPalette.muted)
                .lineLimit(2)
        } else if snapshot.profiles.isEmpty {
            Text(snapshot.displayProfile ?? NativeSurfaceCopy.manageInApp)
                .font(.system(size: fontSize, weight: .medium, design: .rounded))
                .foregroundStyle(WidgetPalette.muted)
                .lineLimit(2)
        } else {
            VStack(alignment: .leading, spacing: 3) {
                Text(NativeSurfaceCopy.profiles)
                    .font(.system(size: max(8, fontSize - 1), weight: .semibold))
                    .foregroundStyle(WidgetPalette.muted)
                    .textCase(.uppercase)
                profileGrid(
                    profiles: snapshot.visibleProfiles(limit: maxProfiles),
                    columns: columns,
                    fontSize: fontSize
                )
                if snapshot.profiles.count > maxProfiles {
                    Text(NativeSurfaceCopy.moreProfilesHint)
                        .font(.system(size: max(8, fontSize - 1), weight: .medium))
                        .foregroundStyle(WidgetPalette.muted)
                        .lineLimit(1)
                }
            }
        }
    }

    private func profileGrid(profiles: [String], columns: Int, fontSize: CGFloat) -> some View {
        let rows = stride(from: 0, to: profiles.count, by: columns).map { start in
            Array(profiles[start..<min(start + columns, profiles.count)])
        }
        return VStack(alignment: .leading, spacing: 3) {
            ForEach(Array(rows.enumerated()), id: \.offset) { _, row in
                HStack(spacing: 4) {
                    ForEach(row, id: \.self) { name in
                        profileButton(name, fontSize: fontSize)
                    }
                    if row.count < columns {
                        ForEach(0..<(columns - row.count), id: \.self) { _ in
                            Spacer(minLength: 0)
                        }
                    }
                }
            }
        }
    }

    private func profileButton(_ name: String, fontSize: CGFloat) -> some View {
        let selected = snapshot.selectedProfile == name
        return Button(intent: SelectProfileIntent(profile: name)) {
            HStack(spacing: 4) {
                Image(systemName: selected ? "checkmark.circle.fill" : "circle")
                    .font(.system(size: max(8, fontSize - 1), weight: .semibold))
                    .foregroundStyle(selected ? WidgetPalette.accent : WidgetPalette.muted)
                Text(name)
                    .font(.system(size: fontSize, weight: selected ? .semibold : .medium, design: .rounded))
                    .foregroundStyle(selected ? WidgetPalette.text : WidgetPalette.muted)
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .minimumScaleFactor(0.7)
                Spacer(minLength: 0)
            }
            .padding(.horizontal, 5)
            .padding(.vertical, 2)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(
                RoundedRectangle(cornerRadius: 5, style: .continuous)
                    .fill(selected ? WidgetPalette.surface : Color.clear)
            )
            .overlay(
                RoundedRectangle(cornerRadius: 5, style: .continuous)
                    .stroke(selected ? WidgetPalette.accent.opacity(0.75) : Color.clear, lineWidth: 0.8)
            )
        }
        .buttonStyle(.plain)
        .accessibilityLabel("\(NativeSurfaceCopy.selectProfile): \(name)")
        .accessibilityAddTraits(selected ? .isSelected : [])
    }

    @ViewBuilder
    private var smallActions: some View {
        if snapshot.isStaleOrUnavailable || !snapshot.allowActions {
            compactHint
        } else {
            primaryToggleButton(compact: true)
        }
    }

    private var compactHint: some View {
        HStack(spacing: 4) {
            Text(snapshot.isStaleOrUnavailable
                ? NativeSurfaceCopy.staleHint
                : NativeSurfaceCopy.manageInApp)
                .font(.system(size: 9, weight: .medium))
                .foregroundStyle(WidgetPalette.muted)
                .lineLimit(2)
        }
    }

    @ViewBuilder
    private func primaryToggleButton(compact: Bool) -> some View {
        if snapshot.isConnected {
            Button(intent: DisconnectConnectionIntent()) {
                if compact {
                    compactButtonLabel("power", title: NativeSurfaceCopy.disconnect)
                } else {
                    widgetButtonLabel(NativeSurfaceCopy.disconnect, systemImage: "power")
                }
            }
            .buttonStyle(.plain)
            .accessibilityLabel(NativeSurfaceCopy.disconnect)
        } else {
            Button(intent: ConnectConnectionIntent()) {
                if compact {
                    compactButtonLabel("power", title: NativeSurfaceCopy.connect)
                } else {
                    widgetButtonLabel(NativeSurfaceCopy.connect, systemImage: "power")
                }
            }
            .buttonStyle(.plain)
            .accessibilityLabel(NativeSurfaceCopy.connect)
        }
    }

    @ViewBuilder
    private func openAppLink() -> some View {
        if let deepLink {
            Link(destination: deepLink) {
                Label(NativeSurfaceCopy.openShort, systemImage: "arrow.up.forward.app")
                    .font(.system(size: 10, weight: .semibold, design: .rounded))
                    .foregroundStyle(WidgetPalette.muted)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 4)
                    .background(Capsule().fill(WidgetPalette.surface))
                    .overlay(Capsule().stroke(WidgetPalette.border, lineWidth: 1))
                    .lineLimit(1)
            }
            .accessibilityLabel(NativeSurfaceCopy.openApp)
        }
    }

    private func widgetButtonLabel(_ title: String, systemImage: String) -> some View {
        Label(title, systemImage: systemImage)
            .font(.system(size: 11, weight: .semibold, design: .rounded))
            .foregroundStyle(Color(red: 0.051, green: 0.086, blue: 0.169))
            .padding(.horizontal, 9)
            .padding(.vertical, 5)
            .background(Capsule().fill(WidgetPalette.accent))
            .lineLimit(1)
    }

    private func compactButtonLabel(_ systemImage: String, title: String? = nil) -> some View {
        HStack(spacing: 3) {
            Image(systemName: systemImage)
                .font(.system(size: 10, weight: .semibold))
            if let title {
                Text(title)
                    .font(.system(size: 10, weight: .semibold, design: .rounded))
                    .lineLimit(1)
                    .minimumScaleFactor(0.75)
            }
        }
        .foregroundStyle(Color(red: 0.051, green: 0.086, blue: 0.169))
        .padding(.horizontal, title == nil ? 7 : 8)
        .padding(.vertical, 5)
        .background(Capsule().fill(WidgetPalette.accent))
    }
}

struct WidgetCornerIcon: View {
    var snapshot: SurfaceSnapshot
    var size: CGFloat

    var body: some View {
        Group {
            switch snapshot.widgetIcon {
            case .appIcon:
                artwork(WidgetArtwork.workspaceImage())
            case .customImage:
                artwork(WidgetArtwork.customImage() ?? WidgetArtwork.workspaceImage())
            case .systemSymbol(let name):
                Image(systemName: name)
                    .resizable()
                    .scaledToFit()
                    .foregroundStyle(WidgetPalette.accent)
                    .padding(size * 0.12)
            }
        }
        .frame(width: size, height: size)
        .accessibilityHidden(true)
    }

    @ViewBuilder
    private func artwork(_ image: NSImage?) -> some View {
        if let image = image {
            Image(nsImage: image)
                .interpolation(.high)
                .resizable()
                .scaledToFit()
                .clipShape(RoundedRectangle(cornerRadius: size * 0.24, style: .continuous))
        } else {
            Image(systemName: "bird.fill")
                .resizable()
                .scaledToFit()
                .foregroundStyle(WidgetPalette.accent)
                .padding(size * 0.12)
        }
    }
}

enum WidgetArtwork {
    private static let maxCustomImageBytes = 4 * 1024 * 1024

    static func workspaceImage() -> NSImage? {
        let bundled = Bundle.main.url(forResource: "workspace-icon", withExtension: "png")
        let direct = Bundle.main.bundleURL
            .appendingPathComponent("Contents/Resources/workspace-icon.png")
        guard let url = bundled ?? (FileManager.default.fileExists(atPath: direct.path) ? direct : nil),
              let image = NSImage(contentsOf: url) else {
            return nil
        }
        return image
    }

    static func customImage() -> NSImage? {
        let url = NativeSurfacePaths.customIconURL
        guard let values = try? url.resourceValues(forKeys: [.isRegularFileKey, .fileSizeKey]),
              values.isRegularFile == true,
              let size = values.fileSize,
              size > 0,
              size <= maxCustomImageBytes,
              let image = NSImage(contentsOf: url) else {
            return nil
        }
        return image
    }
}

struct WidgetPalette {
    static var background: Color {
        Color(red: 0.043, green: 0.067, blue: 0.125)
    }
    static var text: Color {
        Color(red: 0.945, green: 0.957, blue: 0.98)
    }
    static var muted: Color {
        Color(red: 0.675, green: 0.729, blue: 0.816)
    }
    static var accent: Color {
        Color(red: 0.941, green: 0.69, blue: 0.0)
    }
    static var surface: Color {
        Color(red: 0.098, green: 0.137, blue: 0.224)
    }
    static var border: Color {
        Color.white.opacity(0.16)
    }

    static func statusColor(_ state: SurfaceConnectionState, colorScheme: ColorScheme) -> Color {
        let dark = colorScheme == .dark
        switch state {
        case .active:
            return dark ? Color(red: 0.459, green: 0.878, blue: 0.655) : Color(red: 0.024, green: 0.463, blue: 0.278)
        case .starting, .stopping:
            return dark ? Color(red: 1.0, green: 0.784, blue: 0.294) : Color(red: 0.71, green: 0.278, blue: 0.031)
        case .error:
            return dark ? Color(red: 0.992, green: 0.635, blue: 0.608) : Color(red: 0.706, green: 0.137, blue: 0.094)
        case .idle:
            return dark ? Color(red: 0.675, green: 0.729, blue: 0.816) : Color(red: 0.306, green: 0.365, blue: 0.455)
        case .stale, .unavailable:
            return Color(red: 0.675, green: 0.729, blue: 0.816)
        }
    }
}

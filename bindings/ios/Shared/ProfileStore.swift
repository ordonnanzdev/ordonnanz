import Foundation

/// App Group backed profile store shared by the app and the packet-tunnel extension.
final class ProfileStore {
    static let appGroup = "group.dev.ordonnanz.mobile"
    private let defaults: UserDefaults

    init(suiteName: String = ProfileStore.appGroup) {
        self.defaults = UserDefaults(suiteName: suiteName) ?? .standard
    }

    var profileJson: String {
        get { defaults.string(forKey: "ordonnanz.profile_json") ?? DefaultProfile.json }
        set { defaults.set(newValue, forKey: "ordonnanz.profile_json") }
    }

    var profileTag: String {
        get { defaults.string(forKey: "ordonnanz.profile_tag") ?? "proxy" }
        set { defaults.set(newValue, forKey: "ordonnanz.profile_tag") }
    }

    func save(imported: ImportedProfile) {
        profileJson = imported.profileJson
        profileTag = imported.tag
    }

    func importShareLink(_ link: String) throws -> ImportedProfile {
        let imported = try importProfile(shareLink: link.trimmingCharacters(in: .whitespacesAndNewlines))
        save(imported: imported)
        return imported
    }
}
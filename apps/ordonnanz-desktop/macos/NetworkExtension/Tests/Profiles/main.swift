// In-memory preference fixtures only. Do not load, save or remove system preferences.
import Foundation
import NetworkExtension

let host = OrdonnanzTunnelManager()
let home = NETunnelProviderManager()
let work = NETunnelProviderManager()
let foreign = NETunnelProviderManager()
let other = NETunnelProviderProtocol()
other.providerBundleIdentifier = "example.invalid.provider"
other.providerConfiguration = ["profile_name": "work"]
foreign.protocolConfiguration = other
try host.configure(manager: work, ipcSocket: "", profileName: "work", mtu: 1420)
try host.configure(manager: home, ipcSocket: "", profileName: "home", mtu: 1420)
let managers = [foreign, home, work]
let selected = try host.matchingManager(in: managers, profile: "work")
precondition(selected === work)
let missing = try host.matchingManager(in: managers, profile: "missing")
precondition(missing == nil)
do {
    _ = try host.matchingManager(in: [work, work], profile: "work")
    fatalError("ambiguous profile was accepted")
} catch OrdonnanzTunnelError.duplicateProfile {}
let config = (work.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration ?? [:]
precondition(Set(config.keys) == ["schema_version", "profile_name", "mtu"])
precondition(!work.isOnDemandEnabled)
for invalid in [" ", "work\n", "abc://secret", String(repeating: "é", count: 65)] {
    precondition((try? host.normalizedProfile(invalid)) == nil)
}
print("Profile selection and metadata checks passed")
try host.configure(manager: work, ipcSocket: "", profileName: "work", mtu: 1420, wifiOnDemand: true)
let rules = work.onDemandRules ?? []
precondition(work.isOnDemandEnabled && rules.count == 2)
precondition(rules[0] is NEOnDemandRuleConnect && rules[0].interfaceTypeMatch == .wiFi)
precondition(rules[1] is NEOnDemandRuleIgnore)
try host.configure(manager: work, ipcSocket: "", profileName: "work", mtu: 1420)
precondition(work.isOnDemandEnabled)
try host.configure(manager: work, ipcSocket: "", profileName: "work", mtu: 1420, wifiOnDemand: false)
precondition(!work.isOnDemandEnabled && (work.onDemandRules ?? []).isEmpty)
precondition(!host.adoptConnecting(foreign))
do {
    try host.configure(manager: work, ipcSocket: "", profileName: "", mtu: 1420, wifiOnDemand: true)
    fatalError("on-demand requires a named profile")
} catch OrdonnanzTunnelError.invalidProfile {}
do {
    try host.configure(manager: work, ipcSocket: "/tmp/example.sock", profileName: "work", mtu: 1420, wifiOnDemand: true)
    fatalError("on-demand must use the provider service")
} catch OrdonnanzTunnelError.invalidIPCConfiguration {}
print("On-demand policy checks passed")

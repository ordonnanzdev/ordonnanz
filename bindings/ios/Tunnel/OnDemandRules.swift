import Foundation
import NetworkExtension

/// Default on-demand policy: connect on Wi-Fi and cellular, disconnect on configured Wi-Fi.
enum OnDemandRules {
    static func build(disconnectSSIDs: [String] = [], probeURL: String? = nil) -> [NEOnDemandRule] {
        var rules: [NEOnDemandRule] = []
        if !disconnectSSIDs.isEmpty {
            let rule = NEOnDemandRuleDisconnect()
            rule.interfaceTypeMatch = .wiFi
            rule.ssidMatch = disconnectSSIDs
            rules.append(rule)
        }
        if let probeURL = probeURL {
            let rule = NEOnDemandRuleEvaluateConnection()
            if let url = URL(string: probeURL) {
                let probe = NEEvaluateConnectionRule(
                    matchDomains: [url.host ?? "example.com"],
                    andAction: .connectIfNeeded
                )
                rule.connectionRules = [probe]
            }
            rules.append(rule)
        }
        let connect = NEOnDemandRuleConnect()
        connect.interfaceTypeMatch = .any
        rules.append(connect)
        return rules
    }
}
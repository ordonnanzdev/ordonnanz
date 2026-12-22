// Exercise in-memory provider settings without activating a VPN.
import Foundation
import NetworkExtension

for address in ["192.0.2.1", "2001:db8::1"] {
    let settings = PacketTunnelProvider.networkSettings(serverIP: address, mtu: 1400)
    precondition(settings.mtu == 1400)
    precondition(settings.dnsSettings?.servers == ["10.0.0.1"])
    precondition(settings.dnsSettings?.matchDomains == [""])
    precondition(settings.dnsSettings?.matchDomainsNoSearch == true)
    precondition(settings.ipv4Settings?.includedRoutes?.first?.destinationAddress == "0.0.0.0")
    precondition(settings.ipv6Settings?.includedRoutes?.first?.destinationAddress == "::")
    let excluded = (settings.ipv4Settings?.excludedRoutes ?? []).map(\.destinationAddress)
        + (settings.ipv6Settings?.excludedRoutes ?? []).map(\.destinationAddress)
    precondition(excluded == [address])
}
print("Native DNS and route settings checks passed")

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

function Get-ProbeOutput([scriptblock] $Query) {
    try {
        $json = & $Query | ConvertTo-Json -Compress
        if ($null -eq $json) { return '[]' }
        return $json
    } catch {
        return $null
    }
}

@{
    hostname = $env:COMPUTERNAME
    adapters = Get-ProbeOutput {
        Get-NetAdapter | Select-Object Name, InterfaceDescription, Status, MacAddress, MtuSize
    }
    addresses = Get-ProbeOutput {
        Get-NetIPAddress | Select-Object InterfaceAlias, AddressFamily, IPAddress, PrefixLength
    }
    routes = Get-ProbeOutput {
        Get-NetRoute | Select-Object AddressFamily, DestinationPrefix, NextHop, InterfaceAlias, RouteMetric
    }
    dns = Get-ProbeOutput {
        Get-DnsClientServerAddress | Where-Object { $_.ServerAddresses.Count -gt 0 } |
            Select-Object InterfaceAlias, ServerAddresses
    }
    proxy = Get-ProbeOutput {
        Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' |
            Select-Object ProxyEnable, ProxyServer, AutoConfigURL, ProxyOverride
    }
    processes = Get-ProbeOutput {
        Get-CimInstance Win32_Process | Select-Object ProcessId, ParentProcessId, Name, ExecutablePath
    }
    listeners = Get-ProbeOutput {
        Get-NetTCPConnection -State Listen | Select-Object LocalPort, OwningProcess
    }
    services = Get-ProbeOutput {
        Get-Service | Select-Object Name
    }
} | ConvertTo-Json -Compress

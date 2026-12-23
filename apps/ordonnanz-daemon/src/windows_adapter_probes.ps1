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
    adapters = Get-ProbeOutput {
        Get-NetAdapter | Select-Object Name, InterfaceDescription, Status, MacAddress, MtuSize
    }
    routes = Get-ProbeOutput {
        Get-NetRoute | Select-Object AddressFamily, DestinationPrefix, NextHop, InterfaceAlias, RouteMetric
    }
    proxy = Get-ProbeOutput {
        Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' |
            Select-Object ProxyEnable, ProxyServer, AutoConfigURL, ProxyOverride
    }
} | ConvertTo-Json -Compress

param(
    [Parameter(Mandatory = $true)]
    [string]$InstallDir,
    [Parameter(Mandatory = $true)]
    [ValidateSet('add', 'remove')]
    [string]$Action
)

$ErrorActionPreference = 'Stop'

$keyPath = 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment'
$fullPath = [System.IO.Path]::GetFullPath($InstallDir).TrimEnd('\')
$key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($keyPath, $true)
if ($null -eq $key) {
    throw 'cannot open the machine environment registry key'
}

try {
    $raw = [string]$key.GetValue('Path', '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
    $entries = New-Object System.Collections.Generic.List[string]
    foreach ($part in ($raw -split ';')) {
        $trimmed = $part.Trim()
        if ($trimmed.Length -gt 0) {
            [void]$entries.Add($trimmed)
        }
    }

    $matches = {
        param([string]$entry)
        [string]::Equals($entry.TrimEnd('\'), $fullPath, [System.StringComparison]::OrdinalIgnoreCase)
    }

    if ($Action -eq 'add') {
        $present = $false
        foreach ($entry in $entries) {
            if (& $matches $entry) {
                $present = $true
                break
            }
        }
        if (-not $present) {
            [void]$entries.Add($fullPath)
        }
    }
    else {
        $kept = New-Object System.Collections.Generic.List[string]
        foreach ($entry in $entries) {
            if (-not (& $matches $entry)) {
                [void]$kept.Add($entry)
            }
        }
        $entries = $kept
    }

    $updated = [string]::Join(';', $entries)
    if ($updated -ne $raw) {
        $key.SetValue('Path', $updated, [Microsoft.Win32.RegistryValueKind]::ExpandString)
    }
}
finally {
    $key.Close()
}

try {
    $signature = @'
using System;
using System.Runtime.InteropServices;
public static class OrdonnanzEnvironmentBroadcast {
    [DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Auto)]
    public static extern IntPtr SendMessageTimeout(
        IntPtr hWnd,
        uint Msg,
        UIntPtr wParam,
        string lParam,
        uint fuFlags,
        uint uTimeout,
        out UIntPtr lpdwResult);
}
'@
    if (-not ('OrdonnanzEnvironmentBroadcast' -as [type])) {
        Add-Type -TypeDefinition $signature -ErrorAction Stop
    }
    $result = [UIntPtr]::Zero
    [void][OrdonnanzEnvironmentBroadcast]::SendMessageTimeout(
        [IntPtr]0xffff,
        0x1a,
        [UIntPtr]::Zero,
        'Environment',
        0x0002,
        5000,
        [ref]$result)
}
catch {
    # The registry write is authoritative; a failed broadcast only delays visibility.
}

exit 0

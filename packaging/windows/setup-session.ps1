# Interactive setup only. The silent updater manages its own transaction.
param(
    [Parameter(Mandatory)][ValidateSet('Inspect','Upgrade','Publish','Prune','Reopen')][string]$Action,
    [Parameter(Mandatory)][string]$InstallDir,
    [Parameter(Mandatory)][string]$Owner,
    [string]$Stage, [string]$Version
)
$ErrorActionPreference = 'Stop'
$session = (Get-Process -Id $PID).SessionId
$cli = Join-Path $InstallDir 'ordonnanz.exe'
$desktop = Join-Path $InstallDir 'ordonnanz-desktop.exe'

function Get-SetupProcesses {
    $items = Get-CimInstance Win32_Process -Filter "Name='ordonnanzd.exe' OR Name='ordonnanz-desktop.exe' OR Name LIKE 'ordonnanz-session-%.exe'"
    foreach ($item in $items) {
        if ($item.Name -like 'ordonnanz-session-*' -and $item.Name -notmatch '^ordonnanz-session-[a-f0-9]{64}\.exe$') { continue }
        # Flow workers share the daemon image but never own the control endpoint.
        if ($item.Name -eq 'ordonnanzd.exe' -and $item.CommandLine -match '\supdate-worker(?:\s|$)') { continue }
        if (!$item.ExecutablePath) { throw 'Cannot identify process' }
        # Explorer can expand a short path when it restarts the same image.
        $expected = Join-Path $InstallDir $item.Name
        if ($item.ExecutablePath -ne $expected) {
            if (!(Test-Path -LiteralPath $expected) -or
                (Get-Item -LiteralPath $item.ExecutablePath).FullName -ne
                (Get-Item -LiteralPath $expected).FullName) { continue }
        }
        if ($item.SessionId -ne $session -or
            (Invoke-CimMethod -InputObject $item -MethodName GetOwnerSid).Sid -ne $Owner -or
            [Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ne $Owner) {
            throw 'Different desktop owner'
        }
        $proc = Get-Process -Id $item.ProcessId
        # Pin the handle before checking the image again, including on PID reuse.
        $null = $proc.Handle
        if ($proc.Path -ne $item.ExecutablePath -or $proc.SessionId -ne $session) {
            throw 'Process changed'
        }
        $proc
    }
}

function Read-SetupStatus {
    $json = & $cli status --json 2>$null
    if ($LASTEXITCODE -ne 0) { throw 'Cannot query the core' }
    return ($json | ConvertFrom-Json)
}

function Get-SetupState {
    $status = Read-SetupStatus
    if ($status.state -in @('starting', 'error')) { return $status.state }
    if ($status.state -eq 'active') { return 'active' }
    if ($status.state -eq 'idle' -and !$status.reconnect_pending -and !$status.profile_switch_guard) {
        return 'idle'
    }
    throw 'Connection is changing'
}

function Close-IdleSession {
    $items = @(Get-SetupProcesses)
    if (!$items.Count) { return 0 }
    $core = @($items | Where-Object ProcessName -Match '^(ordonnanzd|ordonnanz-session-[a-f0-9]{64})$')
    $ui = @($items | Where-Object ProcessName -eq 'ordonnanz-desktop')
    if ($core.Count -gt 1 -or $ui.Count -gt 1) { throw 'Ambiguous session' }
    if ($core.Count) {
        $state = Get-SetupState
        if ($state -eq 'active') { return 11 }
        if ($state -in @('starting', 'error')) { return 13 }
        if ($state -ne 'idle') { throw 'Core busy' }
    }
    if ($ui.Count) {
        $null = $ui[0].CloseMainWindow()
        if (!$ui[0].WaitForExit(3000)) {
            # Closing the window can minimize to the tray. Check again before exiting it.
            $now = @(Get-SetupProcesses | Where-Object ProcessName -Match '^(ordonnanzd|ordonnanz-session-[a-f0-9]{64})$')
            if ($now.Count -and (Get-SetupState) -ne 'idle') { throw 'Connection changed' }
            $ui[0].Kill()
            if (!$ui[0].WaitForExit(5000)) { throw 'Desktop busy' }
        }
    }
    if ($core.Count -and !$core[0].WaitForExit(1500)) {
        if ((Get-SetupState) -ne 'idle') { throw 'Core busy' }
        $core[0].Kill()
        if (!$core[0].WaitForExit(5000)) { throw 'Core busy' }
    }
    if (@(Get-SetupProcesses).Count) { throw 'Desktop restarted' }
    return 10
}

function Update-ActiveSession {
    $core = @(Get-SetupProcesses | Where-Object ProcessName -Match '^(ordonnanzd|ordonnanz-session-[a-f0-9]{64})$')
    if ($core.Count -ne 1 -or (Get-SetupState) -ne 'active') { throw 'Session changed' }
    $help = & $cli --help
    if ($LASTEXITCODE -ne 0) { throw 'Cannot check updater support' }
    $live = [bool]($help -match '^\s+live-update\s')
    $id = [guid]::NewGuid().ToString('N')
    try {
        if ($live) {
            & $cli live-update $id prepare | Out-Null
            if ($LASTEXITCODE -ne 0) { throw 'Handoff rejected' }
        }
        # A legacy core stays mapped until it exits. Never kill its stdin owner.
        & (Join-Path $PSScriptRoot 'live-swap.ps1') -Stage $Stage -InstallDir $InstallDir
        if ($live) {
            & $cli live-update $id $Version | Out-Null
            if ($LASTEXITCODE -ne 0) { throw 'Promotion rejected' }
        }
    } catch {
        if ($live) { & $cli live-update $id abort | Out-Null }
        throw
    }
    if (!$live) { return 12 }
    return 0
}

function Swap-SetupFiles {
    & (Join-Path $PSScriptRoot 'live-swap.ps1') -Stage $Stage -InstallDir $InstallDir
}

function Stop-SetupConnection {
    $result = & $cli down --json 2>$null
    if ($LASTEXITCODE -ne 0 -or ($result | ConvertFrom-Json).state -ne 'idle') {
        throw 'Connection cleanup was not confirmed'
    }
}

function Restore-SetupConnection([string]$profile) {
    Open-SetupDesktop
    $status = $null
    for ($i = 0; $i -lt 30; $i++) {
        try { $status = Read-SetupStatus; break } catch { Start-Sleep -Milliseconds 400 }
    }
    if ($status.state -in @('starting', 'active') -and $status.profile -ceq $profile) {
        return
    }
    if ($status.state -ne 'idle' -or $status.reconnect_pending -or $status.profile_switch_guard) {
        throw 'Connection changed before reconnect'
    }
    $result = & $cli up --detach --json -- $profile 2>$null
    if ($LASTEXITCODE -ne 0 -or ($result | ConvertFrom-Json).state -notin @('active', 'starting')) {
        throw 'Profile could not reconnect'
    }
}

function Update-SetupSession {
    # Staging takes time. Recheck before cancelling a connection attempt.
    $status = Read-SetupStatus
    for ($i = 0; $i -lt 4 -and $status.state -eq 'starting'; $i++) {
        Start-Sleep -Seconds 1
        $status = Read-SetupStatus
    }
    if ($status.state -eq 'active') { return (Update-ActiveSession) }
    if ($status.state -eq 'idle') {
        if ((Close-IdleSession) -notin @(0, 10)) { throw 'Session changed before update' }
        try { Swap-SetupFiles } catch {
            try { Open-SetupDesktop } catch { }
            throw
        }
        try { Open-SetupDesktop } catch { return 16 }
        return 14
    }
    if ($status.state -notin @('starting', 'error')) {
        throw 'Connection changed before update'
    }
    # The control endpoint returns a profile ID. Reject line breaks and quotes
    # before passing the ID through Windows PowerShell's native argument parser.
    $profile = $status.profile
    if ($null -ne $profile -and ($profile -isnot [string] -or
        [string]::IsNullOrWhiteSpace($profile) -or $profile -match '["\x00-\x1f]')) {
        throw 'Invalid reconnect profile'
    }
    if ($status.state -eq 'starting' -and $null -eq $profile) {
        throw 'Missing reconnect profile'
    }
    $core = @(Get-SetupProcesses | Where-Object ProcessName -Match '^(ordonnanzd|ordonnanz-session-[a-f0-9]{64})$')
    if ($core.Count -ne 1 -or (Get-Service -Name ordonnanz-helper).Status -ne 'Running') {
        throw 'Session or helper unavailable'
    }
    $current = Read-SetupStatus
    if ($current.state -eq 'active') { return (Update-ActiveSession) }
    if ($current.profile -cne $profile -or $current.since -ne $status.since -or
        $current.state -notin @('starting', 'error')) {
        throw 'Connection changed before restart'
    }
    Stop-SetupConnection
    try {
        if ((Close-IdleSession) -notin @(0, 10)) { throw 'Session changed during restart' }
        Swap-SetupFiles
    } catch {
        try {
            if ($profile) { Restore-SetupConnection $profile } else { Open-SetupDesktop }
        } catch { }
        throw
    }
    try {
        if ($profile) {
            Restore-SetupConnection $profile
            return 15
        }
        Open-SetupDesktop
    } catch { return 16 }
    return 14
}

# Keep the TUN owner on a separate immutable image. The desktop checks its bytes
# against ordonnanzd.exe before use. Never overwrite an image serving a live tunnel.
function Publish-SessionHost {
    $source = Join-Path $InstallDir 'ordonnanzd.exe'
    if ($Stage) {
        if ([IO.Path]::GetDirectoryName($Stage) -ne $InstallDir -or
            ((Get-Item -LiteralPath $Stage).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'Invalid stage'
        }
        $source = Join-Path $Stage 'ordonnanzd.exe'
    }
    $digest = (Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash.ToLowerInvariant()
    $hostPath = Join-Path $InstallDir ("ordonnanz-session-" + $digest + ".exe")
    if (![IO.File]::Exists($hostPath)) { [IO.File]::Copy($source, $hostPath) }
    if (((Get-Item -LiteralPath $hostPath).Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        (Get-FileHash -LiteralPath $hostPath -Algorithm SHA256).Hash -ne $digest) {
        throw 'Session image mismatch'
    }
}

# Only after a successful install. A session from any user may still own the TUN.
function Remove-UnusedSessionHosts {
    $core = Join-Path $InstallDir 'ordonnanzd.exe'
    $digest = (Get-FileHash -LiteralPath $core -Algorithm SHA256 -ErrorAction Stop).Hash
    $current = "ordonnanz-session-$($digest.ToLowerInvariant()).exe"
    $currentFile = Get-Item -LiteralPath (Join-Path $InstallDir $current) -ErrorAction Stop
    if (($currentFile.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        (Get-FileHash -LiteralPath $currentFile.FullName -Algorithm SHA256 -ErrorAction Stop).Hash -ne $digest) {
        throw 'Session image mismatch'
    }
    $running = @(Get-CimInstance Win32_Process -Filter "Name LIKE 'ordonnanz-session-%.exe'" -ErrorAction Stop |
        ForEach-Object { $_.Name })
    foreach ($file in Get-ChildItem -LiteralPath $InstallDir -File -Filter 'ordonnanz-session-*.exe') {
        if ($file.Name -eq $current -or $running -contains $file.Name -or
            ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
            $file.Name -cnotmatch '^ordonnanz-session-([a-f0-9]{64})\.exe$') { continue }
        $expected = $Matches[1]
        if ((Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256 -ErrorAction Stop).Hash -eq $expected) {
            # A newly locked file stays in place until the next successful upgrade.
            [IO.File]::Delete($file.FullName)
        }
    }
}

function Open-SetupDesktop {
    if (@(Get-SetupProcesses | Where-Object ProcessName -eq 'ordonnanz-desktop').Count) { return }
    $shell = @(Get-CimInstance Win32_Process -Filter "Name='explorer.exe'" |
        Where-Object { $_.SessionId -eq $session -and $_.ExecutablePath -eq "$env:WINDIR\explorer.exe" })
    if (!$shell.Count -or (Invoke-CimMethod -InputObject $shell[0] -MethodName GetOwnerSid).Sid -ne $Owner) {
        throw 'No matching desktop shell'
    }
    # Delegate launch to the signed-in desktop shell, outside the elevated installer.
    Start-Process -FilePath "$env:WINDIR\explorer.exe" -ArgumentList ('"' + $desktop + '"')
    for ($i = 0; $i -lt 30; $i++) {
        Start-Sleep -Milliseconds 400
        if (@(Get-SetupProcesses | Where-Object ProcessName -eq 'ordonnanz-desktop').Count) { return }
    }
    throw 'Desktop did not reopen'
}

if ($MyInvocation.InvocationName -eq ".") { return }

try {
    if ((Get-Item -LiteralPath $InstallDir).Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw 'Unexpected installation link'
    }
    switch ($Action) {
        Inspect { exit (Close-IdleSession) }
        Upgrade { exit (Update-SetupSession) }
        Publish { Publish-SessionHost }
        Prune { Remove-UnusedSessionHosts }
        Reopen { Open-SetupDesktop }
    }
} catch { exit 1 }
exit 0

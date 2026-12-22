# Synthetic processes only. No desktop, service or network state is changed.
$ErrorActionPreference = 'Stop'
$installer = Get-Content -Raw (Join-Path $PSScriptRoot 'installer.nsi')
foreach ($action in 'Publish', 'Upgrade', 'Prune') {
    if ($installer -notmatch "(?m)^\s*!insertmacro\s+SetupSession\s+$action\s*$") {
        throw "Missing automatic setup action $action"
    }
}
if ($installer -match 'MB_YESNO|SetupSession\s+Replace\b') {
    throw 'Setup must preserve active sessions without prompting for a restart'
}
. (Join-Path $PSScriptRoot 'setup-session.ps1') -Action Inspect -InstallDir $PSScriptRoot -Owner 'test'
function Get-SetupProcesses { $script:items | Where-Object { !$_.Closed } }
$actualGetSetupState = ${function:Get-SetupState}
function Get-SetupState {
    if (!$script:states.Count) { throw 'No state' }
    $script:states.Dequeue()
}
function New-TestProcess($name) {
    $p = [pscustomobject]@{ ProcessName=$name; Closed=$false }
    $p | Add-Member ScriptMethod CloseMainWindow { return $false }
    $p | Add-Member ScriptMethod WaitForExit { return $this.Closed }
    $p | Add-Member ScriptMethod Kill { $this.Closed=$true }
    return $p
}
$items = @()
if ((Close-IdleSession) -ne 0) { throw 'Fresh install' }
$items = @((New-TestProcess 'ordonnanzd'), (New-TestProcess 'ordonnanz-desktop'))
$states = [Collections.Queue]::new()
$states.Enqueue('active')
if ((Close-IdleSession) -ne 11 -or $items[0].Closed -or $items[1].Closed) { throw 'Active session' }
$states.Enqueue('idle')
$states.Enqueue('active')
$refused = $false
try { Close-IdleSession } catch { $refused = $true }
if (!$refused -or $items[0].Closed -or $items[1].Closed) { throw 'State changed' }
1..3 | ForEach-Object { $states.Enqueue('idle') }
if ((Close-IdleSession) -ne 10 -or !$items[0].Closed -or !$items[1].Closed) { throw 'Idle restart' }
$items = @((New-TestProcess 'ordonnanzd'))
$states.Enqueue('active')
if ((Close-IdleSession) -ne 11 -or $items[0].Closed) { throw 'Background tunnel' }
Write-Output 'Setup session checks passed'

$items = @((New-TestProcess ('ordonnanz-session-' + ('a' * 64))))
$states.Enqueue('active')
if ((Close-IdleSession) -ne 11 -or $items[0].Closed) { throw 'Session owner interrupted' }
$states.Enqueue('starting')
if ((Close-IdleSession) -ne 13 -or $items[0].Closed) { throw 'Startup interrupted' }

$InstallDir = Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString())
$Stage = Join-Path $InstallDir 'stage'
try {
    [IO.Directory]::CreateDirectory($Stage) | Out-Null
    $binary = Join-Path $InstallDir 'ordonnanzd.exe'
    [IO.File]::WriteAllText($binary, 'first')
    $Stage = ''
    Publish-SessionHost
    $first = Get-ChildItem $InstallDir -Filter 'ordonnanz-session-*.exe'
    $Stage = Join-Path $InstallDir 'stage'
    [IO.File]::WriteAllText((Join-Path $Stage 'ordonnanzd.exe'), 'second')
    Publish-SessionHost
    Publish-SessionHost
    if (@(Get-ChildItem $InstallDir -Filter 'ordonnanz-session-*.exe').Count -ne 2 -or
        [IO.File]::ReadAllText($first.FullName) -ne 'first') { throw 'Session image replaced' }
    $Stage = ''
    [IO.File]::WriteAllText($first.FullName, 'bad')
    $refused = $false
    try { Publish-SessionHost } catch { $refused = $true }
    if (!$refused) { throw 'Damaged session image accepted' }
    function Get-CimInstance { $script:runningImages }
    $script:runningImages = @()
    [IO.File]::WriteAllText($binary, 'second')
    Remove-UnusedSessionHosts
    if (![IO.File]::Exists($first.FullName)) { throw 'Unverified file deleted' }
    [IO.File]::WriteAllText($first.FullName, 'first')
    $script:runningImages = @($first)
    Remove-UnusedSessionHosts
    if (![IO.File]::Exists($first.FullName)) { throw 'Active session removed' }
    $script:runningImages = @()
    $other = Join-Path $InstallDir 'ordonnanz-session-other.exe'
    [IO.File]::WriteAllText($other, 'first')
    Remove-UnusedSessionHosts
    Remove-UnusedSessionHosts
    if ([IO.File]::Exists($first.FullName) -or ![IO.File]::Exists($other) -or
        [IO.File]::ReadAllText($binary) -ne 'second') { throw 'Incorrect session cleanup' }
    Remove-Item Function:Get-CimInstance
} finally {
    Remove-Item -LiteralPath $InstallDir -Recurse -Force
}
Write-Output 'Automatic session hosting checks passed'


# Simulate a connection that finishes while setup is staging, and one that
# still needs to reconnect after the replacement. No real CLI is invoked.
function Start-Sleep {}
function Test-StartingStatus {
    [pscustomobject]@{ state='starting'; profile='work profile'; since=123 }
}
function Read-SetupStatus {
    if (!$script:statuses.Count) { throw 'No status fixture' }
    $script:statuses.Dequeue()
}
function Get-Service { @{ Status='Running' } }
function Stop-SetupConnection {
    $script:steps.Add('down')
    if ($script:failCleanup) { throw 'Synthetic cleanup failure' }
}
function Open-SetupDesktop { $script:steps.Add('open') }
function Close-IdleSession { $script:steps.Add('close'); return 10 }
function Swap-SetupFiles {
    $script:steps.Add('swap')
    if ($script:failSwap) { throw 'Synthetic swap failure' }
}
function Restore-SetupConnection([string]$profile) {
    $script:steps.Add("up:$profile")
    if ($script:failRestore) { throw 'Synthetic reconnect failure' }
}
function Update-ActiveSession { $script:steps.Add('live'); return 0 }
function Initialize-RecoveryTest {
    $script:statuses = [Collections.Queue]::new()
    $script:steps = [Collections.Generic.List[string]]::new()
    $script:failSwap = $false
    $script:failCleanup = $false
    $script:failRestore = $false
    $script:items = @((New-TestProcess 'ordonnanzd'))
}
Initialize-RecoveryTest
$statuses.Enqueue((Test-StartingStatus))
$statuses.Enqueue(@{state='active'; profile='work profile'})
if ((Update-SetupSession) -ne 0 -or ($steps -join ',') -ne 'live') { throw 'Ready tunnel was interrupted' }

Initialize-RecoveryTest
1..5 | ForEach-Object { $statuses.Enqueue((Test-StartingStatus)) }
$statuses.Enqueue(@{state='active'; profile='work profile'})
if ((Update-SetupSession) -ne 0 -or ($steps -join ',') -ne 'live') { throw 'Final preflight interrupted a ready tunnel' }

Initialize-RecoveryTest
1..6 | ForEach-Object { $statuses.Enqueue((Test-StartingStatus)) }
if ((Update-SetupSession) -ne 15 -or ($steps -join ',') -ne 'down,close,swap,up:work profile') {
    throw 'Setup did not resume the same profile after updating'
}

Initialize-RecoveryTest
1..5 | ForEach-Object { $statuses.Enqueue((Test-StartingStatus)) }
$statuses.Enqueue(@{state='starting'; profile='other'; since=124})
$refused = $false
try { Update-SetupSession } catch { $refused = $true }
if (!$refused -or $steps.Count) { throw 'Changed profile was interrupted' }

Initialize-RecoveryTest
1..6 | ForEach-Object { $statuses.Enqueue((Test-StartingStatus)) }
$failSwap = $true
$refused = $false
try { Update-SetupSession } catch { $refused = $true }
if (!$refused -or ($steps -join ',') -ne 'down,close,swap,up:work profile') {
    throw 'Setup did not attempt recovery after the swap failed'
}

Initialize-RecoveryTest
1..6 | ForEach-Object { $statuses.Enqueue((Test-StartingStatus)) }
$failRestore = $true
if ((Update-SetupSession) -ne 16 -or ($steps -join ',') -ne 'down,close,swap,up:work profile') {
    throw 'Setup did not distinguish an installed update from a failed reconnect'
}
Write-Output 'Connecting session recovery checks passed'

Initialize-RecoveryTest
$failedStatus = @{state='error'; profile='work profile'; since=125; reconnect_pending=$false}
$statuses.Enqueue($failedStatus)
if ((& $actualGetSetupState) -ne 'error') { throw 'Setup refused a failed VPN status' }
1..2 | ForEach-Object { $statuses.Enqueue($failedStatus) }
if ((Update-SetupSession) -ne 15 -or ($steps -join ',') -ne 'down,close,swap,up:work profile') {
    throw 'Setup did not repair a failed session and retry its profile'
}

Initialize-RecoveryTest
1..2 | ForEach-Object { $statuses.Enqueue(@{state='error'; since=125}) }
if ((Update-SetupSession) -ne 14 -or ($steps -join ',') -ne 'down,close,swap,open') {
    throw 'Setup did not repair a failed session without a profile'
}

Initialize-RecoveryTest
1..2 | ForEach-Object { $statuses.Enqueue($failedStatus) }
$failCleanup = $true
$refused = $false
try { Update-SetupSession } catch { $refused = $true }
if (!$refused -or ($steps -join ',') -ne 'down') { throw 'Setup replaced files before confirmed cleanup' }
Write-Output 'Failed session repair checks passed'

# Exercise the exact installer script with synthetic files and no service changes.
$ErrorActionPreference = 'Stop'
function Get-Service { param($Name) if ($Name -ne 'ordonnanz-helper') { throw 'Unexpected service' }
    return @{ Status = 'Running' }
}
$root = Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString())
$stage = Join-Path $root 'stage'
$swap = Join-Path $PSScriptRoot 'live-swap.ps1'
$files = @('ordonnanz-helper.exe','wintun.dll','ordonnanz-server.exe','ordonnanz-mcp.exe',
           'configure-path.ps1','LICENSE.txt','wintun-LICENSE.txt','ordonnanz.exe',
           'ordonnanz-desktop.exe','ordonnanzd.exe')
try {
    [IO.Directory]::CreateDirectory($stage) | Out-Null
    foreach ($name in $files) {
        [IO.File]::WriteAllText((Join-Path $root $name), 'old')
        [IO.File]::WriteAllText((Join-Path $stage $name), 'new')
    }
    $daemon = Join-Path $root 'ordonnanzd.exe'
    $lock = [IO.File]::Open($daemon, 'Open', 'Read', 'Read')
    $refused = $false
    try { & $swap -Stage $stage -InstallDir $root }
    catch { $refused = $true }
    finally { $lock.Dispose() }
    if (!$refused) { throw 'Locked image was replaced' }
    foreach ($name in $files) {
        if ([IO.File]::ReadAllText((Join-Path $root $name)) -ne 'old') { throw 'Rollback failed' }
    }
    $reader = [IO.File]::Open($daemon, 'Open', 'Read', 'Read, Delete')
    try {
        & $swap -Stage $stage -InstallDir $root
        if ($reader.ReadByte() -ne 111) { throw 'Previous reader lost its image' }
        foreach ($name in $files) {
            if ([IO.File]::ReadAllText((Join-Path $root $name)) -ne 'new') { throw 'Replacement failed' }
        }
    } finally { $reader.Dispose() }
    Write-Output 'Live swap and rollback passed'
} finally {
    if (Test-Path -LiteralPath $root) { Remove-Item -Recurse -Force -LiteralPath $root }
}

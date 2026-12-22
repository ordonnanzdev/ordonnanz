# The elevated installer supplies a private sibling directory in Program Files.
param([Parameter(Mandatory)][string]$Stage, [Parameter(Mandatory)][string]$InstallDir)
$ErrorActionPreference = 'Stop'
if ([IO.Path]::GetDirectoryName($Stage) -ne $InstallDir) { throw 'Invalid stage' }
foreach ($directory in @($Stage, $InstallDir)) {
    if ((Get-Item -LiteralPath $directory).Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw 'Unexpected installation link'
    }
}
$service = Get-Service -Name ordonnanz-helper
if ($service.Status -ne 'Running') { throw 'Helper unavailable' }
$files = @('ordonnanz-helper.exe','wintun.dll','ordonnanz-server.exe','ordonnanz-mcp.exe',
           'configure-path.ps1','LICENSE.txt','wintun-LICENSE.txt','ordonnanz.exe',
           'ordonnanz-desktop.exe','ordonnanzd.exe')
$changed = [Collections.Generic.Stack[string]]::new()
try {
    foreach ($name in $files) {
        $current = Join-Path $InstallDir $name
        $next = Join-Path $Stage $name
        $previous = Join-Path $Stage ($name + '.old')
        if ((Get-FileHash -LiteralPath $current).Hash -eq (Get-FileHash -LiteralPath $next).Hash) { continue }
        [IO.File]::Move($current, $previous)
        $changed.Push($name)
        [IO.File]::Move($next, $current)
    }
} catch {
    while ($changed.Count) {
        $name = $changed.Pop()
        $current = Join-Path $InstallDir $name
        if ([IO.File]::Exists($current)) { [IO.File]::Move($current, (Join-Path $Stage $name)) }
        [IO.File]::Move((Join-Path $Stage ($name + '.old')), $current)
    }
    throw
}

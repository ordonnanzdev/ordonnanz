# The parent supplies only private staging paths and the verified digest via the environment.
$ErrorActionPreference = 'Stop'
$package = $env:ORDONNANZ_STAGED_PACKAGE
$desktop = $env:ORDONNANZ_RELAUNCH
$parent = Get-Process -Id ([int]$env:ORDONNANZ_PARENT) -ErrorAction SilentlyContinue
if ($parent -and !$parent.WaitForExit(60000)) { exit 1 }
try {
    $stream = [IO.File]::Open($package, 'Open', 'Read', 'Read')
    try {
        if ((Get-FileHash -InputStream $stream -Algorithm SHA256).Hash -ne $env:ORDONNANZ_DIGEST) { throw 'Invalid package' }
        if ((Get-AuthenticodeSignature -LiteralPath $package).Status -ne 'Valid') { throw 'Invalid signature' }
        if ([IO.Path]::GetExtension($package) -eq '.msi') {
            $process = Start-Process -FilePath ([Environment]::SystemDirectory + '\msiexec.exe') -ArgumentList @('/i', ('"' + $package + '"'), '/norestart') -Verb RunAs -Wait -PassThru
        } else {
            $process = Start-Process -FilePath $package -Verb RunAs -Wait -PassThru
        }
        if ($process.ExitCode -ne 0) { throw 'Installation failed' }
    } finally { $stream.Dispose() }
} finally {
    Remove-Item -LiteralPath $package -Force -ErrorAction SilentlyContinue
    [IO.Directory]::Delete([IO.Path]::GetDirectoryName($package), $false)
    Start-Process -FilePath $desktop
}

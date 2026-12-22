<#
.SYNOPSIS
Windows host build and control-plane verification script (WIN-02 baseline).

.DESCRIPTION
Runs directly on a Windows 10 1809+ or Windows 11 test laptop/VM. It verifies the
runtime compatibility gate, checks or optionally installs Rust/MSVC prerequisites,
builds the release CLI/daemon/MCP binaries, runs the cross-platform control-plane
tests (including Windows named-pipe transport tests), starts a real `ordonnanzd`
daemon on a unique named pipe, drives it through `ordonnanz.exe`, and writes a
redacted evidence summary under `target\windows-test\evidence.txt`.

This script does not require any VPN profile, credential or administrator access
(admin is needed only if you ask `-InstallDeps` to install Rust or Visual Studio
Build Tools). It does not test TUN/native VPN/widgets yet: WIN-03 onward is not
implemented.

.PARAMETER SkipDeps
Do not install missing Rust/MSVC prerequisites; fail with instructions instead.

.PARAMETER InstallDeps
Install Rustup and, when missing, Visual Studio 2022 Build Tools with the C++
workload through winget. May show a UAC prompt and take several minutes.

.PARAMETER Desktop
Accepted for parity with the Ubuntu script. The Windows desktop bundle is not
implemented yet (WIN-10..WIN-13), so the desktop build is reported as skipped.

.PARAMETER Prebuilt
Run the control-plane test without Rust/MSVC prerequisites using prebuilt
64-bit Windows executables from `prebuilt\windows\<arch>\` matching the host
architecture (`x64` or `arm64`), or from -BinariesDir. Rust unit/CLI cargo
tests are skipped in this mode; binary version, MCP evaluation and the real
named-pipe daemon/CLI lifecycle are exercised.

.PARAMETER BinariesDir
Directory containing prebuilt `ordonnanz.exe`, `ordonnanzd.exe` and
`ordonnanz-mcp.exe` when -Prebuilt is used. Defaults to
`<root>\prebuilt\windows\<arch>` for the host architecture.

.PARAMETER KeepTemp
Keep the temporary profiles/state directory created for the daemon round-trip.

.PARAMETER Help
Show this help text.

.EXAMPLE
powershell -NoProfile -ExecutionPolicy Bypass -File tests\e2e\windows-vm.ps1
#>
[CmdletBinding()]
param(
    [switch]$SkipDeps,
    [switch]$InstallDeps,
    [switch]$Desktop,
    [switch]$Prebuilt,
    [string]$BinariesDir = '',
    [switch]$KeepTemp,
    [switch]$Help
)

$ErrorActionPreference = 'Stop'

if ($Help) {
    Get-Help -Full $PSCommandPath
    exit 0
}

$script:Root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
Set-Location $script:Root
$script:WorkDir = Join-Path $script:Root 'target\windows-test'
New-Item -ItemType Directory -Force -Path $script:WorkDir | Out-Null
$script:LogPath = Join-Path $script:WorkDir 'run.log'
$script:EvidencePath = Join-Path $script:WorkDir 'evidence.txt'
if (Test-Path $script:LogPath) { Remove-Item -Force $script:LogPath }
if (Test-Path $script:EvidencePath) { Remove-Item -Force $script:EvidencePath }

$script:Results = New-Object System.Collections.Generic.List[string]
$script:Failure = $null
$script:Context = @{}

function Write-Info {
    param([string]$Message)
    Write-Host ("windows-test: " + $Message)
}

function Redact-LocalPath {
    param([string]$Text)
    if ($null -eq $Text) { return '' }
    $value = [string]$Text
    foreach ($key in @('USERPROFILE', 'LOCALAPPDATA', 'APPDATA', 'TEMP', 'TMP')) {
        $raw = [Environment]::GetEnvironmentVariable($key)
        if (-not [string]::IsNullOrEmpty($raw)) {
            $value = $value.Replace($raw, ('<' + $key + '>'))
        }
    }
    return $value
}

function Write-Evidence {
    param([string]$Line)
    $clean = Redact-LocalPath $Line
    $script:Results.Add($clean)
    Write-Info $clean
}

function Invoke-Logged {
    param(
        [string]$Label,
        [string]$Program,
        [string[]]$Arguments = @(),
        [switch]$AllowFailure
    )
    Write-Info $Label
    $display = ($Arguments | ForEach-Object {
        if ($_ -match '\s') { '"' + $_ + '"' } else { $_ }
    }) -join ' '
    Add-Content -Path $script:LogPath -Value ("$ " + $Program + " " + $display)
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    & $Program @Arguments 2>&1 | ForEach-Object {
        $line = Redact-LocalPath ([string]$_)
        Add-Content -Path $script:LogPath -Value $line
        Write-Host $line
    }
    $code = $LASTEXITCODE
    $ErrorActionPreference = $previous
    if ($null -eq $code) { $code = 0 }
    if ($code -ne 0 -and -not $AllowFailure) {
        Write-Evidence ("FAIL " + $Label + " (exit " + $code + ")")
        throw ("command failed: " + $Label + " (exit " + $code + ")")
    }
    if ($code -eq 0) {
        Write-Evidence ("PASS " + $Label)
    } else {
        Write-Evidence ("FAIL " + $Label + " (exit " + $code + ")")
    }
    return $code
}

function Invoke-NativeCapture {
    param(
        [string]$Program,
        [string[]]$Arguments = @()
    )
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    $global:LASTEXITCODE = 0
    $output = & $Program @Arguments 2>&1
    $code = $LASTEXITCODE
    $ErrorActionPreference = $previous
    if ($null -eq $code) { $code = 0 }
    $text = ($output | ForEach-Object { [string]$_ }) -join "`n"
    return [pscustomobject]@{
        Code = [int]$code
        Output = $text
    }
}

function Refresh-CargoPath {
    $cargoBin = Join-Path $env:USERPROFILE '.cargo\bin'
    if ((Test-Path $cargoBin) -and ($env:Path -notlike ("*" + $cargoBin + "*"))) {
        $env:Path = $cargoBin + ';' + $env:Path
    }
}

function Test-VcTools {
    $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
    if (-not (Test-Path $vswhere)) { return $null }
    $path = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath 2>$null
    if ($null -eq $path) { return $null }
    $value = ([string]($path | Select-Object -First 1)).Trim()
    if ($value.Length -eq 0) { return $null }
    return $value
}

try {
    $os = Get-CimInstance Win32_OperatingSystem
    $caption = [string]$os.Caption
    $build = [int]$os.BuildNumber
    $architecture = [string]$os.OSArchitecture
    $processor = [string]$env:PROCESSOR_ARCHITECTURE
    $isAdmin = $false
    try {
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = New-Object Security.Principal.WindowsPrincipal($identity)
        $isAdmin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch { }

    $tier = 'unsupported'
    if ($build -ge 22000) {
        $tier = 'Windows 11 primary'
    } elseif ($build -ge 17763) {
        $tier = 'Windows 10 supported'
    }
    $script:Context['caption'] = $caption
    $script:Context['build'] = $build
    $script:Context['architecture'] = $architecture
    $script:Context['processor'] = $processor
    $script:Context['tier'] = $tier
    $script:Context['is_admin'] = $isAdmin
    Write-Info ("detected " + $caption + " (build " + $build + ", " + $architecture + ", " + $processor + ", " + $tier + ")")

    if ($build -lt 17763 -or ($processor -notin @('AMD64', 'ARM64'))) {
        throw ("unsupported Windows build/architecture: " + $caption + " build " + $build + " " + $processor + " (ADR-0024 requires Windows 10 1809+ x64 or Windows 11 x64/ARM64)")
    }
    if ($build -lt 22000 -and $processor -eq 'ARM64') {
        throw ("Windows 10 ARM64 is outside the supported matrix; use Windows 10 x64 or Windows 11 ARM64")
    }

    if ($Desktop) {
        Write-Evidence "SKIP desktop bundle (Windows desktop packaging/surfaces are pending WIN-10..WIN-13)"
    }

    $prebuiltDir = ''
    $prebuiltArch = 'custom'
    if ($Prebuilt) {
        if ($BinariesDir.Length -gt 0) {
            $prebuiltDir = $BinariesDir
        } else {
            $prebuiltArch = if ($processor -eq 'ARM64') { 'arm64' } else { 'x64' }
            $prebuiltDir = Join-Path $script:Root ("prebuilt\windows\" + $prebuiltArch)
        }
        if (-not (Test-Path $prebuiltDir)) {
            throw ("prebuilt binaries directory not found: " + $prebuiltDir)
        }
    }

    if (-not $Prebuilt) {
    Refresh-CargoPath
    $cargo = Get-Command cargo -ErrorAction SilentlyContinue
    if (-not $cargo) {
        if (-not $InstallDeps) {
            throw "cargo/rustup not found. Install Rust 1.98.0 from https://rustup.rs or re-run with -InstallDeps."
        }
        $winget = Get-Command winget -ErrorAction SilentlyContinue
        if ($winget) {
            [void](Invoke-Logged "install Rustup via winget" $winget.Source @(
                'install', '--id', 'Rustlang.Rustup', '--exact',
                '--accept-package-agreements', '--accept-source-agreements'
            ))
        } else {
            $installer = Join-Path $script:WorkDir 'rustup-init.exe'
            Write-Info "downloading rustup-init.exe"
            Invoke-WebRequest -Uri 'https://win.rustup.rs/x86_64' -OutFile $installer -UseBasicParsing
            [void](Invoke-Logged "install Rust 1.98.0 via rustup-init" $installer @(
                '-y', '--profile', 'minimal', '--default-toolchain', '1.98.0'
            ))
            if (Test-Path $installer) { Remove-Item -Force $installer }
        }
        Refresh-CargoPath
        $cargo = Get-Command cargo -ErrorAction SilentlyContinue
        if (-not $cargo) { throw "cargo is still unavailable after installation; open a new terminal and retry" }
    }

    [void](Invoke-Logged "rustup toolchain install 1.98.0" 'rustup' @(
        'toolchain', 'install', '1.98.0', '--profile', 'minimal', '--component', 'rustfmt', '--component', 'clippy'
    ) -AllowFailure)
    $rustc = Get-Command rustc -ErrorAction SilentlyContinue
    if (-not $rustc) { throw "rustc not found after toolchain setup" }
    $rustcVersion = (& rustc --version 2>&1 | Select-Object -First 1).ToString()
    $cargoVersion = (& cargo --version 2>&1 | Select-Object -First 1).ToString()
    $hostLine = (& rustc -vV 2>&1 | Select-String '^host:' | Select-Object -First 1)
    $hostTriple = ''
    if ($null -ne $hostLine) { $hostTriple = $hostLine.ToString().Substring(5).Trim() }
    $script:Context['rustc'] = $rustcVersion
    $script:Context['cargo'] = $cargoVersion
    $script:Context['host'] = $hostTriple
    Write-Info ($rustcVersion + " | " + $cargoVersion + " | host " + $hostTriple)

    if ($hostTriple -match 'windows-msvc') {
        $vcPath = Test-VcTools
        if (-not $vcPath) {
            if ($InstallDeps) {
                $winget = Get-Command winget -ErrorAction SilentlyContinue
                if (-not $winget) { throw "Visual Studio C++ build tools are missing and winget is unavailable; install Visual Studio 2022 Build Tools with the Desktop development with C++ workload." }
                [void](Invoke-Logged "install Visual Studio 2022 Build Tools (C++ workload)" $winget.Source @(
                    'install', '--id', 'Microsoft.VisualStudio.2022.BuildTools', '--exact',
                    '--accept-package-agreements', '--accept-source-agreements',
                    '--override', '--quiet --wait --norestart --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended'
                ))
                $vcPath = Test-VcTools
            }
            if (-not $vcPath -and -not $SkipDeps) {
                throw "MSVC C++ build tools not detected. Install Visual Studio 2022 Build Tools with 'Desktop development with C++' (winget: Microsoft.VisualStudio.2022.BuildTools) or re-run with -InstallDeps."
            }
            if (-not $vcPath) {
                Write-Evidence "WARN MSVC build tools not detected; continuing because -SkipDeps was requested"
            }
        }
        if ($vcPath) { Write-Info ("MSVC tools: " + $vcPath) }
    }
    }

    if ($Prebuilt) {
        $cliExe = Join-Path $prebuiltDir 'ordonnanz.exe'
        $daemonExe = Join-Path $prebuiltDir 'ordonnanzd.exe'
        $mcpExe = Join-Path $prebuiltDir 'ordonnanz-mcp.exe'
        Write-Evidence ("MODE prebuilt " + $prebuiltArch + " binaries (Rust cargo unit/CLI tests skipped in this mode)")
    } else {
        $releaseDir = Join-Path $script:Root 'target\release'
        $cliExe = Join-Path $releaseDir 'ordonnanz.exe'
        $daemonExe = Join-Path $releaseDir 'ordonnanzd.exe'
        $mcpExe = Join-Path $releaseDir 'ordonnanz-mcp.exe'
        [void](Invoke-Logged "cargo build release CLI/daemon/MCP" 'cargo' @(
            'build', '--locked', '--release', '-p', 'ordonnanz-cli', '-p', 'ordonnanz-daemon', '-p', 'ordonnanz-mcp'
        ))
        Write-Evidence "MODE source build (Rust unit/CLI cargo tests enabled)"
    }
    foreach ($exe in @($cliExe, $daemonExe, $mcpExe)) {
        if (-not (Test-Path $exe)) { throw ("binary missing: " + $exe) }
        $hash = (Get-FileHash -Algorithm SHA256 $exe).Hash.ToLower()
        Write-Evidence ("binary " + [IO.Path]::GetFileName($exe) + " sha256=" + $hash)
    }
    [void](Invoke-Logged "CLI version" $cliExe @('--version'))

    if (-not $Prebuilt) {
        [void](Invoke-Logged "cargo test ordonnanz-control (named-pipe transport included)" 'cargo' @(
            'test', '--locked', '-p', 'ordonnanz-control'
        ))
        [void](Invoke-Logged "cargo test ordonnanz-agent" 'cargo' @(
            'test', '--locked', '-p', 'ordonnanz-agent'
        ))
        [void](Invoke-Logged "cargo test ordonnanz-daemon unit tests" 'cargo' @(
            'test', '--locked', '-p', 'ordonnanz-daemon', '--bin', 'ordonnanzd'
        ))
        [void](Invoke-Logged "cargo test ordonnanz-cli daemon_control" 'cargo' @(
            'test', '--locked', '-p', 'ordonnanz-cli', '--test', 'daemon_control'
        ))
    }
    [void](Invoke-Logged "MCP evaluation suite" $mcpExe @('--eval'))

    $runId = [Guid]::NewGuid().ToString('N').Substring(0, 8)
    $runDir = Join-Path $env:TEMP ("ordonnanz-windows-test-" + $runId)
    $profilesDir = Join-Path $runDir 'profiles'
    $stateDir = Join-Path $runDir 'state'
    New-Item -ItemType Directory -Force -Path $profilesDir, $stateDir | Out-Null
    $pipeName = "ordonnanz-windows-test-" + $PID + "-" + $runId
    $pipe = "\\.\pipe\" + $pipeName
    $missingPipe = "\\.\pipe\ordonnanz-windows-test-missing-" + $PID + "-" + $runId
    $script:Context['run_dir'] = $runDir
    $script:Context['pipe'] = $pipe

    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $daemonExe
    $psi.Arguments = 'serve --socket "' + $pipe + '" --profiles-dir "' + $profilesDir + '" --state-dir "' + $stateDir + '" --watch-stdin'
    $psi.UseShellExecute = $false
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true
    $daemonProcess = [System.Diagnostics.Process]::Start($psi)
    if ($null -eq $daemonProcess) { throw "failed to start ordonnanzd" }
    $script:Context['daemon_process'] = $daemonProcess

    $ready = $false
    $statusOutput = ''
    for ($attempt = 0; $attempt -lt 160; $attempt++) {
        if ($daemonProcess.HasExited) { break }
        $probe = Invoke-NativeCapture $cliExe @('status', '--socket', $pipe, '--json')
        if ($probe.Code -eq 0) {
            $statusOutput = $probe.Output
            $ready = $true
            break
        }
        Start-Sleep -Milliseconds 250
    }
    if (-not $ready) {
        $detail = ''
        if ($daemonProcess.HasExited) {
            try { $detail = $daemonProcess.StandardError.ReadToEnd() } catch { }
        }
        throw ("ordonnanzd did not answer on named pipe " + $pipe + " (exited=" + $daemonProcess.HasExited + ") " + (Redact-LocalPath $detail))
    }
    $parsed = $statusOutput | ConvertFrom-Json
    if ([string]$parsed.state -ne 'idle') {
        throw ("expected idle status from named-pipe daemon, got: " + (Redact-LocalPath $statusOutput))
    }
    Write-Evidence "PASS named-pipe daemon status idle"

    $checks = @(
        @{ Label = 'named-pipe profile list'; Args = @('profile', 'list', '--socket', $pipe, '--json'); Expect = 0; Must = '' },
        @{ Label = 'named-pipe logs'; Args = @('logs', '--socket', $pipe); Expect = 0; Must = '' },
        @{ Label = 'named-pipe events'; Args = @('events', '--socket', $pipe); Expect = 0; Must = '' }
    )
    foreach ($check in $checks) {
        $result = Invoke-NativeCapture $cliExe ([string[]]$check.Args)
        if ($result.Code -ne [int]$check.Expect) {
            throw ($check.Label + " failed with exit " + $result.Code + ": " + (Redact-LocalPath $result.Output))
        }
        if ($check.Must.Length -gt 0 -and -not $result.Output.Contains($check.Must)) {
            throw ($check.Label + " output did not contain expected text: " + (Redact-LocalPath $result.Output))
        }
        Write-Evidence ("PASS " + $check.Label)
    }

    $missing = Invoke-NativeCapture $cliExe @('status', '--socket', $missingPipe, '--json')
    if ($missing.Code -ne 69 -or -not $missing.Output.Contains('daemon unavailable')) {
        throw ("missing named-pipe endpoint should map to exit 69 and 'daemon unavailable', got exit " + $missing.Code + ": " + (Redact-LocalPath $missing.Output))
    }
    Write-Evidence "PASS missing named pipe maps to exit 69 daemon unavailable"

    try { $daemonProcess.StandardInput.Close() } catch { }
    $exited = $daemonProcess.WaitForExit(10000)
    if (-not $exited) {
        try { $daemonProcess.Kill() } catch { }
        try { [void]$daemonProcess.WaitForExit(5000) } catch { }
        throw "ordonnanzd did not exit within 10 seconds after closing stdin (--watch-stdin cleanup)"
    }
    $daemonExit = $daemonProcess.ExitCode
    $daemonOut = ''
    $daemonErr = ''
    try { $daemonOut = $daemonProcess.StandardOutput.ReadToEnd() } catch { }
    try { $daemonErr = $daemonProcess.StandardError.ReadToEnd() } catch { }
    Add-Content -Path $script:LogPath -Value ("ordonnanzd stdout: " + (Redact-LocalPath $daemonOut))
    Add-Content -Path $script:LogPath -Value ("ordonnanzd stderr: " + (Redact-LocalPath $daemonErr))
    if ($daemonErr.Trim().Length -gt 0) {
        Write-Evidence ("WARN ordonnanzd stderr: " + (Redact-LocalPath $daemonErr.Trim()))
    }
    if ($daemonExit -ne 0) {
        throw ("ordonnanzd exited with code " + $daemonExit + " after --watch-stdin EOF")
    }
    Write-Evidence "PASS ordonnanzd clean --watch-stdin shutdown"

    $afterExit = Invoke-NativeCapture $cliExe @('status', '--socket', $pipe, '--json')
    if ($afterExit.Code -ne 69) {
        throw ("named pipe still answered after daemon exit (exit " + $afterExit.Code + ")")
    }
    Write-Evidence "PASS named pipe unavailable after daemon exit"

    Write-Evidence "NOTE DACL/SID peer verification is exercised by source review and unit tests; cross-user denial requires a second Windows account and was not run by this script"
    Write-Evidence "NOTE TUN, WFP, DNS capture, system proxy, native VPN profile and widgets are not implemented yet (WIN-03 onward) and were not tested"
}
catch {
    $script:Failure = Redact-LocalPath ([string]$_.Exception.Message)
    if ($script:Results.Count -eq 0 -or -not ($script:Results[$script:Results.Count - 1] -like 'FAIL *')) {
        Write-Evidence ("FAIL " + $script:Failure)
    }
}
finally {
    if ($script:Context.ContainsKey('daemon_process')) {
        $process = $script:Context['daemon_process']
        try {
            if ($null -ne $process -and -not $process.HasExited) {
                try { $process.Kill() } catch { }
                try { [void]$process.WaitForExit(5000) } catch { }
            }
        } catch { }
    }
    if ($null -ne $script:Context['run_dir'] -and (Test-Path $script:Context['run_dir'])) {
        if (-not $KeepTemp) {
            try { Remove-Item -Recurse -Force $script:Context['run_dir'] } catch { }
        } else {
            Write-Info ("kept temporary directory: " + $script:Context['run_dir'])
        }
    }
}

$evidence = New-Object System.Collections.Generic.List[string]
$evidence.Add('ordonnanz windows-test evidence')
$evidence.Add('result: ' + $(if ($script:Failure) { 'FAIL' } else { 'OK' }))
$evidence.Add('generated: ' + (Get-Date).ToString('yyyy-MM-ddTHH:mm:ssK'))
if ($script:Context.ContainsKey('caption')) { $evidence.Add('os: ' + $script:Context['caption'] + ' | build ' + $script:Context['build'] + ' | ' + $script:Context['architecture'] + ' | ' + $script:Context['processor'] + ' | ' + $script:Context['tier']) }
if ($script:Context.ContainsKey('rustc')) { $evidence.Add('toolchain: ' + $script:Context['rustc'] + ' | ' + $script:Context['cargo'] + ' | host ' + $script:Context['host']) }
if ($script:Context.ContainsKey('is_admin')) { $evidence.Add('admin: ' + $script:Context['is_admin']) }
foreach ($line in $script:Results) { $evidence.Add($line) }
if ($script:Failure) { $evidence.Add('failure: ' + $script:Failure) }
$evidence.Add('log: target\windows-test\run.log')

try {
    Set-Content -Path $script:EvidencePath -Value $evidence -Encoding UTF8
} catch {
    Write-Host ("windows-test: could not write evidence file: " + $_.Exception.Message)
}
Write-Host ''
Write-Host '----- windows-test evidence (copy this back) -----'
foreach ($line in $evidence) { Write-Host $line }
Write-Host '--------------------------------------------------'
if ($script:Failure) {
    Write-Info ("FAILED: " + $script:Failure)
    exit 1
}
Write-Info 'OK'
exit 0

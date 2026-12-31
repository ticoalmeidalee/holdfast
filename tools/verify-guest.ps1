<#
.SYNOPSIS
    End-to-end guest VM validation harness for Holdfast Stage 2 and Stage 3.

.DESCRIPTION
    Run from an ELEVATED Windows PowerShell 5.1 prompt inside a disposable Windows guest VM
    to validate Holdfast's PLAN.md Stage 2 checklist (Service, AMSI, Web Shield, Firewall,
    Recovery/VSS + Canary, VPN, Optimizer + Vault, Uninstall) and driver/README.md Stage 3
    minifilter verification steps 2-3.

    Safety and operational guarantees:
    - Safe to rerun and crash-safe: derives everything from live state, uses a stale-detectable
      process lock in live mode, and writes the report log atomically via temp file + atomic
      File.Replace/File.Move rename after every section.
    - Non-destructive by default: records baselines before mutating disposable fixtures and
      restores baselines in finally blocks (or explicitly marks operator cleanup items).
    - Never embeds EICAR or the literal Holdfast test marker in script source.
    - DryRun mode (explicit -DryRun, or automatic fallback when non-admin or not in a guest VM)
      performs strictly read-only environment checks, writes nothing to disk, prints the full
      checklist coverage mapping, and exits cleanly.

.PARAMETER ServiceExe
    Path to the installed Holdfast service executable.
    Defaults to "$env:ProgramFiles\Holdfast\holdfast.exe".

.PARAMETER DataDir
    Path to the per-user Holdfast data directory.
    Defaults to "$env:LOCALAPPDATA\Holdfast".

.PARAMETER SkipDriver
    Skip the Stage 3 kernel minifilter (HoldfastMini) checks.

.PARAMETER SkipVpn
    Skip the WireGuard VPN checks.

.PARAMETER DryRun
    Inspect the environment and print the checklist mapping without making any changes or
    writing any files to disk. Automatically enabled when not elevated or when running on a
    non-VM host (unless -AllowHost is specified while elevated).

.PARAMETER LogPath
    Optional output path for the verification report log (live mode only).
    Defaults to "$env:TEMP\holdfast-verify-guest-<timestamp>.log".

.PARAMETER VpnConfig
    Optional path to a disposable WireGuard .conf profile for automated VPN checks.

.PARAMETER DriverPackageDir
    Optional path to a test-signed Stage 3 driver package directory containing .inf, .sys, .cat.

.PARAMETER SkipUninstall
    Skip the destructive Stage 2 Uninstall step in live mode.

.PARAMETER Release
    Release-gate mode. Exit 0 only when every checklist item closed with a pass, 1 when any
    check failed, and 2 when anything is open, skipped, manual, missing or a dry run. Without
    -Release, open items still exit 0 so diagnostic runs keep working.

.PARAMETER AllowHost
    Override the guest-VM safety guard when elevated. Use with extreme caution; disposable
    guest VMs with checkpoints are strongly recommended.

.EXAMPLE
    .\tools\verify-guest.ps1 -DryRun

.EXAMPLE
    .\tools\verify-guest.ps1 -VpnConfig C:\Temp\test-wg.conf

.NOTES
    Baseline runtime: Windows PowerShell 5.1 (no pwsh-only syntax).
    Owner file: tools/verify-guest.ps1
#>
[CmdletBinding()]
param(
    [string]$ServiceExe = (Join-Path $env:ProgramFiles 'Holdfast\holdfast.exe'),
    [string]$DataDir = (Join-Path $env:LOCALAPPDATA 'Holdfast'),
    [switch]$SkipDriver,
    [switch]$SkipVpn,
    [switch]$DryRun,
    [string]$LogPath = '',
    [string]$VpnConfig = '',
    [string]$DriverPackageDir = '',
    [switch]$SkipUninstall,
    [switch]$AllowHost,
    [switch]$Release
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# ---------------------------------------------------------------------------
# Constants (matching Holdfast Rust/C sources)
# ---------------------------------------------------------------------------
$script:HOLDFAST_SERVICE_NAME = 'Holdfast'
$script:HOLDFAST_AMSI_CLSID = '{8F4B9E21-6C3D-4A7E-9B12-4D8F0E5A3C61}'
$script:HOLDFAST_WEB_LISTEN_IP = '127.0.0.53'
$script:HOLDFAST_WEB_FALLBACK_DNS = '9.9.9.9'
$script:HOLDFAST_WEB_PROBE_NAME = 'holdfast-probe.invalid'
$script:HOLDFAST_VPN_SERVICE_NAME = 'WireGuardTunnel$holdfast'
$script:HOLDFAST_DRIVER_NAME = 'HoldfastMini'
$script:HOLDFAST_DRIVER_PORT = '\HoldfastScanPort'
$script:HOLDFAST_FW_PREFIX = 'Holdfast block '
$script:HOLDFAST_FW_GROUPING = 'Holdfast'
$script:HOLDFAST_CANARY_NAMES = @('passwords.txt', 'tax-return-2026.txt', 'client-contracts.txt')
$script:HOLDFAST_CANARY_BODY = 'Holdfast canary. Do not edit.'

$script:RunId = ('{0}-{1}' -f $PID, (Get-Date -Format 'yyyyMMddHHmmss'))
$script:StartedUtc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
$script:Results = New-Object System.Collections.ArrayList
$script:ManualActions = New-Object System.Collections.ArrayList
$script:LockStream = $null
$script:LockPath = $null
$script:LockNote = 'Not acquired (DryRun)'
$script:EffectiveDryRun = [bool]$DryRun
$script:DryRunReasons = New-Object System.Collections.ArrayList
$script:EffectiveLogPath = ''
$script:DriverClientLoaded = $false

# ---------------------------------------------------------------------------
# Generic Helpers (PowerShell 5.1 safe, no side effects)
# ---------------------------------------------------------------------------
function Get-HarmlessMarkerText {
    # Assembled dynamically so the script never contains the literal marker.
    return (@('HOLDFAST', 'HARMLESS', 'TEST') -join '-')
}

function Invoke-ExternalProcess {
    param(
        [Parameter(Mandatory = $true)][string]$FilePath,
        [string]$Arguments = '',
        [hashtable]$Environment = $null,
        [string]$StandardInput = $null,
        [int]$TimeoutMs = 60000,
        [string]$WorkingDirectory = ''
    )

    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $FilePath
    $psi.Arguments = $Arguments
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    if ($null -ne $StandardInput) {
        $psi.RedirectStandardInput = $true
    }
    if (-not [string]::IsNullOrWhiteSpace($WorkingDirectory)) {
        $psi.WorkingDirectory = $WorkingDirectory
    }
    if ($null -ne $Environment) {
        foreach ($key in $Environment.Keys) {
            if ($null -eq $Environment[$key]) {
                if ($psi.EnvironmentVariables.ContainsKey($key)) {
                    $psi.EnvironmentVariables.Remove($key)
                }
            } else {
                $psi.EnvironmentVariables[$key] = [string]$Environment[$key]
            }
        }
    }

    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi
    try {
        [void]$proc.Start()
        if ($null -ne $StandardInput) {
            $proc.StandardInput.Write($StandardInput)
            $proc.StandardInput.Flush()
            $proc.StandardInput.Close()
        }
        $stdoutTask = $proc.StandardOutput.ReadToEndAsync()
        $stderrTask = $proc.StandardError.ReadToEndAsync()
        $exited = $proc.WaitForExit($TimeoutMs)
        $timedOut = $false
        if (-not $exited) {
            $timedOut = $true
            try { $proc.Kill() } catch { }
            try { [void]$proc.WaitForExit(5000) } catch { }
        }
        $stdoutText = ''
        $stderrText = ''
        try { $stdoutText = $stdoutTask.GetAwaiter().GetResult() } catch { }
        try { $stderrText = $stderrTask.GetAwaiter().GetResult() } catch { }
        $exitCode = -1
        if (-not $timedOut) {
            $exitCode = $proc.ExitCode
        }
        return [PSCustomObject]@{
            ExitCode = $exitCode
            StdOut   = $stdoutText
            StdErr   = $stderrText
            TimedOut = $timedOut
        }
    } finally {
        $proc.Dispose()
    }
}

function Format-CliArg {
    param([string]$Value)
    if ($null -eq $Value) { return '""' }
    if ($Value -notmatch '[\s"]') { return $Value }
    $escaped = $Value -replace '(\\*)"', '$1$1\"'
    $escaped = $escaped -replace '(\\+)$', '$1$1'
    return ('"{0}"' -f $escaped)
}

function Invoke-HoldfastCli {
    param(
        [Parameter(Mandatory = $true)][string]$ExePath,
        [Parameter(Mandatory = $true)][string[]]$ArgsList,
        [hashtable]$Environment = $null,
        [string]$StandardInput = $null,
        [int]$TimeoutMs = 90000
    )
    $formatted = @()
    foreach ($a in $ArgsList) {
        $formatted += (Format-CliArg -Value $a)
    }
    $argStr = $formatted -join ' '
    return (Invoke-ExternalProcess -FilePath $ExePath -Arguments $argStr -Environment $Environment -StandardInput $StandardInput -TimeoutMs $TimeoutMs)
}

function Get-FileSha256Hex {
    param([Parameter(Mandatory = $true)][string]$Path)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $fs = $null
    try {
        $fs = [System.IO.File]::OpenRead($Path)
        $hashBytes = $sha.ComputeHash($fs)
        return ([System.BitConverter]::ToString($hashBytes).Replace('-', '').ToLowerInvariant())
    } finally {
        if ($null -ne $fs) { $fs.Dispose() }
        $sha.Dispose()
    }
}

function Get-StringSha256Hex {
    param([Parameter(Mandatory = $true)][string]$Text)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $bytes = [System.Text.Encoding]::UTF8.GetBytes($Text)
        $hashBytes = $sha.ComputeHash($bytes)
        return ([System.BitConverter]::ToString($hashBytes).Replace('-', '').ToLowerInvariant())
    } finally {
        $sha.Dispose()
    }
}

function Test-IsElevated {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Test-RegistryKeyExists {
    param([Parameter(Mandatory = $true)][string]$RegistryPath)
    return (Test-Path -LiteralPath $RegistryPath)
}

function Test-ServiceRunning {
    param([Parameter(Mandatory = $true)][string]$ServiceName)
    $svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    return ($null -ne $svc -and $svc.Status -eq 'Running')
}

function Get-ShortText {
    param([string]$Text, [int]$MaxLen = 220)
    if ([string]::IsNullOrEmpty($Text)) { return '' }
    $oneLine = ($Text -replace '[\r\n]+', ' | ').Trim()
    if ($oneLine.Length -gt $MaxLen) {
        return ($oneLine.Substring(0, $MaxLen - 3) + '...')
    }
    return $oneLine
}

# ---------------------------------------------------------------------------
# Live-mode Atomic Write & Stale-Detectable Lock (NEVER called in DryRun)
# ---------------------------------------------------------------------------
function Remove-DisposablePath {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return }
    try {
        if ([System.IO.File]::Exists($Path)) {
            [System.IO.File]::Delete($Path)
        } elseif ([System.IO.Directory]::Exists($Path)) {
            [System.IO.Directory]::Delete($Path, $true)
        }
    } catch { }
}

function Write-TextFileAtomic {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Content
    )
    $parent = Split-Path -Path $Path -Parent
    if (-not [string]::IsNullOrWhiteSpace($parent) -and -not (Test-Path -LiteralPath $parent)) {
        New-Item -ItemType Directory -Path $parent -Force | Out-Null
    }
    $tmp = '{0}.tmp.{1}.{2}' -f $Path, $PID, ([Guid]::NewGuid().ToString('N'))
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    $bytes = $utf8NoBom.GetBytes($Content)
    $fs = $null
    try {
        $fs = New-Object System.IO.FileStream(
            $tmp,
            [System.IO.FileMode]::CreateNew,
            [System.IO.FileAccess]::Write,
            [System.IO.FileShare]::None
        )
        $fs.Write($bytes, 0, $bytes.Length)
        $fs.Flush($true)
        $fs.Close()
        $fs.Dispose()
        $fs = $null

        if ([System.IO.File]::Exists($Path)) {
            # PS 5.1's .NET Framework rejects a null or empty backup path in File.Replace; use a real one and drop it.
            $backup = $Path + '.bak'
            [System.IO.File]::Replace($tmp, $Path, $backup)
            Remove-DisposablePath -Path $backup
        } else {
            [System.IO.File]::Move($tmp, $Path)
        }
    } catch {
        if ($null -ne $fs) {
            try { $fs.Dispose() } catch { }
        }
        Remove-DisposablePath -Path $tmp
        Remove-DisposablePath -Path ($Path + '.bak')
        throw
    }
}

function Acquire-RunLock {
    $script:LockPath = Join-Path $env:TEMP 'holdfast-verify-guest.lock'
    $staleDetails = ''

    if (Test-Path -LiteralPath $script:LockPath) {
        $existingText = ''
        try {
            $fsRead = New-Object System.IO.FileStream(
                $script:LockPath,
                [System.IO.FileMode]::Open,
                [System.IO.FileAccess]::Read,
                [System.IO.FileShare]::ReadWrite
            )
            try {
                $sr = New-Object System.IO.StreamReader($fsRead)
                $existingText = $sr.ReadToEnd()
                $sr.Dispose()
            } finally {
                $fsRead.Dispose()
            }
        } catch {
            $existingText = ''
        }

        if (-not [string]::IsNullOrWhiteSpace($existingText)) {
            try {
                $meta = $existingText | ConvertFrom-Json
                $ownerProc = Get-Process -Id ([int]$meta.pid) -ErrorAction SilentlyContinue
                if ($null -ne $ownerProc) {
                    $ownerTicks = $null
                    try { $ownerTicks = $ownerProc.StartTime.ToUniversalTime().Ticks } catch { $ownerTicks = $null }
                    if ($null -ne $ownerTicks -and $ownerTicks -eq ([int64]$meta.processStartTicks)) {
                        throw ("Another verify-guest.ps1 instance is active (PID {0}, started {1}, lock: {2})." -f $meta.pid, $meta.startedUtc, $script:LockPath)
                    }
                    $staleDetails = ('Stale lock detected (PID {0} reused with different start time); reclaiming.' -f $meta.pid)
                } else {
                    $staleDetails = ('Stale lock detected from exited PID {0} (started {1}); reclaiming.' -f $meta.pid, $meta.startedUtc)
                }
            } catch {
                if ($_.Exception.Message -like 'Another verify-guest.ps1 instance is active*') {
                    throw
                }
                $staleDetails = 'Stale or unreadable lock file detected; attempting reclaim.'
            }
        } else {
            $staleDetails = 'Empty leftover lock file detected; attempting reclaim.'
        }
    }

    try {
        $script:LockStream = New-Object System.IO.FileStream(
            $script:LockPath,
            [System.IO.FileMode]::OpenOrCreate,
            [System.IO.FileAccess]::ReadWrite,
            [System.IO.FileShare]::Read
        )
    } catch {
        throw ("Could not acquire exclusive run lock at '{0}' (another instance may hold it): {1}" -f $script:LockPath, $_.Exception.Message)
    }

    $me = Get-Process -Id $PID
    $lockObj = [PSCustomObject]@{
        pid               = $PID
        processStartTicks = $me.StartTime.ToUniversalTime().Ticks
        computerName      = $env:COMPUTERNAME
        startedUtc        = $script:StartedUtc
        runId             = $script:RunId
    }
    $lockJson = $lockObj | ConvertTo-Json -Compress
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    $bytes = $utf8NoBom.GetBytes($lockJson)
    $script:LockStream.SetLength(0)
    $script:LockStream.Position = 0
    $script:LockStream.Write($bytes, 0, $bytes.Length)
    $script:LockStream.Flush($true)

    if (-not [string]::IsNullOrEmpty($staleDetails)) {
        $script:LockNote = ('Acquired ({0}) — {1}' -f $script:LockPath, $staleDetails)
    } else {
        $script:LockNote = ('Acquired fresh ({0})' -f $script:LockPath)
    }
}

function Release-RunLock {
    if ($null -ne $script:LockStream) {
        try { $script:LockStream.Close() } catch { }
        try { $script:LockStream.Dispose() } catch { }
        $script:LockStream = $null
    }
    Remove-DisposablePath -Path $script:LockPath
}

# ---------------------------------------------------------------------------
# Environment Inspection (100% read-only; safe for non-admin host DryRun)
# ---------------------------------------------------------------------------
function Get-EnvironmentSnapshot {
    # 1. Windows build and OS version
    $cv = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $productName = if ($cv.PSObject.Properties['ProductName']) { [string]$cv.ProductName } else { 'Windows' }
    $displayVer = ''
    if ($cv.PSObject.Properties['DisplayVersion'] -and -not [string]::IsNullOrWhiteSpace($cv.DisplayVersion)) {
        $displayVer = [string]$cv.DisplayVersion
    } elseif ($cv.PSObject.Properties['ReleaseId']) {
        $displayVer = [string]$cv.ReleaseId
    }
    $buildNum = 0
    if ($cv.PSObject.Properties['CurrentBuildNumber']) {
        [void][int]::TryParse([string]$cv.CurrentBuildNumber, [ref]$buildNum)
    }
    $ubr = if ($cv.PSObject.Properties['UBR']) { [string]$cv.UBR } else { '0' }
    $buildFull = '{0}.{1}' -f $buildNum, $ubr
    $is24H2OrLater = ($buildNum -ge 26100)
    $expectedInfRel = if ($is24H2OrLater) { 'driver\holdfast_minifilt.inf' } else { 'driver\pre-24h2\holdfast_minifilt.inf' }
    $expectedInstanceKey = if ($is24H2OrLater) { 'Parameters\Instances' } else { 'Instances' }

    # 2. Repo root and Holdfast revision
    $scriptDir = Split-Path -Path $PSCommandPath -Parent
    $candidateRoot = Split-Path -Path $scriptDir -Parent
    $repoRoot = ''
    if ((Test-Path -LiteralPath (Join-Path $candidateRoot 'PLAN.md')) -or (Test-Path -LiteralPath (Join-Path $candidateRoot 'Cargo.toml'))) {
        $repoRoot = $candidateRoot
    }

    $gitRev = ''
    if (-not [string]::IsNullOrEmpty($repoRoot) -and (Test-Path -LiteralPath (Join-Path $repoRoot '.git'))) {
        $gitCmd = Get-Command -Name 'git.exe' -ErrorAction SilentlyContinue
        if ($null -ne $gitCmd) {
            $gitRes = Invoke-ExternalProcess -FilePath $gitCmd.Source -Arguments ('-C {0} describe --always --dirty' -f (Format-CliArg -Value $repoRoot)) -TimeoutMs 10000
            if ($gitRes.ExitCode -eq 0 -and -not [string]::IsNullOrWhiteSpace($gitRes.StdOut)) {
                $gitRev = $gitRes.StdOut.Trim()
            }
        }
    }

    $repoFallbackExe = ''
    if (-not [string]::IsNullOrEmpty($repoRoot)) {
        $candidates = @(
            (Join-Path (Join-Path $repoRoot 'dist') 'holdfast.exe'),
            (Join-Path (Join-Path (Join-Path $repoRoot 'target') 'release') 'holdfast.exe')
        )
        foreach ($c in $candidates) {
            if (Test-Path -LiteralPath $c) {
                $repoFallbackExe = $c
                break
            }
        }
    }

    $serviceExeExists = Test-Path -LiteralPath $ServiceExe
    $activeExePath = ''
    if ($serviceExeExists) {
        $activeExePath = $ServiceExe
    } elseif (-not [string]::IsNullOrEmpty($repoFallbackExe)) {
        $activeExePath = $repoFallbackExe
    }

    $exeVersionInfo = 'not found'
    if (-not [string]::IsNullOrEmpty($activeExePath)) {
        try {
            $fvi = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($activeExePath)
            $verStr = if (-not [string]::IsNullOrWhiteSpace($fvi.FileVersion)) { $fvi.FileVersion } else { 'no-version-resource' }
            $shaPrefix = (Get-FileSha256Hex -Path $activeExePath).Substring(0, 12)
            $exeVersionInfo = ('{0} (sha256:{1}..., path:{2})' -f $verStr, $shaPrefix, $activeExePath)
        } catch {
            $exeVersionInfo = ('error reading version: {0}' -f $_.Exception.Message)
        }
    }

    $holdfastRevision = ''
    if (-not [string]::IsNullOrEmpty($gitRev)) {
        $holdfastRevision = ('git:{0} | bin:{1}' -f $gitRev, $exeVersionInfo)
    } else {
        $holdfastRevision = ('bin:{0}' -f $exeVersionInfo)
    }

    # 3. Elevation & Guest VM heuristic (never rely on HypervisorPresent alone)
    $isAdmin = Test-IsElevated
    $csManufacturer = ''
    $csModel = ''
    $hypervisorPresent = $false
    $biosManufacturer = ''
    $biosVersion = ''
    $biosSerial = ''
    $bbProduct = ''
    try {
        $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
        $csManufacturer = [string]$cs.Manufacturer
        $csModel = [string]$cs.Model
        if ($cs.PSObject.Properties['HypervisorPresent'] -and $null -ne $cs.HypervisorPresent) {
            $hypervisorPresent = [bool]$cs.HypervisorPresent
        }
    } catch {
        try {
            $biosReg = Get-ItemProperty -LiteralPath 'HKLM:\HARDWARE\DESCRIPTION\System\BIOS' -ErrorAction SilentlyContinue
            if ($null -ne $biosReg) {
                $csManufacturer = [string]$biosReg.SystemManufacturer
                $csModel = [string]$biosReg.SystemProductName
            }
        } catch { }
    }
    try {
        $bios = Get-CimInstance -ClassName Win32_BIOS -ErrorAction Stop
        $biosManufacturer = [string]$bios.Manufacturer
        $biosVersion = [string]$bios.SMBIOSBIOSVersion
        $biosSerial = [string]$bios.SerialNumber
    } catch { }
    try {
        $bb = Get-CimInstance -ClassName Win32_BaseBoard -ErrorAction Stop
        $bbProduct = [string]$bb.Product
    } catch { }

    $hwBlob = ('{0} | {1} | {2} | {3} | {4} | {5}' -f $csManufacturer, $csModel, $biosManufacturer, $biosVersion, $biosSerial, $bbProduct)
    $vmPatterns = @(
        'VMware', 'VirtualBox', 'innotek', 'QEMU', 'KVM', 'Bochs',
        'Virtual Machine', 'Hyper-V', 'Xen', 'Parallels', 'Red Hat',
        'Amazon EC2', 'Google Compute', 'OpenStack', 'VirtIO', 'Oracle Corporation'
    )
    $matchedVmTokens = @()
    foreach ($pat in $vmPatterns) {
        if ($hwBlob -match [Regex]::Escape($pat)) {
            $matchedVmTokens += $pat
        }
    }
    $isGuestVm = ($matchedVmTokens.Count -gt 0)
    $vmEvidence = if ($isGuestVm) {
        ('Guest VM indicators matched: {0} (Model: {1} / {2})' -f ($matchedVmTokens -join ', '), $csManufacturer, $csModel)
    } else {
        ('No guest VM indicators (Hardware: {0} / {1}; HypervisorPresent={2})' -f $csManufacturer, $csModel, $hypervisorPresent)
    }

    # 4. Holdfast installation, AMSI, Web Shield, Service
    $svcObj = Get-Service -Name $script:HOLDFAST_SERVICE_NAME -ErrorAction SilentlyContinue
    $serviceInstalled = ($null -ne $svcObj)
    $serviceStatus = if ($serviceInstalled) { [string]$svcObj.Status } else { 'NotInstalled' }

    $installedAmsiDll = Join-Path (Join-Path $env:ProgramFiles 'Holdfast') 'holdfast_amsi.dll'
    $amsiDllBesideExe = ''
    if (-not [string]::IsNullOrEmpty($activeExePath)) {
        $beside = Join-Path (Split-Path -Path $activeExePath -Parent) 'holdfast_amsi.dll'
        if (Test-Path -LiteralPath $beside) {
            $amsiDllBesideExe = $beside
        }
    }
    $amsiDllAvailable = (Test-Path -LiteralPath $installedAmsiDll) -or (-not [string]::IsNullOrEmpty($amsiDllBesideExe))
    $amsiProviderReg = ('HKLM:\SOFTWARE\Microsoft\AMSI\Providers\{0}' -f $script:HOLDFAST_AMSI_CLSID)
    $amsiClsidReg = ('HKLM:\SOFTWARE\Classes\CLSID\{0}\InprocServer32' -f $script:HOLDFAST_AMSI_CLSID)
    $amsiRegistered = (Test-RegistryKeyExists -RegistryPath $amsiProviderReg) -and (Test-RegistryKeyExists -RegistryPath $amsiClsidReg)

    $amsiFeatureBits = 'default (unset)'
    try {
        $amsiKey = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\AMSI' -ErrorAction SilentlyContinue
        if ($null -ne $amsiKey -and $amsiKey.PSObject.Properties['FeatureBits']) {
            $amsiFeatureBits = [string]$amsiKey.FeatureBits
        }
    } catch { }

    $webShieldCfg = Join-Path (Join-Path $env:ProgramFiles 'Holdfast') 'web-shield.json'
    $webShieldEnabled = Test-Path -LiteralPath $webShieldCfg
    $systemDataDir = Join-Path $env:SystemRoot 'System32\config\systemprofile\AppData\Local\Holdfast'

    # 5. WireGuard / VPN
    $wgDir = Join-Path $env:ProgramFiles 'WireGuard'
    $wgExe = Join-Path $wgDir 'wireguard.exe'
    $wgCli = Join-Path $wgDir 'wg.exe'
    $wireGuardInstalled = (Test-Path -LiteralPath $wgExe) -and (Test-Path -LiteralPath $wgCli)
    $vpnSvcObj = Get-Service -Name $script:HOLDFAST_VPN_SERVICE_NAME -ErrorAction SilentlyContinue
    $vpnTunnelExists = ($null -ne $vpnSvcObj)
    $vpnConfigProvided = (-not [string]::IsNullOrWhiteSpace($VpnConfig))
    $vpnConfigExists = $vpnConfigProvided -and (Test-Path -LiteralPath $VpnConfig)

    # 6. Driver package, registration, fltmc, testsigning
    $repoInfPath = if (-not [string]::IsNullOrEmpty($repoRoot)) { Join-Path $repoRoot $expectedInfRel } else { '' }
    $repoInfPresent = (-not [string]::IsNullOrEmpty($repoInfPath)) -and (Test-Path -LiteralPath $repoInfPath)
    $repoCheckPkg = if (-not [string]::IsNullOrEmpty($repoRoot)) { Join-Path (Join-Path $repoRoot 'driver') 'check-packages.ps1' } else { '' }
    $repoCheckPkgPresent = (-not [string]::IsNullOrEmpty($repoCheckPkg)) -and (Test-Path -LiteralPath $repoCheckPkg)

    $driverPkgComplete = $false
    $driverPkgSummary = 'none specified'
    if (-not [string]::IsNullOrWhiteSpace($DriverPackageDir)) {
        if (Test-Path -LiteralPath $DriverPackageDir) {
            $hasInf = @(Get-ChildItem -LiteralPath $DriverPackageDir -Filter '*.inf' -ErrorAction SilentlyContinue).Count -gt 0
            $hasSys = @(Get-ChildItem -LiteralPath $DriverPackageDir -Filter '*.sys' -ErrorAction SilentlyContinue).Count -gt 0
            $hasCat = @(Get-ChildItem -LiteralPath $DriverPackageDir -Filter '*.cat' -ErrorAction SilentlyContinue).Count -gt 0
            $driverPkgComplete = $hasInf -and $hasSys -and $hasCat
            $driverPkgSummary = ('dir={0} (inf={1}, sys={2}, cat={3})' -f $DriverPackageDir, $hasInf, $hasSys, $hasCat)
        } else {
            $driverPkgSummary = ('missing path: {0}' -f $DriverPackageDir)
        }
    } elseif ($repoInfPresent) {
        $driverPkgSummary = ('source INFs only ({0}; WDK build .sys/.cat required)' -f $expectedInfRel)
    }

    $driverRegPath = ('HKLM:\SYSTEM\CurrentControlSet\Services\{0}' -f $script:HOLDFAST_DRIVER_NAME)
    $driverRegistered = Test-RegistryKeyExists -RegistryPath $driverRegPath
    $driverInstanceRegPath = Join-Path $driverRegPath $expectedInstanceKey
    $driverInstanceLayoutOk = $driverRegistered -and (Test-RegistryKeyExists -RegistryPath $driverInstanceRegPath)

    $fltmcPath = Join-Path $env:SystemRoot 'System32\fltmc.exe'
    $fltmcPresent = Test-Path -LiteralPath $fltmcPath
    $driverLoaded = $false
    $driverLoadedState = 'unknown (requires elevation)'
    $testSigningState = 'unknown (requires elevation)'
    if ($isAdmin) {
        if ($fltmcPresent) {
            $fltRes = Invoke-ExternalProcess -FilePath $fltmcPath -Arguments 'filters' -TimeoutMs 15000
            if ($fltRes.ExitCode -eq 0) {
                $driverLoaded = ($fltRes.StdOut -match ('(?im)^\s*{0}\b' -f [Regex]::Escape($script:HOLDFAST_DRIVER_NAME)))
                $driverLoadedState = if ($driverLoaded) { 'Loaded' } else { 'Not loaded' }
            } else {
                $driverLoadedState = ('fltmc filters error ({0})' -f $fltRes.ExitCode)
            }
        }
        $bcdPath = Join-Path $env:SystemRoot 'System32\bcdedit.exe'
        if (Test-Path -LiteralPath $bcdPath) {
            $bcdRes = Invoke-ExternalProcess -FilePath $bcdPath -Arguments '/enum {current}' -TimeoutMs 15000
            if ($bcdRes.ExitCode -eq 0) {
                if ($bcdRes.StdOut -match '(?im)^\s*testsigning\s+Yes\b') {
                    $testSigningState = 'Yes'
                } else {
                    $testSigningState = 'No (or unset)'
                }
            } else {
                $testSigningState = ('bcdedit error ({0})' -f $bcdRes.ExitCode)
            }
        }
    }

    # 7. Active IPv4 adapters (read-only)
    $activeAdapterCount = 0
    try {
        $adapters = @(Get-NetAdapter -ErrorAction Stop | Where-Object {
            $_.Status -eq 'Up' -and $_.InterfaceDescription -notmatch 'Loopback|WireGuard'
        })
        $activeAdapterCount = $adapters.Count
    } catch {
        $activeAdapterCount = 0
    }

    return [PSCustomObject]@{
        ComputerName           = $env:COMPUTERNAME
        UserName               = ('{0}\{1}' -f $env:USERDOMAIN, $env:USERNAME)
        ProductName            = $productName
        DisplayVersion         = $displayVer
        BuildNumber            = $buildNum
        BuildFull              = $buildFull
        Is24H2OrLater          = $is24H2OrLater
        ExpectedInfRel         = $expectedInfRel
        ExpectedInstanceKey    = $expectedInstanceKey
        RepoRoot               = $repoRoot
        GitRevision            = $gitRev
        HoldfastRevision       = $holdfastRevision
        IsAdmin                = $isAdmin
        IsGuestVm              = $isGuestVm
        VmEvidence             = $vmEvidence
        ServiceExePath         = $ServiceExe
        ServiceExeExists       = $serviceExeExists
        RepoFallbackExe        = $repoFallbackExe
        ActiveExePath          = $activeExePath
        ServiceInstalled       = $serviceInstalled
        ServiceStatus          = $serviceStatus
        DataDirPath            = $DataDir
        DataDirExists          = (Test-Path -LiteralPath $DataDir)
        SystemDataDir          = $systemDataDir
        AmsiDllAvailable       = $amsiDllAvailable
        AmsiDllInstalledPath   = $installedAmsiDll
        AmsiDllBesideExe       = $amsiDllBesideExe
        AmsiRegistered         = $amsiRegistered
        AmsiFeatureBits        = $amsiFeatureBits
        WebShieldConfigPath    = $webShieldCfg
        WebShieldEnabled       = $webShieldEnabled
        ActiveAdapterCount     = $activeAdapterCount
        WireGuardInstalled     = $wireGuardInstalled
        VpnTunnelExists        = $vpnTunnelExists
        VpnConfigProvided      = $vpnConfigProvided
        VpnConfigExists        = $vpnConfigExists
        RepoInfPresent         = $repoInfPresent
        RepoCheckPkgPath       = $repoCheckPkg
        RepoCheckPkgPresent    = $repoCheckPkgPresent
        DriverPkgComplete      = $driverPkgComplete
        DriverPkgSummary       = $driverPkgSummary
        DriverRegistered       = $driverRegistered
        DriverInstanceLayoutOk = $driverInstanceLayoutOk
        FltmcPath              = $fltmcPath
        FltmcPresent           = $fltmcPresent
        DriverLoaded           = $driverLoaded
        DriverLoadedState      = $driverLoadedState
        TestSigningState       = $testSigningState
    }
}

# ---------------------------------------------------------------------------
# Checklist Coverage Mapping (PLAN.md Stage 2 + driver/README.md Steps 2-3)
# ---------------------------------------------------------------------------
function Get-ChecklistMapping {
    param([Parameter(Mandatory = $true)]$EnvInfo)

    $hasExe = -not [string]::IsNullOrEmpty($EnvInfo.ActiveExePath)
    $liveAllowed = (-not $script:EffectiveDryRun)

    # Dynamic live disposition per item based on current prerequisites
    $svcDisp = if (-not $liveAllowed) { 'Automated+Manual (DryRun: not executed)' } elseif (-not $hasExe) { 'Skipped (Holdfast exe not found)' } else { 'Automated + Manual (reboot)' }
    $amsiDisp = if (-not $liveAllowed) { 'Automated+Manual (DryRun: not executed)' } elseif (-not $hasExe -or -not $EnvInfo.AmsiDllAvailable) { 'Skipped (holdfast.exe or holdfast_amsi.dll missing)' } else { 'Automated + Manual (FeatureBits=2)' }
    $webDisp = if (-not $liveAllowed) { 'Automated+Manual (DryRun: not executed)' } elseif (-not $hasExe -or $EnvInfo.ActiveAdapterCount -eq 0) { 'Skipped (exe or active IPv4 adapter missing)' } else { 'Automated + Manual (alt DHCP/static & interrupted setup)' }
    $fwDisp = if (-not $liveAllowed) { 'Automated (DryRun: not executed)' } elseif (-not $hasExe) { 'Skipped (Holdfast exe not found)' } else { 'Automated' }
    $recDisp = if (-not $liveAllowed) { 'Automated+Manual (DryRun: not executed)' } elseif (-not $hasExe) { 'Skipped (Holdfast exe not found)' } else { 'Automated + Manual (unsigned-culprit kill & VSS cleanup)' }

    $vpnDisp = ''
    if ($SkipVpn) {
        $vpnDisp = 'Skipped (-SkipVpn)'
    } elseif (-not $EnvInfo.WireGuardInstalled) {
        $vpnDisp = 'Skipped (WireGuard for Windows not installed)'
    } elseif (-not $EnvInfo.VpnConfigExists) {
        $vpnDisp = 'Skipped (no test .conf supplied via -VpnConfig)'
    } elseif (-not $liveAllowed) {
        $vpnDisp = 'Automated+Manual (DryRun: not executed)'
    } else {
        $vpnDisp = 'Automated + Manual (real peer handshake & reboot)'
    }

    $optDisp = if (-not $liveAllowed) { 'Automated+Manual (DryRun: not executed)' } elseif (-not $hasExe) { 'Skipped (Holdfast exe not found)' } else { 'Automated + Manual (mintty hidden passphrase)' }

    $uninstDisp = ''
    if ($SkipUninstall) {
        $uninstDisp = 'Skipped (-SkipUninstall)'
    } elseif (-not $liveAllowed) {
        $uninstDisp = 'Automated+Manual (DryRun: not executed)'
    } elseif (-not $hasExe) {
        $uninstDisp = 'Skipped (Holdfast exe not found)'
    } else {
        $uninstDisp = 'Automated + Manual (post-uninstall reboot check)'
    }

    $drvDisp = ''
    if ($SkipDriver) {
        $drvDisp = 'Skipped (-SkipDriver)'
    } elseif (-not $EnvInfo.DriverRegistered) {
        if (-not $liveAllowed) {
            $drvDisp = 'Skipped/Manual (HoldfastMini not registered; offline INF check available)'
        } else {
            $drvDisp = 'Skipped (HoldfastMini not registered; install signed package first)'
        }
    } elseif (-not $liveAllowed) {
        $drvDisp = 'Automated+Manual (DryRun: not executed)'
    } else {
        $drvDisp = 'Automated + Manual (standard-user deny & Filter Verifier unload)'
    }

    return @(
        [PSCustomObject]@{
            Id          = 'S2-1'
            Item        = 'Service'
            Coverage    = 'Automated + Manual'
            Disposition = $svcDisp
            Automated   = 'Install/verify Running & AutoStart & failure restart; SYSTEM data dir; harmless marker quarantined once while user guard stands by; kill PID for SCM recovery; stop service & verify user guard handoff.'
            Manual      = 'Guest reboot persistence check; UAC acceptance if launched non-elevated.'
        },
        [PSCustomObject]@{
            Id          = 'S2-2'
            Item        = 'AMSI'
            Coverage    = 'Automated + Manual'
            Disposition = $amsiDisp
            Automated   = 'amsi install; verify HKLM Providers + CLSID keys; fresh PowerShell host allows benign script & blocks dynamically-built harmless marker; invalid-DLL install rejection preserves prior install; amsi uninstall + verify removal.'
            Manual      = 'Runtime missing-DLL load-failure host test; strict PPL/code-integrity (FeatureBits=2 requires signed DLL); optional WSH/VBA/.NET host checks.'
        },
        [PSCustomObject]@{
            Id          = 'S2-3'
            Item        = 'Web Shield'
            Coverage    = 'Automated + Manual'
            Disposition = $webDisp
            Automated   = 'Record baseline adapter GUIDs & IPv4 DNS (DHCP/static); web enable; verify 127.0.0.53/9.9.9.9 & web-shield.json; UDP probe (holdfast-probe.invalid), blocked domain (NXDOMAIN), permitted domain; web disable exact restore.'
            Manual      = 'Switching guest NIC between DHCP and static DNS; interrupted setup (mid-flight kill/reboot) recovery.'
        },
        [PSCustomObject]@{
            Id          = 'S2-4'
            Item        = 'Firewall'
            Coverage    = 'Automated'
            Disposition = $fwDisp
            Automated   = 'Record baseline rules + plant unrelated sentinel rule; add both directions (in/out) for disposable .exe; list; repeated add idempotency; restore removes rules; unblock & clear preserve unrelated sentinel rule.'
            Manual      = 'Optional live packet-drop test with a disposable network binary.'
        },
        [PSCustomObject]@{
            Id          = 'S2-5'
            Item        = 'Recovery (VSS & Canary)'
            Coverage    = 'Automated + Manual'
            Disposition = $recDisp
            Automated   = 'Create C:\ VSS snapshot with disposable folder; mutate files & plant .holdfast-prev; rollback restore; verify SHA-256 bytes & .holdfast-prev-2 versioning; tamper canary decoy & verify events.jsonl alert then restore decoy.'
            Manual      = 'Unsigned-culprit process kill test; removing disposable VSS snapshot after Holdfast uninstall or reverting guest checkpoint.'
        },
        [PSCustomObject]@{
            Id          = 'S2-6'
            Item        = 'VPN'
            Coverage    = 'Automated + Manual (Conditional)'
            Disposition = $vpnDisp
            Automated   = 'Requires WireGuard + -VpnConfig: capture baseline routes/DNS; vpn import + ACL check; vpn connect + service/routes/DNS check; vpn disconnect + baseline restoration + cleanup.'
            Manual      = 'Live handshake with reachable WireGuard server; persistence across guest reboot.'
        },
        [PSCustomObject]@{
            Id          = 'S2-7'
            Item        = 'Optimizer and vault'
            Coverage    = 'Automated + Manual'
            Disposition = $optDisp
            Automated   = 'Disposable HKCU Run + StartupApproved disable/enable round-trip; isolated temp dir 24h+ cleanup vs fresh/recent/locked/junction exclusions; isolated vault create, add, reload, wrong passphrase, 3-way concurrent add.'
            Manual      = 'Interactive hidden passphrase typing inside Git Bash mintty.'
        },
        [PSCustomObject]@{
            Id          = 'S2-8'
            Item        = 'Uninstall'
            Coverage    = 'Automated + Manual'
            Disposition = $uninstDisp
            Automated   = 'Run uninstall-service; verify Holdfast service removed, web-shield.json gone & baseline DNS restored, 0 Holdfast firewall rules, AMSI keys gone, VPN tunnel/config gone.'
            Manual      = 'Restart guest after uninstall and re-confirm clean baseline; delete running exe if left behind; revert checkpoint.'
        },
        [PSCustomObject]@{
            Id          = 'S3-2/3'
            Item        = 'Driver (README Steps 2-3)'
            Coverage    = 'Automated + Manual (Conditional)'
            Disposition = $drvDisp
            Automated   = 'Offline check-packages.ps1 INF parity; when HoldfastMini registered: fltmc load/filters/instances (Step 2), no-client scratch I/O, embedded fltlib.dll client single-connect, no self-recursion, Block/Allow/Timeout/InvalidVersion/Stalled(>75ms)/Disconnect (Step 3), fltmc unload cleanup.'
            Manual      = 'Step 1 cert trust & bcdedit testsigning + reboot; Step 2 INF/DiInstallDriver; Step 3 standard-user connect denial & Filter Verifier in-flight unload; Step 4 DiUninstallDriver & testsigning off.'
        }
    )
}

# ---------------------------------------------------------------------------
# Result Recording & Log Generation
# ---------------------------------------------------------------------------
function Add-CheckResult {
    param(
        [Parameter(Mandatory = $true)][string]$ItemId,
        [Parameter(Mandatory = $true)][string]$ChecklistItem,
        [Parameter(Mandatory = $true)][string]$SubCheck,
        [Parameter(Mandatory = $true)][ValidateSet('Automated', 'Manual', 'Skipped')][string]$Mode,
        [Parameter(Mandatory = $true)][ValidateSet('PASS', 'FAIL', 'SKIPPED', 'MANUAL', 'PLANNED')][string]$Status,
        [Parameter(Mandatory = $true)][string]$Expected,
        [Parameter(Mandatory = $true)][string]$Actual,
        [string]$FinalState = 'Unchanged'
    )

    $entry = [PSCustomObject]@{
        TimestampUtc  = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        ItemId        = $ItemId
        ChecklistItem = $ChecklistItem
        SubCheck      = $SubCheck
        Mode          = $Mode
        Status        = $Status
        Expected      = $Expected
        Actual        = $Actual
        FinalState    = $FinalState
    }
    [void]$script:Results.Add($entry)

    if (-not $script:EffectiveDryRun) {
        $tag = ('[{0}]' -f $Status).PadRight(9)
        Write-Output ('  {0} {1} / {2}: {3}' -f $tag, $ChecklistItem, $SubCheck, (Get-ShortText -Text $Actual -MaxLen 180))
    }
}

function Add-ManualAction {
    param(
        [Parameter(Mandatory = $true)][string]$ItemId,
        [Parameter(Mandatory = $true)][string]$Instruction
    )
    [void]$script:ManualActions.Add([PSCustomObject]@{
        ItemId      = $ItemId
        Instruction = $Instruction
    })
}

# Exit code for a finished run. Kept pure so tools/test-readiness.ps1 can test it.
function Get-ReadinessExitCode {
    param([int]$Failed, [int]$Open, [bool]$IsDryRun, [bool]$IsRelease)
    if ($Failed -gt 0) { return 1 }
    if (-not $IsRelease) { return 0 }
    if ($IsDryRun -or $Open -gt 0) { return 2 }
    return 0
}

function Get-RollupSummary {
    $orderedIds = @('S2-1', 'S2-2', 'S2-3', 'S2-4', 'S2-5', 'S2-6', 'S2-7', 'S2-8', 'S3-2/3')
    $names = @{
        'S2-1'   = '1. Service'
        'S2-2'   = '2. AMSI'
        'S2-3'   = '3. Web Shield'
        'S2-4'   = '4. Firewall'
        'S2-5'   = '5. Recovery (VSS & Canary)'
        'S2-6'   = '6. VPN'
        'S2-7'   = '7. Optimizer and vault'
        'S2-8'   = '8. Uninstall'
        'S3-2/3' = '9. Stage 3 Driver (Steps 2-3)'
    }

    $rows = @()
    foreach ($id in $orderedIds) {
        $items = @($script:Results | Where-Object { $_.ItemId -eq $id })
        $passCount = @($items | Where-Object { $_.Status -eq 'PASS' }).Count
        $failCount = @($items | Where-Object { $_.Status -eq 'FAIL' }).Count
        $skipCount = @($items | Where-Object { $_.Status -eq 'SKIPPED' }).Count
        $manCount = @($items | Where-Object { $_.Status -eq 'MANUAL' }).Count
        $planCount = @($items | Where-Object { $_.Status -eq 'PLANNED' }).Count

        # Per PLAN.md: leave a check open if any part of it was skipped (or failed/manual).
        $rollup = 'OPEN (NOT RUN)'
        $checkbox = '[ ]'
        if ($script:EffectiveDryRun) {
            $rollup = 'DRY-RUN'
            $checkbox = '[ ]'
        } elseif ($items.Count -eq 0) {
            $rollup = 'OPEN (NOT RUN)'
        } elseif ($failCount -gt 0) {
            $rollup = 'OPEN (FAIL)'
        } elseif ($passCount -gt 0 -and $skipCount -eq 0 -and $manCount -eq 0 -and $planCount -eq 0) {
            $rollup = 'CLOSED (PASS)'
            $checkbox = '[x]'
        } elseif ($passCount -gt 0) {
            $rollup = 'OPEN (PARTIAL)'
        } elseif ($skipCount -gt 0 -and $manCount -eq 0) {
            $rollup = 'OPEN (SKIPPED)'
        } else {
            $rollup = 'OPEN (MANUAL)'
        }

        $rows += [PSCustomObject]@{
            Id       = $id
            Box      = $checkbox
            Item     = $names[$id]
            Rollup   = $rollup
            Pass     = $passCount
            Fail     = $failCount
            Skipped  = $skipCount
            Manual   = $manCount
        }
    }
    return $rows
}

function Format-VerificationReport {
    param([Parameter(Mandatory = $true)]$EnvInfo)

    $sb = New-Object System.Text.StringBuilder
    [void]$sb.AppendLine('========================================================================')
    [void]$sb.AppendLine('Holdfast Guest Validation Report')
    [void]$sb.AppendLine('========================================================================')
    [void]$sb.AppendLine(('Run ID            : {0}' -f $script:RunId))
    [void]$sb.AppendLine(('Started UTC       : {0}' -f $script:StartedUtc))
    [void]$sb.AppendLine(('Updated UTC       : {0}' -f (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')))
    [void]$sb.AppendLine(('Mode              : {0}' -f $(if ($script:EffectiveDryRun) { 'DRY-RUN (read-only)' } else { 'LIVE (guest validation)' })))
    if ($script:DryRunReasons.Count -gt 0) {
        [void]$sb.AppendLine(('DryRun Reason(s)  : {0}' -f ($script:DryRunReasons -join '; ')))
    }
    [void]$sb.AppendLine(('Computer / User   : {0} ({1})' -f $EnvInfo.ComputerName, $EnvInfo.UserName))
    [void]$sb.AppendLine(('Windows Build     : {0} {1} (Build {2})' -f $EnvInfo.ProductName, $EnvInfo.DisplayVersion, $EnvInfo.BuildFull))
    [void]$sb.AppendLine(('Holdfast Revision : {0}' -f $EnvInfo.HoldfastRevision))
    [void]$sb.AppendLine(('Elevated (Admin)  : {0}' -f $EnvInfo.IsAdmin))
    [void]$sb.AppendLine(('Guest VM Check    : {0} — {1}' -f $EnvInfo.IsGuestVm, $EnvInfo.VmEvidence))
    [void]$sb.AppendLine(('Lock State        : {0}' -f $script:LockNote))
    [void]$sb.AppendLine(('ServiceExe        : {0} (Exists={1}, Active={2})' -f $EnvInfo.ServiceExePath, $EnvInfo.ServiceExeExists, $EnvInfo.ActiveExePath))
    [void]$sb.AppendLine(('DataDir           : {0} (Exists={1})' -f $EnvInfo.DataDirPath, $EnvInfo.DataDirExists))
    [void]$sb.AppendLine(('Holdfast Service  : Installed={0}, Status={1}' -f $EnvInfo.ServiceInstalled, $EnvInfo.ServiceStatus))
    [void]$sb.AppendLine(('AMSI              : DllAvailable={0}, Registered={1}, FeatureBits={2}' -f $EnvInfo.AmsiDllAvailable, $EnvInfo.AmsiRegistered, $EnvInfo.AmsiFeatureBits))
    [void]$sb.AppendLine(('Web Shield        : ConfigPresent={0}, ActiveIPv4Adapters={1}' -f $EnvInfo.WebShieldEnabled, $EnvInfo.ActiveAdapterCount))
    [void]$sb.AppendLine(('WireGuard / VPN   : Installed={0}, TunnelSvc={1}, VpnConfigExists={2}' -f $EnvInfo.WireGuardInstalled, $EnvInfo.VpnTunnelExists, $EnvInfo.VpnConfigExists))
    [void]$sb.AppendLine(('Stage 3 Driver    : ExpectedINF={0} ({1}), Registered={2}, Loaded={3}, TestSigning={4}' -f $EnvInfo.ExpectedInfRel, $EnvInfo.ExpectedInstanceKey, $EnvInfo.DriverRegistered, $EnvInfo.DriverLoadedState, $EnvInfo.TestSigningState))
    [void]$sb.AppendLine(('Driver Package    : {0}' -f $EnvInfo.DriverPkgSummary))
    [void]$sb.AppendLine('')

    [void]$sb.AppendLine('--- Checklist Rollup (check stays OPEN if any subcheck is FAIL/SKIPPED/MANUAL) ---')
    $rollup = Get-RollupSummary
    foreach ($r in $rollup) {
        [void]$sb.AppendLine(('{0} {1,-6} {2,-30} {3,-16} (pass={4}, fail={5}, skip={6}, manual={7})' -f $r.Box, $r.Id, $r.Item, $r.Rollup, $r.Pass, $r.Fail, $r.Skipped, $r.Manual))
    }
    [void]$sb.AppendLine('')

    [void]$sb.AppendLine('--- Detailed Check Results ---')
    foreach ($res in $script:Results) {
        [void]$sb.AppendLine(('[{0}] {1} | {2} :: {3} ({4})' -f $res.Status, $res.ItemId, $res.ChecklistItem, $res.SubCheck, $res.Mode))
        [void]$sb.AppendLine(('    Expected   : {0}' -f $res.Expected))
        [void]$sb.AppendLine(('    Actual     : {0}' -f $res.Actual))
        [void]$sb.AppendLine(('    FinalState : {0}' -f $res.FinalState))
        [void]$sb.AppendLine(('    TimeUtc    : {0}' -f $res.TimestampUtc))
    }
    [void]$sb.AppendLine('')

    [void]$sb.AppendLine('--- Remaining Manual Operator Steps ---')
    if ($script:ManualActions.Count -eq 0) {
        [void]$sb.AppendLine('  (none)')
    } else {
        $i = 1
        foreach ($m in $script:ManualActions) {
            [void]$sb.AppendLine(('  {0}. [{1}] {2}' -f $i, $m.ItemId, $m.Instruction))
            $i++
        }
    }
    return $sb.ToString()
}

function Save-VerificationLog {
    param([Parameter(Mandatory = $true)]$EnvInfo)
    if ($script:EffectiveDryRun) { return }
    if ([string]::IsNullOrWhiteSpace($script:EffectiveLogPath)) { return }
    $report = Format-VerificationReport -EnvInfo $EnvInfo
    Write-TextFileAtomic -Path $script:EffectiveLogPath -Content $report
}

# ---------------------------------------------------------------------------
# Pure-PowerShell Baseline Capture & DNS UDP Helper
# ---------------------------------------------------------------------------
function Get-NetworkDnsBaseline {
    $rows = @()
    $adapters = @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object {
        $_.Status -eq 'Up' -and $_.InterfaceDescription -notmatch 'Loopback|WireGuard'
    })
    foreach ($a in $adapters) {
        $regPath = ('HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{0}' -f $a.InterfaceGuid)
        $staticNs = ''
        try {
            $key = Get-Item -LiteralPath $regPath -ErrorAction Stop
            $val = $key.GetValue('NameServer', $null)
            if ($null -ne $val) { $staticNs = [string]$val }
        } catch {
            $staticNs = ''
        }
        $staticList = @()
        if (-not [string]::IsNullOrWhiteSpace($staticNs)) {
            $staticList = @($staticNs -split '[,\s]+' | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
        }
        $liveDns = @()
        try {
            $dnsObj = Get-DnsClientServerAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue
            if ($null -ne $dnsObj -and $null -ne $dnsObj.ServerAddresses) {
                $liveDns = @($dnsObj.ServerAddresses)
            }
        } catch { }
        $rows += [PSCustomObject]@{
            Guid       = [string]$a.InterfaceGuid
            Name       = [string]$a.Name
            IfIndex    = [int]$a.ifIndex
            Dhcp       = ($staticList.Count -eq 0)
            StaticDns  = $staticList
            LiveDns    = $liveDns
        }
    }
    return $rows
}

function Compare-DnsBaselines {
    param(
        [object[]]$Before,
        [object[]]$After
    )
    $diffs = @()
    foreach ($b in $Before) {
        $match = @($After | Where-Object { $_.Guid -eq $b.Guid }) | Select-Object -First 1
        if ($null -eq $match) {
            $diffs += ('Adapter {0} ({1}) disappeared' -f $b.Name, $b.Guid)
            continue
        }
        $bStatic = ($b.StaticDns -join ',')
        $aStatic = ($match.StaticDns -join ',')
        if ($b.Dhcp -ne $match.Dhcp -or $bStatic -ne $aStatic) {
            $diffs += ('Adapter {0} changed: before(dhcp={1}, static=[{2}]) vs after(dhcp={3}, static=[{4}])' -f $b.Name, $b.Dhcp, $bStatic, $match.Dhcp, $aStatic)
        }
    }
    return $diffs
}

function Send-DnsQueryUdp {
    param(
        [Parameter(Mandatory = $true)][string]$ServerIp,
        [Parameter(Mandatory = $true)][string]$Domain,
        [int]$Port = 53,
        [int]$TimeoutMs = 2500
    )
    $txId = Get-Random -Minimum 1 -Maximum 65535
    $pkt = New-Object System.Collections.Generic.List[byte]
    $pkt.Add([byte](($txId -shr 8) -band 0xFF))
    $pkt.Add([byte]($txId -band 0xFF))
    # Standard recursive query, QDCOUNT=1
    foreach ($b in @(0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)) {
        $pkt.Add([byte]$b)
    }
    $trimmed = $Domain.Trim().TrimEnd('.')
    foreach ($label in ($trimmed -split '\.')) {
        $lbytes = [System.Text.Encoding]::ASCII.GetBytes($label)
        $pkt.Add([byte]$lbytes.Length)
        foreach ($lb in $lbytes) { $pkt.Add($lb) }
    }
    $pkt.Add(0)
    # QTYPE=A (1), QCLASS=IN (1)
    foreach ($b in @(0x00, 0x01, 0x00, 0x01)) { $pkt.Add([byte]$b) }

    $udp = New-Object System.Net.Sockets.UdpClient
    try {
        $udp.Client.ReceiveTimeout = $TimeoutMs
        $udp.Client.SendTimeout = $TimeoutMs
        $udp.Connect($ServerIp, $Port)
        $queryBytes = $pkt.ToArray()
        [void]$udp.Send($queryBytes, $queryBytes.Length)
        $remoteEp = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)
        $reply = $udp.Receive([ref]$remoteEp)
        if ($reply.Length -lt 12) {
            return [PSCustomObject]@{ Success = $false; Rcode = -1; Error = 'Short DNS reply' }
        }
        $rxId = (([int]$reply[0]) -shl 8) -bor ([int]$reply[1])
        $isResp = (($reply[2] -band 0x80) -ne 0)
        if ($rxId -ne $txId -or -not $isResp) {
            return [PSCustomObject]@{ Success = $false; Rcode = -1; Error = 'Mismatched DNS TXID/QR' }
        }
        $rcode = [int]($reply[3] -band 0x0F)
        $ancount = (([int]$reply[6]) -shl 8) -bor ([int]$reply[7])
        return [PSCustomObject]@{ Success = $true; Rcode = $rcode; AnswerCount = $ancount; Error = '' }
    } catch {
        return [PSCustomObject]@{ Success = $false; Rcode = -1; AnswerCount = 0; Error = $_.Exception.Message }
    } finally {
        $udp.Close()
        $udp.Dispose()
    }
}

function Get-EventLogLineCount {
    param([Parameter(Mandatory = $true)][string]$EventsPath)
    if (-not (Test-Path -LiteralPath $EventsPath)) { return 0 }
    try {
        return @(Get-Content -LiteralPath $EventsPath -ErrorAction Stop).Count
    } catch {
        return 0
    }
}

function Get-NewEventLines {
    param(
        [Parameter(Mandatory = $true)][string]$EventsPath,
        [int]$StartLine
    )
    if (-not (Test-Path -LiteralPath $EventsPath)) { return @() }
    try {
        $all = @(Get-Content -LiteralPath $EventsPath -ErrorAction Stop)
        if ($all.Count -le $StartLine) { return @() }
        return @($all[$StartLine..($all.Count - 1)])
    } catch {
        return @()
    }
}

function Wait-UntilCondition {
    param(
        [Parameter(Mandatory = $true)][scriptblock]$Condition,
        [int]$TimeoutSeconds = 15,
        [int]$PollMs = 250
    )
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ((Get-Date) -lt $deadline) {
        if (& $Condition) { return $true }
        Start-Sleep -Milliseconds $PollMs
    }
    return (& $Condition)
}

function Get-FirewallRuleSnapshot {
    $allRules = @(Get-NetFirewallRule -ErrorAction SilentlyContinue)
    $hfNames = @()
    $nonHfCount = 0
    foreach ($r in $allRules) {
        if ($r.Group -eq $script:HOLDFAST_FW_GROUPING -and $r.DisplayName -like ($script:HOLDFAST_FW_PREFIX + '*')) {
            $hfNames += [string]$r.DisplayName
        } else {
            $nonHfCount++
        }
    }
    return [PSCustomObject]@{
        HoldfastRuleNames = @($hfNames | Sort-Object -Unique)
        NonHoldfastCount  = $nonHfCount
    }
}

function New-HoldfastTestFirewallPair {
    param([Parameter(Mandatory = $true)][string]$ProgramPath)
    $hash = Get-StringSha256Hex -Text $ProgramPath.ToLowerInvariant()
    $baseName = $script:HOLDFAST_FW_PREFIX + $hash
    $dirMap = @(
        @{ Num = 1; Label = 'Inbound' },
        @{ Num = 2; Label = 'Outbound' }
    )
    foreach ($d in $dirMap) {
        $name = ('{0}-{1}' -f $baseName, $d.Num)
        $existing = @(Get-NetFirewallRule -DisplayName $name -ErrorAction SilentlyContinue | Where-Object { $_.Group -eq $script:HOLDFAST_FW_GROUPING })
        if ($existing.Count -eq 0) {
            New-NetFirewallRule -DisplayName $name -Group $script:HOLDFAST_FW_GROUPING -Program $ProgramPath `
                -Direction $d.Label -Action Block -Profile Any -Enabled True | Out-Null
        }
    }
    return $baseName
}

function New-MarkerFileWithUniqueNonce {
    param(
        [Parameter(Mandatory = $true)][string]$ExePath,
        [Parameter(Mandatory = $true)][string]$TargetPath
    )
    $res = Invoke-HoldfastCli -ExePath $ExePath -ArgsList @('test-file', $TargetPath)
    if ($res.ExitCode -ne 0) {
        throw ("holdfast test-file failed (exit {0}): {1}" -f $res.ExitCode, (Get-ShortText -Text ($res.StdErr + ' ' + $res.StdOut)))
    }
    # Append a unique nonce after the marker so restoring one fixture never permanently whitelists future runs.
    # Built-in rule matches at offset 0.
    try {
        $suffix = (' ' + $script:RunId + '-' + ([Guid]::NewGuid().ToString('N').Substring(0, 8)))
        [System.IO.File]::AppendAllText($TargetPath, $suffix, (New-Object System.Text.UTF8Encoding($false)))
    } catch {
        # If the running guard quarantined it immediately before append, that is fine.
    }
}

# ---------------------------------------------------------------------------
# Stage 2 Check Implementations (Live Elevated Guest Mode Only)
# ---------------------------------------------------------------------------
function Invoke-Stage2ServiceChecks {
    param(
        [Parameter(Mandatory = $true)]$EnvInfo,
        [Parameter(Mandatory = $true)][string]$RunTemp
    )
    $id = 'S2-1'
    $name = '1. Service'
    Write-Output ''
    Write-Output ('[Stage 2] {0}' -f $name)

    if ([string]::IsNullOrEmpty($EnvInfo.ActiveExePath)) {
        Add-CheckResult -ItemId $id -ChecklistItem $name -SubCheck 'Prerequisites' -Mode Skipped -Status SKIPPED `
            -Expected 'Holdfast executable present' -Actual 'Neither ServiceExe nor repo binary found' -FinalState 'Unchanged'
        return
    }

    $exe = $EnvInfo.ActiveExePath
    $baselineSvc = Get-Service -Name $script:HOLDFAST_SERVICE_NAME -ErrorAction SilentlyContinue
    $baselineInstalled = ($null -ne $baselineSvc)
    $baselineRunning = ($baselineInstalled -and $baselineSvc.Status -eq 'Running')
    $sysEvents = Join-Path $EnvInfo.SystemDataDir 'events.jsonl'

    # 1a. Install / Start / AutoStart / Failure Recovery config
    try {
        if (-not $baselineInstalled) {
            $inst = Invoke-HoldfastCli -ExePath $exe -ArgsList @('install-service')
            if ($inst.ExitCode -ne 0) {
                Add-CheckResult -ItemId $id -ChecklistItem $name -SubCheck 'Install and start service' -Mode Automated -Status FAIL `
                    -Expected 'install-service exits 0 and starts Holdfast service' `
                    -Actual ('Exit {0}: {1}' -f $inst.ExitCode, (Get-ShortText -Text ($inst.StdErr + ' ' + $inst.StdOut))) `
                    -FinalState 'Service install failed'
                return
            }
        } elseif (-not $baselineRunning) {
            Start-Service -Name $script:HOLDFAST_SERVICE_NAME -ErrorAction Stop
        }

        $svcNow = Get-CimInstance -ClassName Win32_Service -Filter ("Name='{0}'" -f $script:HOLDFAST_SERVICE_NAME) -ErrorAction Stop
        $qfail = Invoke-ExternalProcess -FilePath (Join-Path $env:SystemRoot 'System32\sc.exe') -Arguments ('qfailure {0}' -f $script:HOLDFAST_SERVICE_NAME)
        $hasRestartAction = ($qfail.ExitCode -eq 0 -and $qfail.StdOut -match 'RESTART')
        $inProgramFiles = ($svcNow.PathName -like ('*{0}\Holdfast\holdfast.exe*' -f $env:ProgramFiles))
        $ok1a = ($svcNow.State -eq 'Running' -and $svcNow.StartMode -eq 'Auto' -and $inProgramFiles -and $hasRestartAction)

        Add-CheckResult -ItemId $id -ChecklistItem $name -SubCheck 'Install, Running, AutoStart & failure config' -Mode Automated `
            -Status $(if ($ok1a) { 'PASS' } else { 'FAIL' }) `
            -Expected 'State=Running, StartMode=Auto, Path in Program Files\Holdfast, RESTART failure action' `
            -Actual ('State={0}, StartMode={1}, PathName={2}, RestartConfigured={3}' -f $svcNow.State, $svcNow.StartMode, $svcNow.PathName, $hasRestartAction) `
            -FinalState 'Holdfast service running for Stage 2 checks'
    } catch {
        Add-CheckResult -ItemId $id -ChecklistItem $name -SubCheck 'Install, Running, AutoStart & failure config' -Mode Automated -Status FAIL `
            -Expected 'Service running and configured' -Actual $_.Exception.Message -FinalState 'Error'
        return
    }

    # 1b. SYSTEM profile definitions & events + single marker quarantine while user guard stands by
    $userGuardProc = $null
    $userGuardData = Join-Path $RunTemp 'user-guard-standby-data'
    $userGuardStop = Join-Path $userGuardData 'guard.stop'
    $markerDir = Join-Path (Join-Path $env:USERPROFILE 'Downloads') ('hf-verify-' + $script:RunId)
    $marker1 = Join-Path $markerDir 'svc-marker-1.txt'
    $marker2 = Join-Path $markerDir 'user-handoff-marker-2.txt'
    try {
        New-Item -ItemType Directory -Path $userGuardData -Force | Out-Null
        New-Item -ItemType Directory -Path $markerDir -Force | Out-Null

        # Check SYSTEM data dir created and separate from user data dir
        $sysDirReady = Wait-UntilCondition -Condition { Test-Path -LiteralPath $sysEvents } -TimeoutSeconds 10
        $sysRules = Join-Path $EnvInfo.SystemDataDir 'rules.bin'
        $sysRulesPresent = Test-Path -LiteralPath $sysRules
        Add-CheckResult -ItemId $id -ChecklistItem $name -SubCheck 'Service own definitions & data dir' -Mode Automated `
            -Status $(if ($sysDirReady) { 'PASS' } else { 'FAIL' }) `
            -Expected 'SYSTEM profile Holdfast data dir active with events.jsonl (and rules.bin when online)' `
            -Actual ('SystemDataDir={0}, events.jsonl={1}, rules.bin={2}' -f $EnvInfo.SystemDataDir, $sysDirReady, $sysRulesPresent) `
            -FinalState 'Observed'

        # Start an isolated per-user guard process while service is running to test standby
        $ugPsi = New-Object System.Diagnostics.ProcessStartInfo
        $ugPsi.FileName = $EnvInfo.ServiceExePath
        if (-not (Test-Path -LiteralPath $ugPsi.FileName)) { $ugPsi.FileName = $exe }
        $ugPsi.Arguments = 'guard'
        $ugPsi.UseShellExecute = $false
        $ugPsi.CreateNoWindow = $true
        $ugPsi.EnvironmentVariables['HOLDFAST_DATA'] = $userGuardData
        $userGuardProc = [System.Diagnostics.Process]::Start($ugPsi)
        Start-Sleep -Seconds 2

        $sysBefore = Get-EventLogLineCount -EventsPath $sysEvents
        $ugEventsPath = Join-Path $userGuardData 'events.jsonl'
        $ugBefore = Get-EventLogLineCount -EventsPath $ugEventsPath

        New-MarkerFileWithUniqueNonce -ExePath $ugPsi.FileName -TargetPath $marker1
        $gone1 = Wait-UntilCondition -Condition { -not (Test-Path -LiteralPath $marker1) } -TimeoutSeconds 15
        Start-Sleep -Seconds 1
        $sysNew = @(Get-NewEventLines -EventsPath $sysEvents -StartLine $sysBefore)
        $ugNew = @(Get-NewEventLines -EventsPath $ugEventsPath -StartLine $ugBefore)
        $sysQuarantined = @($sysNew | Where-Object { $_ -match 'Quarantined' -and $_ -match 'svc-marker-1\.txt' }).Count
        $ugQuarantined = @($ugNew | Where-Object { $_ -match 'Quarantined' -and $_ -match 'svc-marker-1\.txt' }).Count

        $okStandby = ($gone1 -and $sysQuarantined -eq 1 -and $ugQuarantined -eq 0)
        Add-CheckResult -ItemId $id -ChecklistItem $name -SubCheck 'Service handles marker once while user guard stands by' -Mode Automated `
            -Status $(if ($okStandby) { 'PASS' } else { 'FAIL' }) `
            -Expected 'Marker disappears; service logs 1 quarantine; user guard logs 0 quarantines (stands by)' `
            -Actual ('MarkerGone={0}, ServiceQuarantineHits={1}, UserGuardQuarantineHits={2}' -f $gone1, $sysQuarantined, $ugQuarantined) `
            -FinalState 'Disposable marker quarantined by service'

        # 1c. Recovery after interruption (kill service process, wait for SCM auto-restart)
        $svcCimBefore = Get-CimInstance -ClassName Win32_Service -Filter ("Name='{0}'" -f $script:HOLDFAST_SERVICE_NAME)
        $oldPid = [int]$svcCimBefore.ProcessId
        if ($oldPid -gt 0) {
            Stop-Process -Id $oldPid -Force -ErrorAction Stop
            $recovered = Wait-UntilCondition -Condition {
                $s = Get-CimInstance -ClassName Win32_Service -Filter ("Name='{0}'" -f $script:HOLDFAST_SERVICE_NAME) -ErrorAction SilentlyContinue
                return ($null -ne $s -and $s.State -eq 'Running' -and [int]$s.ProcessId -gt 0 -and [int]$s.ProcessId -ne $oldPid)
            } -TimeoutSeconds 25 -PollMs 500
            $svcCimAfter = Get-CimInstance -ClassName Win32_Service -Filter ("Name='{0}'" -f $script:HOLDFAST_SERVICE_NAME)
            Add-CheckResult -ItemId $id -ChecklistItem $name -SubCheck 'SCM recovery after abrupt process termination' -Mode Automated `
                -Status $(if ($recovered) { 'PASS' } else { 'FAIL' }) `
                -Expected ('Service auto-restarts within 25s with a new PID (old PID {0})' -f $oldPid) `
                -Actual ('Recovered={0}, State={1}, NewPID={2}' -f $recovered, $svcCimAfter.State, $svcCimAfter.ProcessId) `
                -FinalState 'Service running after recovery'
        } else {
            Add-CheckResult -ItemId $id -ChecklistItem $name -SubCheck 'SCM recovery after abrupt process termination' -Mode Automated -Status FAIL `
                -Expected 'Running service has non-zero PID' -Actual 'ProcessId was 0' -FinalState 'Unexpected'
        }

        # 1d. Handoff to user guard when service stops
        Stop-Service -Name $script:HOLDFAST_SERVICE_NAME -ErrorAction Stop
        [void](Wait-UntilCondition -Condition {
            $s = Get-Service -Name $script:HOLDFAST_SERVICE_NAME -ErrorAction SilentlyContinue
            return ($null -ne $s -and $s.Status -eq 'Stopped')
        } -TimeoutSeconds 15)
        Start-Sleep -Seconds 1

        $ugBefore2 = Get-EventLogLineCount -EventsPath $ugEventsPath
        New-MarkerFileWithUniqueNonce -ExePath $ugPsi.FileName -TargetPath $marker2
        $gone2 = Wait-UntilCondition -Condition { -not (Test-Path -LiteralPath $marker2) } -TimeoutSeconds 15
        Start-Sleep -Seconds 1
        $ugNew2 = @(Get-NewEventLines -EventsPath $ugEventsPath -StartLine $ugBefore2)
        $ugHandedOff = @($ugNew2 | Where-Object { $_ -match 'Quarantined' -and $_ -match 'user-handoff-marker-2\.txt' }).Count

        Add-CheckResult -ItemId $id -ChecklistItem $name -SubCheck 'Handoff to user guard when service stops' -Mode Automated `
            -Status $(if ($gone2 -and $ugHandedOff -ge 1) { 'PASS' } else { 'FAIL' }) `
            -Expected 'With service stopped, user guard takes over and quarantines marker-2' `
            -Actual ('Marker2Gone={0}, UserGuardQuarantineHits={1}' -f $gone2, $ugHandedOff) `
            -FinalState 'Restoring Holdfast service to Running'
    } catch {
        Add-CheckResult -ItemId $id -ChecklistItem $name -SubCheck 'Service standby/recovery/handoff' -Mode Automated -Status FAIL `
            -Expected 'All service lifecycle checks pass' -Actual $_.Exception.Message -FinalState 'Cleaning up'
    } finally {
        # Stop isolated user guard cleanly
        try {
            if (Test-Path -LiteralPath $userGuardData) {
                [System.IO.File]::WriteAllText($userGuardStop, '')
            }
            if ($null -ne $userGuardProc -and -not $userGuardProc.HasExited) {
                if (-not $userGuardProc.WaitForExit(10000)) {
                    $userGuardProc.Kill()
                }
            }
        } catch { }
        if ($null -ne $userGuardProc) { $userGuardProc.Dispose() }
        Remove-DisposablePath -Path $markerDir
        # Ensure service is running for subsequent Stage 2 checks (Web Shield, Recovery/Canary)
        try {
            $svcEnd = Get-Service -Name $script:HOLDFAST_SERVICE_NAME -ErrorAction SilentlyContinue
            if ($null -ne $svcEnd -and $svcEnd.Status -ne 'Running') {
                Start-Service -Name $script:HOLDFAST_SERVICE_NAME -ErrorAction SilentlyContinue
            }
        } catch { }
    }

    # 1e. Manual guest restart persistence step
    Add-CheckResult -ItemId $id -ChecklistItem $name -SubCheck 'Guest restart persistence' -Mode Manual -Status MANUAL `
        -Expected 'After guest reboot, Holdfast service starts automatically and loads definitions' `
        -Actual 'Requires human guest restart; cannot reboot mid-script.' `
        -FinalState 'Open until verified post-reboot'
    Add-ManualAction -ItemId $id -Instruction 'Restart the guest VM, then verify `(Get-Service Holdfast).Status -eq "Running"` and confirm SYSTEM events.jsonl logs startup.'
}

function Invoke-Stage2AmsiChecks {
    param(
        [Parameter(Mandatory = $true)]$EnvInfo,
        [Parameter(Mandatory = $true)][string]$RunTemp
    )
    $id = 'S2-2'
    $name = '2. AMSI'
    Write-Output ''
    Write-Output ('[Stage 2] {0}' -f $name)

    if ([string]::IsNullOrEmpty($EnvInfo.ActiveExePath) -or -not $EnvInfo.AmsiDllAvailable) {
        Add-CheckResult -ItemId $id -ChecklistItem $name -SubCheck 'Prerequisites' -Mode Skipped -Status SKIPPED `
            -Expected 'holdfast.exe and companion holdfast_amsi.dll present' `
            -Actual ('ActiveExe={0}, AmsiDllAvailable={1}' -f $EnvInfo.ActiveExePath, $EnvInfo.AmsiDllAvailable) `
            -FinalState 'Unchanged'
        return
    }

    # Prefer the executable that sits beside holdfast_amsi.dll if ServiceExe does not have it yet
    $exe = $EnvInfo.ActiveExePath
    if (-not (Test-Path -LiteralPath $EnvInfo.AmsiDllInstalledPath) -and -not [string]::IsNullOrEmpty($EnvInfo.AmsiDllBesideExe)) {
        $besideDir = Split-Path -Path $EnvInfo.AmsiDllBesideExe -Parent
        $besideExe = Join-Path $besideDir 'holdfast.exe'
        if (Test-Path -LiteralPath $besideExe) { $exe = $besideExe }
    }

    $baselineInstalled = $EnvInfo.AmsiRegistered
    $psExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $provKey = ('HKLM:\SOFTWARE\Microsoft\AMSI\Providers\{0}' -f $script:HOLDFAST_AMSI_CLSID)
    $inprocKey = ('HKLM:\SOFTWARE\Classes\CLSID\{0}\InprocServer32' -f $script:HOLDFAST_AMSI_CLSID)
    $marker = Get-HarmlessMarkerText
    $userEvents = Join-Path $EnvInfo.DataDirPath 'events.jsonl'

    try {
        # 2a. Register AMSI provider
        $inst = Invoke-HoldfastCli -ExePath $exe -ArgsList @('amsi', 'install')
        $statusRes = Invoke-HoldfastCli -ExePath $exe -ArgsList @('amsi', 'status')
        $regOk = (Test-RegistryKeyExists -RegistryPath $provKey) -and (Test-RegistryKeyExists -RegistryPath $inprocKey) -and (Test-Path -LiteralPath $EnvInfo.AmsiDllInstalledPath)
        $ok2a = ($inst.ExitCode -eq 0 -and $regOk -and $statusRes.StdOut -match 'installed')
        Add-CheckResult -ItemId $id -ChecklistItem $name -SubCheck 'Register AMSI provider' -Mode Automated `
            -Status $(if ($ok2a) { 'PASS' } else { 'FAIL' }) `
            -Expected 'amsi install exits 0, HKLM Providers + CLSID\InprocServer32 + holdfast_amsi.dll present' `
            -Actual ('Exit={0}, RegAndDll={1}, FeatureBits={2}, Status={3}' -f $inst.ExitCode, $regOk, $EnvInfo.AmsiFeatureBits, (Get-ShortText -Text $statusRes.StdOut)) `
            -FinalState 'Registered for host test'

        if ($ok2a) {
            # 2b. Fresh PowerShell host: benign script allowed + harmless marker blocked
            $benign = Invoke-ExternalProcess -FilePath $psExe -Arguments '-NoProfile -NonInteractive -Command "Write-Output ''holdfast-amsi-benign-ok''"' -TimeoutMs 20000
            $benignOk = ($benign.ExitCode -eq 0 -and $benign.StdOut -match 'holdfast-amsi-benign-ok')

            $evBefore = Get-EventLogLineCount -EventsPath $userEvents
            $cmdArg = ('-NoProfile -NonInteractive -Command "Write-Output ''{0}''"' -f $marker)
            $blockedRes = Invoke-ExternalProcess -FilePath $psExe -Arguments $cmdArg -TimeoutMs 20000
            $blockedText = ($blockedRes.StdErr + ' ' + $blockedRes.StdOut)
            $wasBlocked = ($blockedRes.ExitCode -ne 0 -or $blockedText -match 'malicious content|blocked by your antivirus')
            $evNew = @(Get-NewEventLines -EventsPath $userEvents -StartLine $evBefore)
            $loggedAmsi = @($evNew | Where-Object { $_ -match 'AMSI blocked' }).Count -gt 0

            $strictFeatureBits = ($EnvInfo.AmsiFeatureBits -eq '2')
            if ($strictFeatureBits -and -not $wasBlocked) {
                Add-CheckResult -ItemId $id -ChecklistItem $name -SubCheck 'Real PowerShell host benign & marker scan' -Mode Skipped -Status SKIPPED `
                    -Expected 'Real PowerShell host invokes Holdfast AMSI provider' `
                    -Actual ('BenignOk={0}, Blocked={1}; AMSI FeatureBits=2 rejects unsigned holdfast_amsi.dll.' -f $benignOk, $wasBlocked) `
                    -FinalState 'Requires signed DLL under FeatureBits=2'
            } else {
                Add-CheckResult -ItemId $id -ChecklistItem $name -SubCheck 'Real PowerShell host benign & marker scan' -Mode Automated `
                    -Status $(if ($benignOk -and $wasBlocked) { 'PASS' } else { 'FAIL' }) `
                    -Expected 'Benign script outputs token (exit 0); harmless marker is blocked by AMSI host (and logged)' `
                    -Actual ('BenignOk={0}, MarkerBlocked={1}, LoggedInEvents={2}, Output={3}' -f $benignOk, $wasBlocked, $loggedAmsi, (Get-ShortText -Text $blockedText)) `
                    -FinalState 'Tested in fresh PowerShell host'
            }

            # 2c. Provider load failure handling: validate invalid-DLL rejection and document host resilience
            $badDir = Join-Path $RunTemp 'amsi-bad-dll'
            New-Item -ItemType Directory -Path $badDir -Force | Out-Null
            $badExe = Join-Path $badDir 'holdfast.exe'
            $badDll = Join-Path $badDir 'holdfast_amsi.dll'
            Copy-Item -LiteralPath $exe -Destination $badExe -Force
            [System.IO.File]::WriteAllText($badDll, 'not-a-valid-pe64-dll', (New-Object System.Text.UTF8Encoding($false)))
            $badInst = Invoke-HoldfastCli -ExePath $badExe -ArgsList @('amsi', 'install')
            $stillGood = (Test-RegistryKeyExists -RegistryPath $provKey) -and (Test-Path -LiteralPath $EnvInfo.AmsiDllInstalledPath)
            $badRejected = ($badInst.ExitCode -ne 0 -and $stillGood)
            Add-CheckResult -ItemId $id -ChecklistItem $name -SubCheck 'Provider invalid-DLL rejection & intact prior install' -Mode Automated `
                -Status $(if ($badRejected) { 'PASS' } else { 'FAIL' }) `
                -Expected 'Installing an invalid/corrupt provider DLL fails cleanly without breaking the working registration' `
                -Actual ('Exit={0}, PriorInstallIntact={1}, Msg={2}' -f $badInst.ExitCode, $stillGood, (Get-ShortText -Text ($badInst.StdErr + ' ' + $badInst.StdOut))) `
                -FinalState 'Working AMSI install preserved'
        }

        # 2d. Clean unregistration
        $uninst = Invoke-HoldfastCli -ExePath $exe -ArgsList @('amsi', 'uninstall')
        $keysGone = (-not (Test-RegistryKeyExists -RegistryPath $provKey)) -and (-not (Test-RegistryKeyExists -RegistryPath ('HKLM:\SOFTWARE\Classes\CLSID\{0}' -f $script:HOLDFAST_AMSI_CLSID)))
        $postUninst = Invoke-ExternalProcess -FilePath $psExe -Arguments ('-NoProfile -NonInteractive -Command "Write-Output ''{0}''"' -f $marker) -TimeoutMs 20000
        $unblockedAfter = ($postUninst.ExitCode -eq 0 -and $postUninst.StdOut -match [Regex]::Escape($marker))
        Add-CheckResult -ItemId $id -ChecklistItem $name -SubCheck 'Clean unregistration' -Mode Automated `
            -Status $(if ($uninst.ExitCode -eq 0 -and $keysGone -and $unblockedAfter) { 'PASS' } else { 'FAIL' }) `
            -Expected 'amsi uninstall removes registry keys and fresh PowerShell host no longer blocks harmless marker' `
            -Actual ('Exit={0}, KeysGone={1}, PostUninstallAllowed={2}' -f $uninst.ExitCode, $keysGone, $unblockedAfter) `
            -FinalState $(if ($baselineInstalled) { 'Will re-enable to match baseline' } else { 'Unregistered (matches baseline)' })
    } catch {
        Add-CheckResult -ItemId $id -ChecklistItem $name -SubCheck 'AMSI suite' -Mode Automated -Status FAIL `
            -Expected 'AMSI lifecycle completes cleanly' -Actual $_.Exception.Message -FinalState 'Restoring baseline'
    } finally {
        if ($baselineInstalled) {
            try { [void](Invoke-HoldfastCli -ExePath $exe -ArgsList @('amsi', 'install')) } catch { }
        } else {
            try {
                if (Test-RegistryKeyExists -RegistryPath $provKey) {
                    [void](Invoke-HoldfastCli -ExePath $exe -ArgsList @('amsi', 'uninstall'))
                }
            } catch { }
        }
    }

    Add-CheckResult -ItemId $id -ChecklistItem $name -SubCheck 'Signed-DLL strict FeatureBits=2 & non-PS hosts' -Mode Manual -Status MANUAL `
        -Expected 'Unsigned DLL loads on default Windows; strict FeatureBits=2 requires Authenticode signing' `
        -Actual 'Manual check for strict FeatureBits=2 or optional WSH/VBA/.NET hosts.' `
        -FinalState 'Documented for operator'
    Add-ManualAction -ItemId $id -Instruction 'Optional: verify AMSI in a second host (cscript/wscript) and note that FeatureBits=2 requires an Authenticode-signed holdfast_amsi.dll.'
}

function Invoke-Stage2WebShieldChecks {
    param(
        [Parameter(Mandatory = $true)]$EnvInfo,
        [Parameter(Mandatory = $true)][string]$RunTemp
    )
    $id = 'S2-3'
    $name = '3. Web Shield'
    Write-Output ''
    Write-Output ('[Stage 2] {0}' -f $name)

    if ([string]::IsNullOrEmpty($EnvInfo.ActiveExePath) -or $EnvInfo.ActiveAdapterCount -eq 0) {
        Add-CheckResult -ItemId $id -ChecklistItem $name -SubCheck 'Prerequisites' -Mode Skipped -Status SKIPPED `
            -Expected 'Holdfast executable and at least one active IPv4 adapter' `
            -Actual ('ActiveExe={0}, ActiveIPv4Adapters={1}' -f $EnvInfo.ActiveExePath, $EnvInfo.ActiveAdapterCount) `
            -FinalState 'Unchanged'
        return
    }

    $exe = $EnvInfo.ActiveExePath
    $wasEnabled = $EnvInfo.WebShieldEnabled
    $baseline = @(Get-NetworkDnsBaseline)
    $modeList = @($baseline | ForEach-Object {
        $m = if ($_.Dhcp) { 'DHCP' } else { 'Static(' + ($_.StaticDns -join ',') + ')' }
        ('{0}[{1}]={2}' -f $_.Name, $_.Guid, $m)
    })
    Add-CheckResult -ItemId $id -ChecklistItem $name -SubCheck 'Record baseline adapter identity & IPv4 DNS' -Mode Automated -Status PASS `
        -Expected 'Capture active adapter GUIDs, names, DHCP vs static DNS' `
        -Actual ($modeList -join '; ') `
        -FinalState 'Baseline recorded'

    # Find a sample blocked domain from SYSTEM or user domains.txt
    $sampleBlocked = ''
    foreach ($candPath in @((Join-Path $EnvInfo.SystemDataDir 'domains.txt'), (Join-Path $EnvInfo.DataDirPath 'domains.txt'))) {
        try {
            if (-not (Test-Path -LiteralPath $candPath)) { continue }
            $firstDom = Get-Content -LiteralPath $candPath -TotalCount 200 | Where-Object {
                $t = $_.Trim()
                (-not [string]::IsNullOrWhiteSpace($t)) -and (-not $t.StartsWith('#')) -and ($t -match '^[a-zA-Z0-9.-]+\.[a-zA-Z0-9-]+$')
            } | Select-Object -First 1
            if (-not [string]::IsNullOrWhiteSpace($firstDom)) {
                $sampleBlocked = $firstDom.Trim()
                break
            }
        } catch { }
    }

    try {
        # 3a. Enable Web Shield
        $en = Invoke-HoldfastCli -ExePath $exe -ArgsList @('web', 'enable')
        Start-Sleep -Seconds 2
        $cfgExists = Test-Path -LiteralPath $EnvInfo.WebShieldConfigPath
        $afterEnable = @(Get-NetworkDnsBaseline)
        $switchedAll = $true
        foreach ($a in $afterEnable) {
            if (($a.StaticDns -notcontains $script:HOLDFAST_WEB_LISTEN_IP) -or ($a.StaticDns -notcontains $script:HOLDFAST_WEB_FALLBACK_DNS)) {
                $switchedAll = $false
            }
        }
        $st = Invoke-HoldfastCli -ExePath $exe -ArgsList @('web', 'status')
        Add-CheckResult -ItemId $id -ChecklistItem $name -SubCheck 'Enable Web Shield & switch adapter DNS' -Mode Automated `
            -Status $(if ($en.ExitCode -eq 0 -and $cfgExists -and $switchedAll) { 'PASS' } else { 'FAIL' }) `
            -Expected 'web enable exits 0, web-shield.json persisted, adapters set to 127.0.0.53 and 9.9.9.9' `
            -Actual ('Exit={0}, ConfigExists={1}, AllAdaptersSwitched={2}, Status={3}' -f $en.ExitCode, $cfgExists, $switchedAll, (Get-ShortText -Text $st.StdOut)) `
            -FinalState 'Web Shield temporarily enabled'

        # 3b. Probe listener + blocked domain + permitted domain
        $probeRes = Send-DnsQueryUdp -ServerIp $script:HOLDFAST_WEB_LISTEN_IP -Domain $script:HOLDFAST_WEB_PROBE_NAME
        $blockedMsg = 'no domains.txt sample found'
        $blockedOk = $false
        if (-not [string]::IsNullOrEmpty($sampleBlocked)) {
            $bRes = Send-DnsQueryUdp -ServerIp $script:HOLDFAST_WEB_LISTEN_IP -Domain $sampleBlocked
            $blockedOk = ($bRes.Success -and $bRes.Rcode -eq 3)
            $blockedMsg = ('domain={0} -> Success={1}, RCODE={2} (expect 3/NXDOMAIN)' -f $sampleBlocked, $bRes.Success, $bRes.Rcode)
        }
        $permRes = Send-DnsQueryUdp -ServerIp $script:HOLDFAST_WEB_LISTEN_IP -Domain 'example.com' -TimeoutMs 3500
        $permOk = ($permRes.Success -and $permRes.Rcode -eq 0)

        if (-not $probeRes.Success) {
            Add-CheckResult -ItemId $id -ChecklistItem $name -SubCheck 'DNS probe, blocked domain & permitted lookup' -Mode Automated -Status FAIL `
                -Expected '127.0.0.53 answers probe (RCODE 0), blocked domain (NXDOMAIN/3), permitted domain (NOERROR/0)' `
                -Actual ('Probe failed: {0} (check that Holdfast service/guard is running)' -f $probeRes.Error) `
                -FinalState 'Will disable Web Shield next'
        } elseif ([string]::IsNullOrEmpty($sampleBlocked) -or $probeRes.Rcode -eq 5) {
            Add-CheckResult -ItemId $id -ChecklistItem $name -SubCheck 'DNS probe, blocked domain & permitted lookup' -Mode Skipped -Status SKIPPED `
                -Expected 'Domain blocklist loaded so blocked domain returns NXDOMAIN' `
                -Actual ('Probe RCODE={0} (5=REFUSED/empty list); blocked check skipped ({1}); example.com RCODE={2}' -f $probeRes.Rcode, $blockedMsg, $permRes.Rcode) `
                -FinalState 'Run holdfast update in guest to populate domains.txt'
        } else {
            Add-CheckResult -ItemId $id -ChecklistItem $name -SubCheck 'DNS probe, blocked domain & permitted lookup' -Mode Automated `
                -Status $(if ($probeRes.Rcode -eq 0 -and $blockedOk -and $permOk) { 'PASS' } else { 'FAIL' }) `
                -Expected 'Probe RCODE=0, blocked domain RCODE=3 (NXDOMAIN), permitted example.com RCODE=0 (NOERROR)' `
                -Actual ('ProbeRCODE={0}; {1}; example.com Success={2} RCODE={3} ({4})' -f $probeRes.Rcode, $blockedMsg, $permRes.Success, $permRes.Rcode, $permRes.Error) `
                -FinalState 'Will disable Web Shield next'
        }

        # 3c. Disable Web Shield & verify exact restoration
        $dis = Invoke-HoldfastCli -ExePath $exe -ArgsList @('web', 'disable')
        $cfgGone = -not (Test-Path -LiteralPath $EnvInfo.WebShieldConfigPath)
        $afterDisable = @(Get-NetworkDnsBaseline)
        $diffs = @(Compare-DnsBaselines -Before $baseline -After $afterDisable)
        $okRestore = ($dis.ExitCode -eq 0 -and $cfgGone -and $diffs.Count -eq 0)
        Add-CheckResult -ItemId $id -ChecklistItem $name -SubCheck 'Disable Web Shield & exact DNS restoration' -Mode Automated `
            -Status $(if ($okRestore) { 'PASS' } else { 'FAIL' }) `
            -Expected 'web disable exits 0, web-shield.json deleted, adapter DHCP/static DNS matches baseline exactly' `
            -Actual ('Exit={0}, ConfigGone={1}, Diffs={2}' -f $dis.ExitCode, $cfgGone, $(if ($diffs.Count -eq 0) { 'none' } else { $diffs -join '; ' })) `
            -FinalState 'Baseline DNS restored'
    } catch {
        Add-CheckResult -ItemId $id -ChecklistItem $name -SubCheck 'Web Shield suite' -Mode Automated -Status FAIL `
            -Expected 'Web Shield enable/probe/disable completes' -Actual $_.Exception.Message -FinalState 'Attempting restore'
    } finally {
        if (-not $wasEnabled -and (Test-Path -LiteralPath $EnvInfo.WebShieldConfigPath)) {
            try { [void](Invoke-HoldfastCli -ExePath $exe -ArgsList @('web', 'disable')) } catch { }
        }
    }

    # 3d. Manual alternate DHCP/static mode & interrupted setup
    $testedDhcp = @($baseline | Where-Object { $_.Dhcp }).Count -gt 0
    $testedStatic = @($baseline | Where-Object { -not $_.Dhcp }).Count -gt 0
    $missingMode = if ($testedDhcp -and -not $testedStatic) { 'Static IPv4 DNS' } elseif ($testedStatic -and -not $testedDhcp) { 'DHCP DNS' } else { 'both modes present' }
    Add-CheckResult -ItemId $id -ChecklistItem $name -SubCheck 'Alternate DNS mode & interrupted setup recovery' -Mode Manual -Status MANUAL `
        -Expected 'Both DHCP and static IPv4 DNS modes plus interrupted setup restore exact baseline' `
        -Actual ('Automated check covered current guest NIC mode(s); still manual: {0} and mid-flight interrupted setup.' -f $missingMode) `
        -FinalState 'Open for operator manual check'
    Add-ManualAction -ItemId $id -Instruction ('Test Web Shield enable/disable under {0}, and verify recovery after an interrupted setup (reboot while web-shield.json exists, then run holdfast web disable).' -f $missingMode)
}

function Invoke-Stage2FirewallChecks {
    param(
        [Parameter(Mandatory = $true)]$EnvInfo,
        [Parameter(Mandatory = $true)][string]$RunTemp
    )
    $id = 'S2-4'
    $name = '4. Firewall'
    Write-Output ''
    Write-Output ('[Stage 2] {0}' -f $name)

    if ([string]::IsNullOrEmpty($EnvInfo.ActiveExePath)) {
        Add-CheckResult -ItemId $id -ChecklistItem $name -SubCheck 'Prerequisites' -Mode Skipped -Status SKIPPED `
            -Expected 'Holdfast executable present' -Actual 'Holdfast exe not found' -FinalState 'Unchanged'
        return
    }

    $exe = $EnvInfo.ActiveExePath
    $baselineFw = Get-FirewallRuleSnapshot
    $sentinelName = ('HoldfastVerifySentinel_{0}' -f $script:RunId)
    $dummyExe = Join-Path $RunTemp 'hf-verify-fw-dummy.exe'
    $quarExeDir = Join-Path (Join-Path $env:USERPROFILE 'Downloads') ('hf-fw-' + $script:RunId)
    $quarExe = Join-Path $quarExeDir 'fw-quar-dummy.exe'

    try {
        [System.IO.File]::WriteAllText($dummyExe, 'dummy-fw-target', (New-Object System.Text.UTF8Encoding($false)))
        New-Item -ItemType Directory -Path $quarExeDir -Force | Out-Null

        # Plant an unrelated sentinel firewall rule to prove clear/unblock never touch unrelated rules
        New-NetFirewallRule -DisplayName $sentinelName -Group 'HoldfastVerifySentinel' `
            -Direction Outbound -Action Block -Profile Any -Enabled False | Out-Null

        # 4a. Trigger real guard quarantine on a disposable .exe to exercise Holdfast's own add + restore removal path
        $svcRunning = Test-ServiceRunning -ServiceName $script:HOLDFAST_SERVICE_NAME
        if ($svcRunning) {
            New-MarkerFileWithUniqueNonce -ExePath $exe -TargetPath $quarExe
            $goneExe = Wait-UntilCondition -Condition { -not (Test-Path -LiteralPath $quarExe) } -TimeoutSeconds 15
            Start-Sleep -Seconds 1
            $listAfterQuar = Invoke-HoldfastCli -ExePath $exe -ArgsList @('firewall', 'list')
            $listedAfterQuar = ($listAfterQuar.ExitCode -eq 0 -and $listAfterQuar.StdOut -match [Regex]::Escape($quarExe))

            # Check both directions exist via NetFirewallRule
            $qHash = Get-StringSha256Hex -Text $quarExe.ToLowerInvariant()
            $qBase = $script:HOLDFAST_FW_PREFIX + $qHash
            $dirs = @(Get-NetFirewallRule -Group $script:HOLDFAST_FW_GROUPING -ErrorAction SilentlyContinue | Where-Object {
                $_.DisplayName -eq ($qBase + '-1') -or $_.DisplayName -eq ($qBase + '-2')
            } | ForEach-Object { [string]$_.Direction } | Sort-Object -Unique)
            $bothDirs = ($dirs.Count -eq 2 -and ($dirs -contains 'Inbound') -and ($dirs -contains 'Outbound'))

            # Restore from SYSTEM quarantine store to verify restore removes firewall rules
            $sysEnv = @{ 'HOLDFAST_DATA' = $EnvInfo.SystemDataDir }
            $qList = Invoke-HoldfastCli -ExePath $exe -ArgsList @('quarantine') -Environment $sysEnv
            $qId = ''
            foreach ($line in ($qList.StdOut -split '[\r\n]+')) {
                if ($line -match [Regex]::Escape($quarExe)) {
                    $qId = ($line.Trim() -split '\s+')[0]
                    break
                }
            }
            $restoredOk = $false
            $removedOnRestore = $false
            $cliOut = $qList.StdOut
            if (-not [string]::IsNullOrEmpty($qId)) {
                $restRes = Invoke-HoldfastCli -ExePath $exe -ArgsList @('restore', $qId) -Environment $sysEnv
                $cliOut = $cliOut + $restRes.StdOut
                $restoredOk = ($restRes.ExitCode -eq 0 -and (Test-Path -LiteralPath $quarExe))
                $listAfterRest = Invoke-HoldfastCli -ExePath $exe -ArgsList @('firewall', 'list')
                $removedOnRestore = ($listAfterRest.StdOut -notmatch [Regex]::Escape($quarExe))
            }

            # The SYSTEM quarantine store is DPAPI-protected under the service account, so an
            # elevated administrator cannot decrypt it; that restore step must run as SYSTEM.
            $dpapiBlocked = (-not $restoredOk) -and ((($cliOut + $qList.StdErr) -match 'damaged'))
            if ($dpapiBlocked) {
                Add-CheckResult -ItemId $id -ChecklistItem $name -SubCheck 'Guard add (in+out) and list' -Mode Automated `
                    -Status $(if ($goneExe -and $bothDirs -and $listedAfterQuar) { 'PASS' } else { 'FAIL' }) `
                    -Expected 'Guard quarantines the disposable .exe and adds Inbound & Outbound rules' `
                    -Actual ('Quarantined={0}, BothDirs={1}, Listed={2}' -f $goneExe, $bothDirs, $listedAfterQuar) `
                    -FinalState 'Disposable .exe quarantined'
                Add-CheckResult -ItemId $id -ChecklistItem $name -SubCheck 'Restore from the SYSTEM store' -Mode Manual -Status MANUAL `
                    -Expected 'Restore removes both firewall rules' `
                    -Actual 'The SYSTEM quarantine store is DPAPI-protected under the service account. As administrator run "holdfast quarantine --service" and "holdfast restore --service <id>" (or --all); they run the recovery as SYSTEM via a one-off scheduled task.' `
                    -FinalState 'Manual'
            } else {
                Add-CheckResult -ItemId $id -ChecklistItem $name -SubCheck 'Guard add (in+out), list & restore removal' -Mode Automated `
                    -Status $(if ($goneExe -and $bothDirs -and $listedAfterQuar -and $restoredOk -and $removedOnRestore) { 'PASS' } else { 'FAIL' }) `
                    -Expected 'Guard quarantines disposable .exe, adds Inbound & Outbound rules, lists path, and restore removes both rules' `
                    -Actual ('Quarantined={0}, BothDirs={1}, Listed={2}, Restored={3}, RemovedOnRestore={4}' -f $goneExe, $bothDirs, $listedAfterQuar, $restoredOk, $removedOnRestore) `
                    -FinalState 'Disposable quarantined .exe restored and cleaned'
            }
        } else {
            Add-CheckResult -ItemId $id -ChecklistItem $name -SubCheck 'Guard add (in+out), list & restore removal' -Mode Skipped -Status SKIPPED `
                -Expected 'Holdfast service running to test guard-driven quarantine + firewall add/restore' `
                -Actual 'Holdfast service is not running' -FinalState 'Skipped'
        }

        # 4b. Repeated add (idempotency), list, unblock, clear, and unrelated sentinel preservation
        $baseName = New-HoldfastTestFirewallPair -ProgramPath $dummyExe
        $null = New-HoldfastTestFirewallPair -ProgramPath $dummyExe
        $matchingAfterDup = @(Get-NetFirewallRule -Group $script:HOLDFAST_FW_GROUPING -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -like ($baseName + '-*') })
        $idempotentOk = ($matchingAfterDup.Count -eq 2)

        $listRes = Invoke-HoldfastCli -ExePath $exe -ArgsList @('firewall', 'list')
        $listedDummy = ($listRes.ExitCode -eq 0 -and $listRes.StdOut -match [Regex]::Escape($dummyExe))

        $unblockRes = Invoke-HoldfastCli -ExePath $exe -ArgsList @('firewall', 'unblock', $dummyExe)
        $afterUnblock = @(Get-NetFirewallRule -Group $script:HOLDFAST_FW_GROUPING -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -like ($baseName + '-*') })
        $sentinelAfterUnblock = @(Get-NetFirewallRule -DisplayName $sentinelName -ErrorAction SilentlyContinue).Count -eq 1

        # Re-add and test firewall clear (only if no pre-existing baseline Holdfast rules would be lost)
        $clearChecked = $false
        $clearOk = $false
        if ($baselineFw.HoldfastRuleNames.Count -eq 0) {
            $null = New-HoldfastTestFirewallPair -ProgramPath $dummyExe
            $clearRes = Invoke-HoldfastCli -ExePath $exe -ArgsList @('firewall', 'clear')
            $remainingHf = @(Get-NetFirewallRule -Group $script:HOLDFAST_FW_GROUPING -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -like ($script:HOLDFAST_FW_PREFIX + '*') })
            $sentinelAfterClear = @(Get-NetFirewallRule -DisplayName $sentinelName -ErrorAction SilentlyContinue).Count -eq 1
            $clearChecked = $true
            $clearOk = ($clearRes.ExitCode -eq 0 -and $remainingHf.Count -eq 0 -and $sentinelAfterClear)
        }

        $ok4b = ($idempotentOk -and $listedDummy -and $unblockRes.ExitCode -eq 0 -and $afterUnblock.Count -eq 0 -and $sentinelAfterUnblock -and ((-not $clearChecked) -or $clearOk))
        Add-CheckResult -ItemId $id -ChecklistItem $name -SubCheck 'Repeated add, list, unblock, clear & unrelated rules intact' -Mode Automated `
            -Status $(if ($ok4b) { 'PASS' } else { 'FAIL' }) `
            -Expected 'Repeated add stays 2 rules; list shows dummy; unblock/clear remove Holdfast rules while sentinel survives' `
            -Actual ('Idempotent2={0}, Listed={1}, UnblockCount={2}, SentinelAfterUnblock={3}, ClearChecked={4}, ClearOk={5}' -f $idempotentOk, $listedDummy, $afterUnblock.Count, $sentinelAfterUnblock, $clearChecked, $clearOk) `
            -FinalState 'Removing sentinel rule and disposable files'
    } catch {
        Add-CheckResult -ItemId $id -ChecklistItem $name -SubCheck 'Firewall suite' -Mode Automated -Status FAIL `
            -Expected 'Firewall rules lifecycle completes' -Actual $_.Exception.Message -FinalState 'Cleaning up'
    } finally {
        try {
            Remove-NetFirewallRule -DisplayName $sentinelName -ErrorAction SilentlyContinue
            [void](Invoke-HoldfastCli -ExePath $exe -ArgsList @('firewall', 'unblock', $dummyExe))
            [void](Invoke-HoldfastCli -ExePath $exe -ArgsList @('firewall', 'unblock', $quarExe))
        } catch { }
        Remove-DisposablePath -Path $quarExeDir
    }
}

function Invoke-Stage2RecoveryChecks {
    param(
        [Parameter(Mandatory = $true)]$EnvInfo,
        [Parameter(Mandatory = $true)][string]$RunTemp
    )
    $id = 'S2-5'
    $name = '5. Recovery (VSS & Canary)'
    Write-Output ''
    Write-Output ('[Stage 2] {0}' -f $name)

    if ([string]::IsNullOrEmpty($EnvInfo.ActiveExePath)) {
        Add-CheckResult -ItemId $id -ChecklistItem $name -SubCheck 'Prerequisites' -Mode Skipped -Status SKIPPED `
            -Expected 'Holdfast executable present' -Actual 'Holdfast exe not found' -FinalState 'Unchanged'
        return
    }

    $exe = $EnvInfo.ActiveExePath
    # 5a. VSS snapshot + mutate + restore + byte & versioned backup check
    $vssDir = Join-Path 'C:\Temp' ('hf-verify-vss-' + $script:RunId)
    $createdVssDirParent = (-not (Test-Path -LiteralPath 'C:\Temp'))
    $createdSnapId = ''
    try {
        New-Item -ItemType Directory -Path (Join-Path $vssDir 'sub') -Force | Out-Null
        $fDoc = Join-Path $vssDir 'doc.txt'
        $fSub = Join-Path (Join-Path $vssDir 'sub') 'notes.txt'
        $fSame = Join-Path $vssDir 'unchanged.txt'
        $utf8 = New-Object System.Text.UTF8Encoding($false)
        [System.IO.File]::WriteAllText($fDoc, 'Holdfast original document bytes 0123456789', $utf8)
        [System.IO.File]::WriteAllText($fSub, 'Holdfast nested notes bytes ABCDEF', $utf8)
        [System.IO.File]::WriteAllText($fSame, 'Holdfast untouched bytes', $utf8)
        $origDocHash = Get-FileSha256Hex -Path $fDoc
        $origSubHash = Get-FileSha256Hex -Path $fSub

        $beforeList = Invoke-HoldfastCli -ExePath $exe -ArgsList @('rollback', 'list')
        $snapRes = Invoke-HoldfastCli -ExePath $exe -ArgsList @('rollback', 'snapshot', 'C:\')
        if ($snapRes.ExitCode -ne 0) {
            Add-CheckResult -ItemId $id -ChecklistItem $name -SubCheck 'VSS snapshot & restore' -Mode Skipped -Status SKIPPED `
                -Expected 'rollback snapshot C:\ succeeds and returns ShadowID' `
                -Actual ('Snapshot unavailable/failed (exit {0}): {1}' -f $snapRes.ExitCode, (Get-ShortText -Text ($snapRes.StdErr + ' ' + $snapRes.StdOut))) `
                -FinalState 'Disposable folder cleaned'
        } else {
            if ($snapRes.StdOut -match '(\{[0-9A-Fa-f-]+\})') {
                $createdSnapId = $Matches[1]
            } else {
                $afterList = Invoke-HoldfastCli -ExePath $exe -ArgsList @('rollback', 'list')
                foreach ($line in ($afterList.StdOut -split '[\r\n]+')) {
                    if ($line -match '^(\{[0-9A-Fa-f-]+\})' -and ($beforeList.StdOut -notmatch [Regex]::Escape($Matches[1]))) {
                        $createdSnapId = $Matches[1]
                        break
                    }
                }
            }

            if ([string]::IsNullOrEmpty($createdSnapId)) {
                Add-CheckResult -ItemId $id -ChecklistItem $name -SubCheck 'VSS snapshot & restore' -Mode Automated -Status FAIL `
                    -Expected 'Parsed newly created ShadowID GUID' `
                    -Actual ('Could not parse ShadowID from output: {0}' -f (Get-ShortText -Text $snapRes.StdOut)) `
                    -FinalState 'Disposable folder cleaned'
            } else {
                # Mutate files and plant an existing .holdfast-prev to test versioned backup (-2)
                [System.IO.File]::WriteAllText($fDoc, 'CORRUPTED-BY-VERIFY-GUEST', $utf8)
                [System.IO.File]::WriteAllText(($fDoc + '.holdfast-prev'), 'PRE-EXISTING-BACKUP', $utf8)
                [System.IO.File]::WriteAllText($fSub, 'CORRUPTED-SUB-FILE', $utf8)

                $restRes = Invoke-HoldfastCli -ExePath $exe -ArgsList @('rollback', 'restore', $createdSnapId, $vssDir)
                $docHashNow = Get-FileSha256Hex -Path $fDoc
                $subHashNow = Get-FileSha256Hex -Path $fSub
                $prev1 = if (Test-Path -LiteralPath ($fDoc + '.holdfast-prev')) { [System.IO.File]::ReadAllText($fDoc + '.holdfast-prev', $utf8) } else { '' }
                $prev2 = if (Test-Path -LiteralPath ($fDoc + '.holdfast-prev-2')) { [System.IO.File]::ReadAllText($fDoc + '.holdfast-prev-2', $utf8) } else { '' }
                $subPrev = if (Test-Path -LiteralPath ($fSub + '.holdfast-prev')) { [System.IO.File]::ReadAllText($fSub + '.holdfast-prev', $utf8) } else { '' }
                $sameNoPrev = -not (Test-Path -LiteralPath ($fSame + '.holdfast-prev'))

                $okVss = ($restRes.ExitCode -eq 0 -and $docHashNow -eq $origDocHash -and $subHashNow -eq $origSubHash `
                    -and $prev1 -eq 'PRE-EXISTING-BACKUP' -and $prev2 -eq 'CORRUPTED-BY-VERIFY-GUEST' `
                    -and $subPrev -eq 'CORRUPTED-SUB-FILE' -and $sameNoPrev)

                Add-CheckResult -ItemId $id -ChecklistItem $name -SubCheck 'VSS snapshot, restore, bytes & versioned backups' -Mode Automated `
                    -Status $(if ($okVss) { 'PASS' } else { 'FAIL' }) `
                    -Expected 'Original SHA-256 restored; .holdfast-prev preserved; .holdfast-prev-2 holds mutated bytes; unchanged file untouched' `
                    -Actual ('Exit={0}, DocHashMatch={1}, SubHashMatch={2}, Prev1Kept={3}, Prev2Created={4}, SubPrev={5}, UnchangedNoPrev={6}, SnapID={7}' -f $restRes.ExitCode, ($docHashNow -eq $origDocHash), ($subHashNow -eq $origSubHash), ($prev1 -eq 'PRE-EXISTING-BACKUP'), ($prev2 -eq 'CORRUPTED-BY-VERIFY-GUEST'), ($subPrev -eq 'CORRUPTED-SUB-FILE'), $sameNoPrev, $createdSnapId) `
                    -FinalState ('Disposable folder deleted; VSS snapshot {0} left intentionally for operator/checkpoint cleanup (avoids triggering Holdfast shadow-wipe blocker)' -f $createdSnapId)
                Add-ManualAction -ItemId $id -Instruction ('Clean up disposable VSS snapshot {0} after uninstalling Holdfast (or revert the guest VM checkpoint).' -f $createdSnapId)
            }
        }
    } catch {
        Add-CheckResult -ItemId $id -ChecklistItem $name -SubCheck 'VSS snapshot & restore' -Mode Automated -Status FAIL `
            -Expected 'VSS snapshot and restore succeed' -Actual $_.Exception.Message -FinalState 'Cleaning disposable folder'
    } finally {
        Remove-DisposablePath -Path $vssDir
        if ($createdVssDirParent -and [System.IO.Directory]::Exists('C:\Temp')) {
            try {
                if (@([System.IO.Directory]::GetFileSystemEntries('C:\Temp')).Count -eq 0) {
                    [System.IO.Directory]::Delete('C:\Temp', $false)
                }
            } catch { }
        }
    }

    # 5b. Canary change detection in the guest
    $svcRunning = Test-ServiceRunning -ServiceName $script:HOLDFAST_SERVICE_NAME
    $canaryFound = ''
    foreach ($subFolder in @('Downloads', 'Documents', 'Desktop')) {
        $dir = Join-Path $env:USERPROFILE $subFolder
        if (-not (Test-Path -LiteralPath $dir)) { continue }
        foreach ($cName in $script:HOLDFAST_CANARY_NAMES) {
            $cand = Join-Path $dir $cName
            if (Test-Path -LiteralPath $cand) {
                try {
                    $body = [System.IO.File]::ReadAllText($cand)
                    if ($body -ceq $script:HOLDFAST_CANARY_BODY) {
                        $canaryFound = $cand
                        break
                    }
                } catch { }
            }
        }
        if (-not [string]::IsNullOrEmpty($canaryFound)) { break }
    }

    if (-not $svcRunning -or [string]::IsNullOrEmpty($canaryFound)) {
        Add-CheckResult -ItemId $id -ChecklistItem $name -SubCheck 'Canary tamper detection' -Mode Skipped -Status SKIPPED `
            -Expected 'Running service with planted Holdfast canary matching exact decoy text' `
            -Actual ('ServiceRunning={0}, MatchingCanaryFound={1}' -f $svcRunning, (-not [string]::IsNullOrEmpty($canaryFound))) `
            -FinalState 'Unchanged'
    } else {
        $sysEvents = Join-Path $EnvInfo.SystemDataDir 'events.jsonl'
        $evBefore = Get-EventLogLineCount -EventsPath $sysEvents
        try {
            $utf8 = New-Object System.Text.UTF8Encoding($false)
            [System.IO.File]::WriteAllText($canaryFound, ('tampered-by-verify-guest-' + $script:RunId), $utf8)
            $detected = Wait-UntilCondition -Condition {
                $lines = @(Get-NewEventLines -EventsPath $sysEvents -StartLine $evBefore)
                return (@($lines | Where-Object { $_ -match 'Possible ransomware: decoy file' }).Count -gt 0)
            } -TimeoutSeconds 10
            Add-CheckResult -ItemId $id -ChecklistItem $name -SubCheck 'Canary tamper detection' -Mode Automated `
                -Status $(if ($detected) { 'PASS' } else { 'FAIL' }) `
                -Expected 'Service logs "Possible ransomware: decoy file" in SYSTEM events.jsonl without killing signed PowerShell' `
                -Actual ('Canary={0}, TamperAlertLogged={1}' -f $canaryFound, $detected) `
                -FinalState 'Decoy text restored'
        } finally {
            try {
                [System.IO.File]::WriteAllText($canaryFound, $script:HOLDFAST_CANARY_BODY, (New-Object System.Text.UTF8Encoding($false)))
            } catch { }
        }
    }

    Add-CheckResult -ItemId $id -ChecklistItem $name -SubCheck 'Unsigned culprit process termination on canary tamper' -Mode Manual -Status MANUAL `
        -Expected 'Single recently-started unsigned .exe modifying a decoy is terminated and firewall-blocked' `
        -Actual 'Not simulated automatically (PowerShell is Microsoft-signed so Holdfast safely logs without killing it).' `
        -FinalState 'Open for optional operator test'
    Add-ManualAction -ItemId $id -Instruction 'Optional: verify canary culprit kill using a disposable unsigned .exe started within 10 minutes that edits a Holdfast canary decoy.'
}

function Invoke-Stage2VpnChecks {
    param(
        [Parameter(Mandatory = $true)]$EnvInfo,
        [Parameter(Mandatory = $true)][string]$RunTemp
    )
    $id = 'S2-6'
    $name = '6. VPN'
    Write-Output ''
    Write-Output ('[Stage 2] {0}' -f $name)

    if ($SkipVpn) {
        Add-CheckResult -ItemId $id -ChecklistItem $name -SubCheck 'VPN suite' -Mode Skipped -Status SKIPPED `
            -Expected 'Run VPN checks' -Actual 'Skipped via -SkipVpn' -FinalState 'Unchanged'
        return
    }
    if ([string]::IsNullOrEmpty($EnvInfo.ActiveExePath)) {
        Add-CheckResult -ItemId $id -ChecklistItem $name -SubCheck 'Prerequisites' -Mode Skipped -Status SKIPPED `
            -Expected 'Holdfast executable present' -Actual 'Holdfast exe not found' -FinalState 'Unchanged'
        return
    }
    if (-not $EnvInfo.WireGuardInstalled) {
        Add-CheckResult -ItemId $id -ChecklistItem $name -SubCheck 'Prerequisites' -Mode Skipped -Status SKIPPED `
            -Expected 'WireGuard for Windows (wireguard.exe + wg.exe) installed in Program Files\WireGuard' `
            -Actual 'WireGuard for Windows not installed' -FinalState 'Unchanged'
        return
    }
    if (-not $EnvInfo.VpnConfigExists) {
        Add-CheckResult -ItemId $id -ChecklistItem $name -SubCheck 'Prerequisites' -Mode Skipped -Status SKIPPED `
            -Expected 'Disposable WireGuard .conf profile passed via -VpnConfig' `
            -Actual 'No valid -VpnConfig file provided' -FinalState 'Unchanged'
        Add-ManualAction -ItemId $id -Instruction 'Provide a disposable WireGuard .conf via -VpnConfig <path> to automate VPN import/connect/routes/DNS/disconnect checks.'
        return
    }

    $exe = $EnvInfo.ActiveExePath
    $vpnDir = Join-Path (Join-Path $env:ProgramFiles 'Holdfast') 'vpn'
    $hadVpnDir = Test-Path -LiteralPath $vpnDir
    $baselineDns = @(Get-NetworkDnsBaseline)
    $baselineDefaultRoutes = @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | ForEach-Object {
        '{0}:{1}:{2}' -f $_.InterfaceIndex, $_.NextHop, $_.RouteMetric
    } | Sort-Object)

    try {
        # 6a. Import & ACL verification
        $imp = Invoke-HoldfastCli -ExePath $exe -ArgsList @('vpn', 'import', $VpnConfig)
        $acl = Get-Acl -LiteralPath $vpnDir -ErrorAction Stop
        $sddl = $acl.Sddl
        $aclLocked = ($sddl -match '^O:.*D:P' -and $sddl -match '\(A;OICI;FA;;;SY\)' -and $sddl -match '\(A;OICI;FA;;;BA\)')
        Add-CheckResult -ItemId $id -ChecklistItem $name -SubCheck 'Import WireGuard profile & ACL lock' -Mode Automated `
            -Status $(if ($imp.ExitCode -eq 0 -and $aclLocked) { 'PASS' } else { 'FAIL' }) `
            -Expected 'vpn import exits 0; Program Files\Holdfast\vpn has protected DACL (SYSTEM + Admins only)' `
            -Actual ('Exit={0}, AclLocked={1}, SDDL={2}' -f $imp.ExitCode, $aclLocked, $sddl) `
            -FinalState 'Test VPN profile imported'

        # 6b. Connect, routes, DNS
        $conn = Invoke-HoldfastCli -ExePath $exe -ArgsList @('vpn', 'connect') -TimeoutMs 45000
        $tunSvc = Get-Service -Name $script:HOLDFAST_VPN_SERVICE_NAME -ErrorAction SilentlyContinue
        $tunRunning = ($null -ne $tunSvc -and $tunSvc.Status -eq 'Running')
        $wgAdapter = Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.InterfaceDescription -match 'WireGuard' -or $_.Name -eq 'holdfast' } | Select-Object -First 1
        $wgRoutesCount = 0
        $wgDnsServers = @()
        if ($null -ne $wgAdapter) {
            $wgRoutesCount = @(Get-NetRoute -InterfaceIndex $wgAdapter.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).Count
            $wgDnsObj = Get-DnsClientServerAddress -InterfaceIndex $wgAdapter.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue
            if ($null -ne $wgDnsObj -and $null -ne $wgDnsObj.ServerAddresses) { $wgDnsServers = @($wgDnsObj.ServerAddresses) }
        }
        $st = Invoke-HoldfastCli -ExePath $exe -ArgsList @('vpn', 'status')
        Add-CheckResult -ItemId $id -ChecklistItem $name -SubCheck 'Connect, tunnel routes & DNS' -Mode Automated `
            -Status $(if ($conn.ExitCode -eq 0 -and $tunRunning -and $null -ne $wgAdapter) { 'PASS' } else { 'FAIL' }) `
            -Expected 'vpn connect exits 0, WireGuardTunnel$holdfast Running, WireGuard adapter/routes/DNS active' `
            -Actual ('Exit={0}, TunnelRunning={1}, Adapter={2}, IPv4Routes={3}, TunnelDNS=[{4}], Status={5}' -f $conn.ExitCode, $tunRunning, $(if ($null -ne $wgAdapter) { $wgAdapter.Name } else { 'none' }), $wgRoutesCount, ($wgDnsServers -join ','), (Get-ShortText -Text $st.StdOut)) `
            -FinalState 'Will disconnect next'

        # 6c. Disconnect & verify baseline network settings return
        $disc = Invoke-HoldfastCli -ExePath $exe -ArgsList @('vpn', 'disconnect') -TimeoutMs 45000
        $tunAfter = Get-Service -Name $script:HOLDFAST_VPN_SERVICE_NAME -ErrorAction SilentlyContinue
        $afterDns = @(Get-NetworkDnsBaseline)
        $dnsDiffs = @(Compare-DnsBaselines -Before $baselineDns -After $afterDns)
        $afterDefaultRoutes = @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | ForEach-Object {
            '{0}:{1}:{2}' -f $_.InterfaceIndex, $_.NextHop, $_.RouteMetric
        } | Sort-Object)
        $routesMatch = (($baselineDefaultRoutes -join ';') -eq ($afterDefaultRoutes -join ';'))
        Add-CheckResult -ItemId $id -ChecklistItem $name -SubCheck 'Disconnect & baseline network restoration' -Mode Automated `
            -Status $(if ($disc.ExitCode -eq 0 -and $null -eq $tunAfter -and $dnsDiffs.Count -eq 0 -and $routesMatch) { 'PASS' } else { 'FAIL' }) `
            -Expected 'vpn disconnect removes tunnel service and restores baseline IPv4 routes and DNS' `
            -Actual ('Exit={0}, TunnelRemoved={1}, DnsDiffs={2}, DefaultRoutesMatch={3}' -f $disc.ExitCode, ($null -eq $tunAfter), $(if ($dnsDiffs.Count -eq 0) { 'none' } else { $dnsDiffs -join '; ' }), $routesMatch) `
            -FinalState 'Cleaning up test VPN folder'
    } catch {
        Add-CheckResult -ItemId $id -ChecklistItem $name -SubCheck 'VPN suite' -Mode Automated -Status FAIL `
            -Expected 'VPN import/connect/disconnect completes' -Actual $_.Exception.Message -FinalState 'Cleaning up'
    } finally {
        try { [void](Invoke-HoldfastCli -ExePath $exe -ArgsList @('vpn', 'disconnect') -TimeoutMs 30000) } catch { }
        if (-not $hadVpnDir) {
            Remove-DisposablePath -Path $vpnDir
        }
    }

    Add-CheckResult -ItemId $id -ChecklistItem $name -SubCheck 'Live server handshake & reboot persistence' -Mode Manual -Status MANUAL `
        -Expected 'Handshake succeeds against live test peer and tunnel returns after reboot if left connected' `
        -Actual 'Requires live reachable WireGuard peer and guest reboot.' `
        -FinalState 'Open for operator check'
    Add-ManualAction -ItemId $id -Instruction 'If testing with a live WireGuard server, confirm handshake timestamp in `holdfast vpn status` and post-reboot reconnection.'
}

function Invoke-Stage2OptimizerAndVaultChecks {
    param(
        [Parameter(Mandatory = $true)]$EnvInfo,
        [Parameter(Mandatory = $true)][string]$RunTemp
    )
    $id = 'S2-7'
    $name = '7. Optimizer and vault'
    Write-Output ''
    Write-Output ('[Stage 2] {0}' -f $name)

    if ([string]::IsNullOrEmpty($EnvInfo.ActiveExePath)) {
        Add-CheckResult -ItemId $id -ChecklistItem $name -SubCheck 'Prerequisites' -Mode Skipped -Status SKIPPED `
            -Expected 'Holdfast executable present' -Actual 'Holdfast exe not found' -FinalState 'Unchanged'
        return
    }

    $exe = $EnvInfo.ActiveExePath

    # 7a. Reversible startup changes (Run + Task Manager StartupApproved)
    $optData = Join-Path $RunTemp 'opt-data'
    $optEnv = @{ 'HOLDFAST_DATA' = $optData }
    $runKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
    $apKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run'
    $dummyEntry = ('HoldfastVerifyDummy_{0}' -f $PID)
    $dummyCmd = '"C:\Windows\System32\notepad.exe" --holdfast-verify-guest'
    $hadApKey = Test-Path -LiteralPath $apKey
    try {
        New-Item -ItemType Directory -Path $optData -Force | Out-Null
        if (-not (Test-Path -LiteralPath $runKey)) { New-Item -Path $runKey -Force | Out-Null }
        Set-ItemProperty -LiteralPath $runKey -Name $dummyEntry -Value $dummyCmd -Type String

        $st1 = Invoke-HoldfastCli -ExePath $exe -ArgsList @('optimize', 'startup') -Environment $optEnv
        $listed = ($st1.ExitCode -eq 0 -and $st1.StdOut -match [Regex]::Escape($dummyEntry))

        $dis = Invoke-HoldfastCli -ExePath $exe -ArgsList @('optimize', 'startup', 'disable', $dummyEntry) -Environment $optEnv
        $goneAfterDis = ($null -eq (Get-ItemProperty -LiteralPath $runKey -Name $dummyEntry -ErrorAction SilentlyContinue))
        $backupExists = Test-Path -LiteralPath (Join-Path $optData 'disabled-startup.json')

        $en = Invoke-HoldfastCli -ExePath $exe -ArgsList @('optimize', 'startup', 'enable', $dummyEntry) -Environment $optEnv
        $restoredProp = Get-ItemProperty -LiteralPath $runKey -Name $dummyEntry -ErrorAction SilentlyContinue
        $restoredVal = if ($null -ne $restoredProp -and $restoredProp.PSObject.Properties[$dummyEntry]) { [string]$restoredProp.$dummyEntry } else { '' }
        $exactRestore = ($restoredVal -ceq $dummyCmd)

        # Task Manager StartupApproved binary round-trip
        if (-not (Test-Path -LiteralPath $apKey)) { New-Item -Path $apKey -Force | Out-Null }
        [byte[]]$tmDisabledBytes = @(0x03, 0x00, 0x00, 0x00, 0xAA, 0xBB, 0xCC, 0xDD, 0x11, 0x22, 0x33, 0x44)
        Set-ItemProperty -LiteralPath $apKey -Name $dummyEntry -Value $tmDisabledBytes -Type Binary
        $stTm = Invoke-HoldfastCli -ExePath $exe -ArgsList @('optimize', 'startup') -Environment $optEnv
        $seenTmDisabled = ($stTm.StdOut -match ([Regex]::Escape($dummyEntry) + '.*disabled in Task Manager'))
        $enTm = Invoke-HoldfastCli -ExePath $exe -ArgsList @('optimize', 'startup', 'enable', $dummyEntry) -Environment $optEnv
        [byte[]]$afterEnTm = (Get-ItemProperty -LiteralPath $apKey -Name $dummyEntry).$dummyEntry
        $tmEnabledNow = ($afterEnTm.Length -eq 12 -and ($afterEnTm[0] -band 1) -eq 0)
        $disTm = Invoke-HoldfastCli -ExePath $exe -ArgsList @('optimize', 'startup', 'disable', $dummyEntry) -Environment $optEnv
        [byte[]]$afterDisTm = (Get-ItemProperty -LiteralPath $apKey -Name $dummyEntry).$dummyEntry
        $tmBytesExact = (([System.BitConverter]::ToString($afterDisTm)) -ceq ([System.BitConverter]::ToString($tmDisabledBytes)))

        $okStartup = ($listed -and $dis.ExitCode -eq 0 -and $goneAfterDis -and $backupExists -and $en.ExitCode -eq 0 -and $exactRestore `
            -and $seenTmDisabled -and $enTm.ExitCode -eq 0 -and $tmEnabledNow -and $disTm.ExitCode -eq 0 -and $tmBytesExact)
        Add-CheckResult -ItemId $id -ChecklistItem $name -SubCheck 'Reversible startup (Run + Task Manager StartupApproved)' -Mode Automated `
            -Status $(if ($okStartup) { 'PASS' } else { 'FAIL' }) `
            -Expected 'Dummy Run entry disables/restores exact string; StartupApproved disabled bytes flip to enabled and revert byte-for-byte' `
            -Actual ('Listed={0}, DisabledGone={1}, ExactRunRestore={2}, SeenTMDisabled={3}, TMEnabled={4}, TMExactRevert={5}' -f $listed, $goneAfterDis, $exactRestore, $seenTmDisabled, $tmEnabledNow, $tmBytesExact) `
            -FinalState 'Disposable registry entries removed'
    } catch {
        Add-CheckResult -ItemId $id -ChecklistItem $name -SubCheck 'Reversible startup' -Mode Automated -Status FAIL `
            -Expected 'Startup disable/enable round-trip passes' -Actual $_.Exception.Message -FinalState 'Cleaning registry'
    } finally {
        try { Remove-ItemProperty -LiteralPath $runKey -Name $dummyEntry -ErrorAction SilentlyContinue } catch { }
        try { Remove-ItemProperty -LiteralPath $apKey -Name $dummyEntry -ErrorAction SilentlyContinue } catch { }
        if (-not $hadApKey -and (Test-Path -LiteralPath $apKey)) {
            try {
                if (@((Get-Item -LiteralPath $apKey).GetValueNames()).Count -eq 0) {
                    Remove-Item -LiteralPath $apKey -Force -ErrorAction SilentlyContinue
                }
            } catch { }
        }
    }

    # 7b. Age-based temp cleanup & exclusions (isolated TEMP/TMP named 'tmp')
    $isoTmp = Join-Path $RunTemp 'tmp'
    $isoOutside = Join-Path $RunTemp 'outside-target'
    $lockFs = $null
    try {
        New-Item -ItemType Directory -Path $isoTmp -Force | Out-Null
        New-Item -ItemType Directory -Path $isoOutside -Force | Out-Null
        $oldFile = Join-Path $isoTmp 'old-48h.tmp'
        $freshFile = Join-Path $isoTmp 'fresh.tmp'
        $recentMod = Join-Path $isoTmp 'old-created-recent-mod.tmp'
        $lockedFile = Join-Path $isoTmp 'old-locked.tmp'
        $outsideFile = Join-Path $isoOutside 'precious.txt'
        $junctionPath = Join-Path $isoTmp 'linkdir'

        $utf8 = New-Object System.Text.UTF8Encoding($false)
        $ago48 = (Get-Date).AddHours(-48)
        $ago1 = (Get-Date).AddHours(-1)
        foreach ($p in @($oldFile, $freshFile, $recentMod, $lockedFile, $outsideFile)) {
            [System.IO.File]::WriteAllText($p, '1234567890', $utf8)
        }
        foreach ($p in @($oldFile, $lockedFile, $outsideFile)) {
            [System.IO.File]::SetCreationTime($p, $ago48)
            [System.IO.File]::SetLastWriteTime($p, $ago48)
        }
        [System.IO.File]::SetCreationTime($recentMod, $ago48)
        [System.IO.File]::SetLastWriteTime($recentMod, $ago1)

        # Create directory junction inside tmp pointing outside
        $mkj = Invoke-ExternalProcess -FilePath (Join-Path $env:SystemRoot 'System32\cmd.exe') `
            -Arguments ('/c mklink /J {0} {1}' -f (Format-CliArg -Value $junctionPath), (Format-CliArg -Value $isoOutside))
        if ($mkj.ExitCode -ne 0) {
            throw ('Failed to create test junction: ' + $mkj.StdErr)
        }

        # Hold lockedFile open
        $lockFs = New-Object System.IO.FileStream($lockedFile, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)

        $cleanEnv = @{
            'HOLDFAST_DATA' = $optData
            'TEMP'          = $isoTmp
            'TMP'           = $isoTmp
        }
        $scanRes = Invoke-HoldfastCli -ExePath $exe -ArgsList @('optimize', 'scan') -Environment $cleanEnv
        $stillThereAfterScan = (Test-Path -LiteralPath $oldFile)
        $cleanRes = Invoke-HoldfastCli -ExePath $exe -ArgsList @('optimize', 'clean') -Environment $cleanEnv

        $oldDeleted = -not (Test-Path -LiteralPath $oldFile)
        $freshKept = Test-Path -LiteralPath $freshFile
        $recentKept = Test-Path -LiteralPath $recentMod
        $lockedKept = Test-Path -LiteralPath $lockedFile
        $outsideKept = Test-Path -LiteralPath $outsideFile

        $okClean = ($scanRes.ExitCode -eq 0 -and $stillThereAfterScan -and $cleanRes.ExitCode -eq 0 `
            -and $oldDeleted -and $freshKept -and $recentKept -and $lockedKept -and $outsideKept)
        Add-CheckResult -ItemId $id -ChecklistItem $name -SubCheck 'Age-based temp cleanup & exclusions' -Mode Automated `
            -Status $(if ($okClean) { 'PASS' } else { 'FAIL' }) `
            -Expected 'scan leaves files intact; clean deletes 48h unused file and keeps fresh, recent-mod, open/locked, and junction-linked outside file' `
            -Actual ('ScanKept={0}, OldDeleted={1}, FreshKept={2}, RecentModKept={3}, LockedKept={4}, JunctionOutsideKept={5}' -f $stillThereAfterScan, $oldDeleted, $freshKept, $recentKept, $lockedKept, $outsideKept) `
            -FinalState 'Isolated tmp fixtures cleaned (note: optimize clean also scans %LOCALAPPDATA%\CrashDumps)'
    } catch {
        Add-CheckResult -ItemId $id -ChecklistItem $name -SubCheck 'Age-based temp cleanup & exclusions' -Mode Automated -Status FAIL `
            -Expected 'Temp cleanup and exclusions succeed' -Actual $_.Exception.Message -FinalState 'Cleaning temp fixtures'
    } finally {
        if ($null -ne $lockFs) {
            try { $lockFs.Close() } catch { }
            try { $lockFs.Dispose() } catch { }
        }
        # Remove junction without deleting target contents first
        if (Test-Path -LiteralPath (Join-Path $isoTmp 'linkdir')) {
            try {
                [void](Invoke-ExternalProcess -FilePath (Join-Path $env:SystemRoot 'System32\cmd.exe') -Arguments ('/c rmdir {0}' -f (Format-CliArg -Value (Join-Path $isoTmp 'linkdir'))))
            } catch { }
        }
    }

    # 7c. Password Vault: create, add, reload, wrong passphrase, concurrent edits
    $vaultData = Join-Path $RunTemp 'vault-data'
    $dummyMaster = 'verify-guest-dummy-pass-2026'
    $wrongMaster = 'wrong-verify-passphrase-9999'
    try {
        New-Item -ItemType Directory -Path $vaultData -Force | Out-Null
        $vEnv = @{ 'HOLDFAST_DATA' = $vaultData; 'HOLDFAST_VAULT_PASS' = $dummyMaster }
        $vWrongEnv = @{ 'HOLDFAST_DATA' = $vaultData; 'HOLDFAST_VAULT_PASS' = $wrongMaster }

        $st0 = Invoke-HoldfastCli -ExePath $exe -ArgsList @('vault', 'status') -Environment $vEnv
        $cr = Invoke-HoldfastCli -ExePath $exe -ArgsList @('vault', 'create') -Environment $vEnv
        $add1 = Invoke-HoldfastCli -ExePath $exe -ArgsList @('vault', 'add', 'DummySiteA', 'alice', 'https://a.example') -Environment $vEnv -StandardInput "DummySecretA123!`n"
        $reload = Invoke-HoldfastCli -ExePath $exe -ArgsList @('vault', 'list') -Environment $vEnv
        $reloadOk = ($reload.ExitCode -eq 0 -and $reload.StdOut -match 'DummySiteA' -and $reload.StdOut -notmatch 'DummySecretA123!')

        $bad = Invoke-HoldfastCli -ExePath $exe -ArgsList @('vault', 'list') -Environment $vWrongEnv
        $badOut = ($bad.StdErr + ' ' + $bad.StdOut)
        $wrongRejected = ($bad.ExitCode -ne 0 -and $badOut -notmatch [Regex]::Escape($wrongMaster) -and $badOut -notmatch [Regex]::Escape($dummyMaster) -and $badOut -notmatch 'DummySecretA123!')

        # Concurrent edits: 3 parallel vault add processes
        $procs = @()
        for ($i = 1; $i -le 3; $i++) {
            $psi = New-Object System.Diagnostics.ProcessStartInfo
            $psi.FileName = $exe
            $psi.Arguments = ('vault add "Concurrent-{0}" "user{0}" "https://c{0}.example"' -f $i)
            $psi.UseShellExecute = $false
            $psi.CreateNoWindow = $true
            $psi.RedirectStandardInput = $true
            $psi.RedirectStandardOutput = $true
            $psi.RedirectStandardError = $true
            $psi.EnvironmentVariables['HOLDFAST_DATA'] = $vaultData
            $psi.EnvironmentVariables['HOLDFAST_VAULT_PASS'] = $dummyMaster
            $p = [System.Diagnostics.Process]::Start($psi)
            $p.StandardInput.Write(("ConcPass{0}!" + "`n") -f $i)
            $p.StandardInput.Flush()
            $p.StandardInput.Close()
            $procs += $p
        }
        $allConcOk = $true
        foreach ($p in $procs) {
            if (-not $p.WaitForExit(90000)) {
                try { $p.Kill() } catch { }
                $allConcOk = $false
            } elseif ($p.ExitCode -ne 0) {
                $allConcOk = $false
            }
            $p.Dispose()
        }

        $finalList = Invoke-HoldfastCli -ExePath $exe -ArgsList @('vault', 'list') -Environment $vEnv
        $all4Present = ($finalList.ExitCode -eq 0 `
            -and $finalList.StdOut -match 'DummySiteA' `
            -and $finalList.StdOut -match 'Concurrent-1' `
            -and $finalList.StdOut -match 'Concurrent-2' `
            -and $finalList.StdOut -match 'Concurrent-3')

        $okVault = ($st0.StdOut -match 'no password vault' -and $cr.ExitCode -eq 0 -and $add1.ExitCode -eq 0 `
            -and $reloadOk -and $wrongRejected -and $allConcOk -and $all4Present)
        Add-CheckResult -ItemId $id -ChecklistItem $name -SubCheck 'Vault create, reload, wrong passphrase & concurrent edits' -Mode Automated `
            -Status $(if ($okVault) { 'PASS' } else { 'FAIL' }) `
            -Expected 'Vault creates, reloads DummySiteA without exposing password, rejects wrong passphrase cleanly, and preserves all 3 concurrent adds' `
            -Actual ('CreateExit={0}, ReloadOk={1}, WrongPassRejected={2}, ConcurrentExitsOk={3}, All4Present={4}' -f $cr.ExitCode, $reloadOk, $wrongRejected, $allConcOk, $all4Present) `
            -FinalState 'Isolated dummy vault deleted with run temp folder'
    } catch {
        Add-CheckResult -ItemId $id -ChecklistItem $name -SubCheck 'Vault suite' -Mode Automated -Status FAIL `
            -Expected 'Vault checks pass' -Actual $_.Exception.Message -FinalState 'Cleaning vault temp dir'
    }

    Add-CheckResult -ItemId $id -ChecklistItem $name -SubCheck 'Interactive hidden passphrase in Git Bash mintty' -Mode Manual -Status MANUAL `
        -Expected 'Typing master passphrase in Git Bash mintty hides keystrokes' `
        -Actual 'Requires interactive human typing inside mintty.' `
        -FinalState 'Open for operator check'
    Add-ManualAction -ItemId $id -Instruction 'Open Git Bash (mintty), set HOLDFAST_DATA to a temp folder, run `holdfast vault create`, and verify passphrase typing is hidden.'
}

# ---------------------------------------------------------------------------
# Stage 3 Kernel Minifilter Driver (driver/README.md Steps 2-3)
# ---------------------------------------------------------------------------
function Initialize-DriverTestClientHelper {
    if ($script:DriverClientLoaded) { return }
    $code = @'
using System;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using Microsoft.Win32.SafeHandles;

public sealed class HoldfastMiniTestClient : IDisposable {
    private const uint HOLDFAST_PROTOCOL_VERSION = 1u;
    private const int MSG_BUF_SIZE = 2080;
    private const int REPLY_BUF_SIZE = 24;

    [DllImport("fltlib.dll", CharSet = CharSet.Unicode)]
    private static extern int FilterConnectCommunicationPort(
        string lpPortName,
        uint dwOptions,
        IntPtr lpContext,
        ushort wSizeOfContext,
        IntPtr lpSecurityAttributes,
        out SafeFileHandle hPort);

    [DllImport("fltlib.dll")]
    private static extern int FilterGetMessage(
        SafeFileHandle hPort,
        [Out] byte[] lpMessageBuffer,
        uint dwMessageBufferSize,
        IntPtr lpOverlapped);

    [DllImport("fltlib.dll")]
    private static extern int FilterReplyMessage(
        SafeFileHandle hPort,
        [In] byte[] lpReplyBuffer,
        uint dwReplyBufferSize);

    private SafeFileHandle _port = null;
    private volatile bool _stop = false;
    private Thread _worker = null;

    private readonly object _sync = new object();
    private string _targetSubstring = "";
    private uint _replyVersion = HOLDFAST_PROTOCOL_VERSION;
    private uint _replyVerdict = 0u;
    private int _delayMs = 0;
    private int _matchedCount = 0;
    private int _selfProcessHits = 0;
    private int _totalMessages = 0;
    private readonly int _ownPid = System.Diagnostics.Process.GetCurrentProcess().Id;

    public int Connect(string portName) {
        SafeFileHandle handle;
        int hr = FilterConnectCommunicationPort(portName, 0, IntPtr.Zero, 0, IntPtr.Zero, out handle);
        if (hr != 0 || handle == null || handle.IsInvalid) {
            if (handle != null) handle.Dispose();
            _port = null;
            return hr != 0 ? hr : unchecked((int)0x80004005);
        }
        _port = handle;
        return 0;
    }

    public static int TryConnectOnce(string portName) {
        SafeFileHandle h;
        int hr = FilterConnectCommunicationPort(portName, 0, IntPtr.Zero, 0, IntPtr.Zero, out h);
        if (h != null) h.Dispose();
        return hr;
    }

    public void ConfigureRule(string targetSubstring, uint version, uint verdict, int delayMs) {
        lock (_sync) {
            _targetSubstring = targetSubstring ?? "";
            _replyVersion = version;
            _replyVerdict = verdict;
            _delayMs = delayMs;
            _matchedCount = 0;
            _selfProcessHits = 0;
        }
    }

    public int MatchedCount { get { lock (_sync) { return _matchedCount; } } }
    public int SelfProcessHits { get { lock (_sync) { return _selfProcessHits; } } }
    public int TotalMessages { get { lock (_sync) { return _totalMessages; } } }

    public void StartLoop() {
        _stop = false;
        _worker = new Thread(Loop);
        _worker.IsBackground = true;
        _worker.Start();
    }

    private void Loop() {
        byte[] msg = new byte[MSG_BUF_SIZE];
        byte[] rep = new byte[REPLY_BUF_SIZE];
        while (!_stop && _port != null && !_port.IsClosed && !_port.IsInvalid) {
            Array.Clear(msg, 0, msg.Length);
            int hr;
            try {
                hr = FilterGetMessage(_port, msg, (uint)MSG_BUF_SIZE, IntPtr.Zero);
            } catch {
                break;
            }
            if (hr != 0) {
                break;
            }

            uint replyLen = BitConverter.ToUInt32(msg, 0);
            ulong messageId = BitConverter.ToUInt64(msg, 8);
            uint reqPid = BitConverter.ToUInt32(msg, 20);
            uint pathUnits = BitConverter.ToUInt32(msg, 28);
            string ntPath = "";
            if (pathUnits > 0 && pathUnits < 1024) {
                ntPath = Encoding.Unicode.GetString(msg, 32, (int)pathUnits * 2);
            }

            uint outVer = HOLDFAST_PROTOCOL_VERSION;
            uint outVerdict = 0u;
            int sleepMs = 0;
            lock (_sync) {
                _totalMessages++;
                if (reqPid == (uint)_ownPid) {
                    _selfProcessHits++;
                }
                if (!string.IsNullOrEmpty(_targetSubstring) &&
                    ntPath.IndexOf(_targetSubstring, StringComparison.OrdinalIgnoreCase) >= 0) {
                    _matchedCount++;
                    outVer = _replyVersion;
                    outVerdict = _replyVerdict;
                    sleepMs = _delayMs;
                }
            }

            if (replyLen == 0) continue;
            if (sleepMs > 0) {
                Thread.Sleep(sleepMs);
            }
            Array.Clear(rep, 0, rep.Length);
            Array.Copy(BitConverter.GetBytes(messageId), 0, rep, 8, 8);
            Array.Copy(BitConverter.GetBytes(outVer), 0, rep, 16, 4);
            Array.Copy(BitConverter.GetBytes(outVerdict), 0, rep, 20, 4);
            try {
                FilterReplyMessage(_port, rep, (uint)REPLY_BUF_SIZE);
            } catch {
                break;
            }
        }
    }

    public void StopAndDisconnect() {
        _stop = true;
        if (_port != null) {
            try { _port.Dispose(); } catch { }
            _port = null;
        }
        if (_worker != null) {
            try { _worker.Join(3000); } catch { }
            _worker = null;
        }
    }

    public void Dispose() {
        StopAndDisconnect();
    }
}
'@
    Add-Type -TypeDefinition $code -Language CSharp | Out-Null
    $script:DriverClientLoaded = $true
}

function Invoke-Stage3DriverChecks {
    param(
        [Parameter(Mandatory = $true)]$EnvInfo,
        [Parameter(Mandatory = $true)][string]$RunTemp
    )
    $id = 'S3-2/3'
    $name = '9. Stage 3 Driver (Steps 2-3)'
    Write-Output ''
    Write-Output ('[Stage 3] {0}' -f $name)

    if ($SkipDriver) {
        Add-CheckResult -ItemId $id -ChecklistItem $name -SubCheck 'Stage 3 driver suite' -Mode Skipped -Status SKIPPED `
            -Expected 'Run Stage 3 driver checks' -Actual 'Skipped via -SkipDriver' -FinalState 'Unchanged'
        return
    }

    # Offline INF layout check if repo script is present
    if ($EnvInfo.RepoCheckPkgPresent) {
        try {
            $chkOut = (& $EnvInfo.RepoCheckPkgPath 2>&1) -join ' '
            Add-CheckResult -ItemId $id -ChecklistItem $name -SubCheck 'Offline INF layout parity (driver/check-packages.ps1)' -Mode Automated -Status PASS `
                -Expected ('Source INFs agree; target for build {0} is {1}' -f $EnvInfo.BuildNumber, $EnvInfo.ExpectedInfRel) `
                -Actual (Get-ShortText -Text $chkOut) `
                -FinalState 'Read-only check'
        } catch {
            Add-CheckResult -ItemId $id -ChecklistItem $name -SubCheck 'Offline INF layout parity (driver/check-packages.ps1)' -Mode Automated -Status FAIL `
                -Expected ('Source INFs agree; target for build {0} is {1}' -f $EnvInfo.BuildNumber, $EnvInfo.ExpectedInfRel) `
                -Actual (Get-ShortText -Text $_.Exception.Message) `
                -FinalState 'Read-only check'
        }
    }

    # Step 1 manual prerequisite status
    Add-CheckResult -ItemId $id -ChecklistItem $name -SubCheck 'Step 1 prereq: test-signing & lab cert' -Mode Manual -Status MANUAL `
        -Expected 'Lab cert trusted in Root & TrustedPublisher; bcdedit testsigning=Yes in disposable guest' `
        -Actual ('Current bcdedit testsigning={0} (script never modifies boot policy).' -f $EnvInfo.TestSigningState) `
        -FinalState 'Unchanged'
    Add-ManualAction -ItemId $id -Instruction 'Driver Step 1: In the disposable guest, trust the lab cert in LocalMachine\Root and LocalMachine\TrustedPublisher, run `bcdedit /set testsigning on`, reboot, and verify `bcdedit /enum {current}` shows `testsigning Yes`.'

    if (-not $EnvInfo.DriverRegistered) {
        Add-CheckResult -ItemId $id -ChecklistItem $name -SubCheck 'Steps 2-3 live driver load & protocol matrix' -Mode Skipped -Status SKIPPED `
            -Expected 'HoldfastMini driver registered (via INF Install / DiInstallDriver)' `
            -Actual ('HoldfastMini service key not found. Select {0} for build {1}, build/test-sign package, and install it first.' -f $EnvInfo.ExpectedInfRel, $EnvInfo.BuildNumber) `
            -FinalState 'Unchanged'
        Add-ManualAction -ItemId $id -Instruction ('Driver Step 2: Copy the test-signed package ({0}) to a short local path, install via INF Install or DiInstallDriver, then re-run this script.' -f $EnvInfo.ExpectedInfRel)
        return
    }

    if (-not $EnvInfo.FltmcPresent) {
        Add-CheckResult -ItemId $id -ChecklistItem $name -SubCheck 'Steps 2-3 live driver load' -Mode Skipped -Status SKIPPED `
            -Expected 'fltmc.exe present in System32' -Actual 'fltmc.exe not found' -FinalState 'Unchanged'
        return
    }

    $wasLoadedAtStart = $EnvInfo.DriverLoaded
    $loadedByScript = $false
    $svcWasRunning = Test-ServiceRunning -ServiceName $script:HOLDFAST_SERVICE_NAME
    $scratchDir = Join-Path $RunTemp 'driver-scratch'
    $client = $null

    try {
        # Step 2: fltmc load, fltmc filters, fltmc instances
        $loadMsg = 'already loaded'
        if (-not $wasLoadedAtStart) {
            $loadRes = Invoke-ExternalProcess -FilePath $EnvInfo.FltmcPath -Arguments ('load {0}' -f $script:HOLDFAST_DRIVER_NAME)
            if ($loadRes.ExitCode -ne 0 -and ($loadRes.StdErr + $loadRes.StdOut) -notmatch '0x801f0012|already') {
                Add-CheckResult -ItemId $id -ChecklistItem $name -SubCheck 'Step 2: fltmc load / filters / instances' -Mode Automated -Status FAIL `
                    -Expected 'fltmc load HoldfastMini succeeds and attaches to NTFS volume' `
                    -Actual ('fltmc load failed (exit {0}): {1}' -f $loadRes.ExitCode, (Get-ShortText -Text ($loadRes.StdErr + ' ' + $loadRes.StdOut))) `
                    -FinalState 'Driver not loaded'
                return
            }
            $loadedByScript = $true
            $loadMsg = 'loaded by script'
        }

        $fltRes = Invoke-ExternalProcess -FilePath $EnvInfo.FltmcPath -Arguments 'filters'
        $inFilters = ($fltRes.ExitCode -eq 0 -and $fltRes.StdOut -match ('(?im)^\s*{0}\b' -f [Regex]::Escape($script:HOLDFAST_DRIVER_NAME)))
        $instRes = Invoke-ExternalProcess -FilePath $EnvInfo.FltmcPath -Arguments ('instances -f {0}' -f $script:HOLDFAST_DRIVER_NAME)
        $hasNtfsInstance = ($instRes.ExitCode -eq 0 -and $instRes.StdOut -match 'Holdfast Instance' -and $instRes.StdOut -match '[A-Z]:')

        Add-CheckResult -ItemId $id -ChecklistItem $name -SubCheck 'Step 2: fltmc load, fltmc filters, fltmc instances' -Mode Automated `
            -Status $(if ($inFilters -and $hasNtfsInstance) { 'PASS' } else { 'FAIL' }) `
            -Expected 'HoldfastMini listed in fltmc filters and attached on NTFS volume in fltmc instances' `
            -Actual ('Load={0}, InFilters={1}, HasNTFSInstance={2}, RegistryInstanceKeyOk={3}, Instances={4}' -f $loadMsg, $inFilters, $hasNtfsInstance, $EnvInfo.DriverInstanceLayoutOk, (Get-ShortText -Text $instRes.StdOut)) `
            -FinalState 'Driver loaded for Step 3 tests'

        if (-not ($inFilters -and $hasNtfsInstance)) { return }

        # Pause Holdfast service temporarily so our test client exclusively owns \HoldfastScanPort
        if ($svcWasRunning) {
            Stop-Service -Name $script:HOLDFAST_SERVICE_NAME -ErrorAction Stop
            [void](Wait-UntilCondition -Condition {
                $s = Get-Service -Name $script:HOLDFAST_SERVICE_NAME -ErrorAction SilentlyContinue
                return ($null -ne $s -and $s.Status -eq 'Stopped')
            } -TimeoutSeconds 15)
        }

        # Step 3a: No-client create, read, rename of harmless scratch script
        New-Item -ItemType Directory -Path $scratchDir -Force | Out-Null
        $s1 = Join-Path $scratchDir 'noclient-a.ps1'
        $s2 = Join-Path $scratchDir 'noclient-b.ps1'
        $utf8 = New-Object System.Text.UTF8Encoding($false)
        [System.IO.File]::WriteAllText($s1, 'Write-Output "scratch-ok"', $utf8)
        $readBack = [System.IO.File]::ReadAllText($s1, $utf8)
        Move-Item -LiteralPath $s1 -Destination $s2 -Force
        $noClientOk = ($readBack -eq 'Write-Output "scratch-ok"' -and (Test-Path -LiteralPath $s2))
        Add-CheckResult -ItemId $id -ChecklistItem $name -SubCheck 'Step 3: No-client create, read, rename' -Mode Automated `
            -Status $(if ($noClientOk) { 'PASS' } else { 'FAIL' }) `
            -Expected 'With no client connected, scratch .ps1 create, read, and rename all succeed' `
            -Actual ('CreateReadRenameOk={0}' -f $noClientOk) `
            -FinalState 'Proceeding to connected client scenarios'

        # Step 3b: Connected fltlib.dll test client scenarios
        Initialize-DriverTestClientHelper
        $client = New-Object HoldfastMiniTestClient
        $hr1 = $client.Connect($script:HOLDFAST_DRIVER_PORT)
        if ($hr1 -ne 0) {
            Add-CheckResult -ItemId $id -ChecklistItem $name -SubCheck 'Step 3: fltlib.dll client scenarios' -Mode Automated -Status FAIL `
                -Expected 'Privileged client connects to \HoldfastScanPort (HRESULT 0)' `
                -Actual ('FilterConnectCommunicationPort failed with HRESULT 0x{0:X8}' -f $hr1) `
                -FinalState 'Restoring service/driver'
            return
        }

        # Single-client enforcement: second concurrent connection must fail
        $hr2 = [HoldfastMiniTestClient]::TryConnectOnce($script:HOLDFAST_DRIVER_PORT)
        $singleClientOk = ($hr2 -ne 0)

        $client.StartLoop()

        # Self-read non-recursion check
        $selfFile = Join-Path $scratchDir 'self-read.ps1'
        [System.IO.File]::WriteAllText($selfFile, 'Write-Output "self"', $utf8)
        $client.ConfigureRule('self-read.ps1', 1, 1, 0)
        $selfText = [System.IO.File]::ReadAllText($selfFile, $utf8)
        $noSelfRecursionOk = ($selfText -eq 'Write-Output "self"' -and $client.SelfProcessHits -eq 0)

        # Helper to trigger a script read from a separate child process
        $cmdExe = Join-Path $env:SystemRoot 'System32\cmd.exe'
        $probeChildRead = {
            param([string]$PathToRead)
            $r = Invoke-ExternalProcess -FilePath $cmdExe -Arguments ('/c type {0}' -f (Format-CliArg -Value $PathToRead)) -TimeoutMs 15000
            return $r
        }

        # Create scratch targets before setting block rules so write succeeds cleanly
        $fBlock = Join-Path $scratchDir 'block-target.ps1'
        $fAllow = Join-Path $scratchDir 'allow-target.ps1'
        $fTimeout = Join-Path $scratchDir 'timeout-target.ps1'
        $fBadVer = Join-Path $scratchDir 'badver-target.ps1'
        $fStall = Join-Path $scratchDir 'stalled-target.ps1'
        $fDisc = Join-Path $scratchDir 'disconnect-target.ps1'
        foreach ($f in @($fBlock, $fAllow, $fTimeout, $fBadVer, $fStall, $fDisc)) {
            [System.IO.File]::WriteAllText($f, 'Write-Output "scenario-ok"', $utf8)
        }

        # 1. Block (Version=1, Verdict=1) -> expect Access Denied
        $client.ConfigureRule('block-target.ps1', 1, 1, 0)
        $rBlock = & $probeChildRead $fBlock
        $blockOk = ($rBlock.ExitCode -ne 0 -and $client.MatchedCount -ge 1)

        # 2. Allow (Version=1, Verdict=0) -> expect success
        $client.ConfigureRule('allow-target.ps1', 1, 0, 0)
        $rAllow = & $probeChildRead $fAllow
        $allowOk = ($rAllow.ExitCode -eq 0 -and $rAllow.StdOut -match 'scenario-ok' -and $client.MatchedCount -ge 1)

        # 3. Timeout verdict (Version=1, Verdict=2) -> fail-open allow
        $client.ConfigureRule('timeout-target.ps1', 1, 2, 0)
        $rTimeout = & $probeChildRead $fTimeout
        $timeoutOk = ($rTimeout.ExitCode -eq 0 -and $rTimeout.StdOut -match 'scenario-ok' -and $client.MatchedCount -ge 1)

        # 4. Invalid protocol version (Version=99, Verdict=1) -> fail-open allow
        $client.ConfigureRule('badver-target.ps1', 99, 1, 0)
        $rBadVer = & $probeChildRead $fBadVer
        $badVerOk = ($rBadVer.ExitCode -eq 0 -and $rBadVer.StdOut -match 'scenario-ok' -and $client.MatchedCount -ge 1)

        # 5. Stalled listener (200ms > 75ms kernel timeout) -> fail-open allow
        $client.ConfigureRule('stalled-target.ps1', 1, 1, 200)
        $rStall = & $probeChildRead $fStall
        $stallOk = ($rStall.ExitCode -eq 0 -and $rStall.StdOut -match 'scenario-ok' -and $client.MatchedCount -ge 1)

        # 6. Disconnect -> fail-open allow
        $client.StopAndDisconnect()
        $rDisc = & $probeChildRead $fDisc
        $discOk = ($rDisc.ExitCode -eq 0 -and $rDisc.StdOut -match 'scenario-ok')

        $allProtoOk = ($singleClientOk -and $noSelfRecursionOk -and $blockOk -and $allowOk -and $timeoutOk -and $badVerOk -and $stallOk -and $discOk)
        Add-CheckResult -ItemId $id -ChecklistItem $name -SubCheck 'Step 3: Connected client protocol matrix (fltlib.dll)' -Mode Automated `
            -Status $(if ($allProtoOk) { 'PASS' } else { 'FAIL' }) `
            -Expected 'SingleClient=True, NoSelfRecursion=True, Block=Denied, Allow/Timeout/InvalidVersion/Stalled(>75ms)/Disconnect=Allowed' `
            -Actual ('SingleClient={0} (2ndHR=0x{1:X8}), NoSelfRec={2}, Block={3}, Allow={4}, Timeout={5}, InvalidVer={6}, Stalled={7}, Disconnect={8}' -f $singleClientOk, $hr2, $noSelfRecursionOk, $blockOk, $allowOk, $timeoutOk, $badVerOk, $stallOk, $discOk) `
            -FinalState 'Client disconnected; restoring baseline driver/service state'
    } catch {
        Add-CheckResult -ItemId $id -ChecklistItem $name -SubCheck 'Stage 3 driver checks' -Mode Automated -Status FAIL `
            -Expected 'Stage 3 driver checks complete cleanly' -Actual $_.Exception.Message -FinalState 'Cleaning up'
    } finally {
        if ($null -ne $client) {
            try { $client.Dispose() } catch { }
        }
        if ($loadedByScript) {
            try {
                $unRes = Invoke-ExternalProcess -FilePath $EnvInfo.FltmcPath -Arguments ('unload {0}' -f $script:HOLDFAST_DRIVER_NAME)
                $instAfter = Invoke-ExternalProcess -FilePath $EnvInfo.FltmcPath -Arguments ('instances -f {0}' -f $script:HOLDFAST_DRIVER_NAME)
                $gone = ($unRes.ExitCode -eq 0 -and $instAfter.StdOut -notmatch 'Holdfast Instance')
                Add-CheckResult -ItemId $id -ChecklistItem $name -SubCheck 'Step 4 cleanup: fltmc unload HoldfastMini' -Mode Automated `
                    -Status $(if ($gone) { 'PASS' } else { 'FAIL' }) `
                    -Expected 'Driver loaded by script unloads cleanly and instance disappears' `
                    -Actual ('UnloadExit={0}, InstanceGone={1}' -f $unRes.ExitCode, $gone) `
                    -FinalState 'Restored driver to unloaded baseline'
            } catch { }
        }
        if ($svcWasRunning) {
            try { Start-Service -Name $script:HOLDFAST_SERVICE_NAME -ErrorAction SilentlyContinue } catch { }
        }
    }

    Add-CheckResult -ItemId $id -ChecklistItem $name -SubCheck 'Step 3/4 manual: standard-user deny, Filter Verifier & DiUninstallDriver' -Mode Manual -Status MANUAL `
        -Expected 'Standard user cannot connect to \HoldfastScanPort; in-flight unload survives Filter Verifier; DiUninstallDriver + testsigning off cleans guest' `
        -Actual 'Requires non-admin user session, kernel verifier + debugger, and boot-policy cleanup.' `
        -FinalState 'Open for operator manual check'
    Add-ManualAction -ItemId $id -Instruction 'Driver Steps 3-4: From a standard user account confirm FilterConnectCommunicationPort(\HoldfastScanPort) returns ACCESS_DENIED; test unload under Filter Verifier with in-flight I/O; uninstall with DiUninstallDriver and run `bcdedit /set testsigning off` (or revert checkpoint).'
}

function Invoke-Stage2UninstallChecks {
    param(
        [Parameter(Mandatory = $true)]$EnvInfo,
        [Parameter(Mandatory = $true)][object[]]$InitialDnsBaseline
    )
    $id = 'S2-8'
    $name = '8. Uninstall'
    Write-Output ''
    Write-Output ('[Stage 2] {0}' -f $name)

    if ($SkipUninstall) {
        Add-CheckResult -ItemId $id -ChecklistItem $name -SubCheck 'Uninstall suite' -Mode Skipped -Status SKIPPED `
            -Expected 'Run uninstall-service and verify cleanup' -Actual 'Skipped via -SkipUninstall' -FinalState 'Holdfast left installed'
        return
    }
    if ([string]::IsNullOrEmpty($EnvInfo.ActiveExePath)) {
        Add-CheckResult -ItemId $id -ChecklistItem $name -SubCheck 'Prerequisites' -Mode Skipped -Status SKIPPED `
            -Expected 'Holdfast executable present' -Actual 'Holdfast exe not found' -FinalState 'Unchanged'
        return
    }

    # Prefer repo binary if present so uninstall-service can also delete Program Files\Holdfast\holdfast.exe
    $exe = if (-not [string]::IsNullOrEmpty($EnvInfo.RepoFallbackExe)) { $EnvInfo.RepoFallbackExe } else { $EnvInfo.ActiveExePath }

    try {
        $un = Invoke-HoldfastCli -ExePath $exe -ArgsList @('uninstall-service')
        $svcGone = ($null -eq (Get-Service -Name $script:HOLDFAST_SERVICE_NAME -ErrorAction SilentlyContinue))
        $webCfgGone = (-not (Test-Path -LiteralPath $EnvInfo.WebShieldConfigPath))
        $dnsNow = @(Get-NetworkDnsBaseline)
        $dnsDiffs = @(Compare-DnsBaselines -Before $InitialDnsBaseline -After $dnsNow)
        $fwSnap = Get-FirewallRuleSnapshot
        $fwClean = ($fwSnap.HoldfastRuleNames.Count -eq 0)
        $amsiClean = (-not (Test-RegistryKeyExists -RegistryPath ('HKLM:\SOFTWARE\Microsoft\AMSI\Providers\{0}' -f $script:HOLDFAST_AMSI_CLSID))) `
            -and (-not (Test-RegistryKeyExists -RegistryPath ('HKLM:\SOFTWARE\Classes\CLSID\{0}' -f $script:HOLDFAST_AMSI_CLSID)))
        $vpnSvcGone = ($null -eq (Get-Service -Name $script:HOLDFAST_VPN_SERVICE_NAME -ErrorAction SilentlyContinue))
        $vpnDirGone = (-not (Test-Path -LiteralPath (Join-Path (Join-Path $env:ProgramFiles 'Holdfast') 'vpn')))

        $okUninst = ($un.ExitCode -eq 0 -and $svcGone -and $webCfgGone -and $dnsDiffs.Count -eq 0 -and $fwClean -and $amsiClean -and $vpnSvcGone -and $vpnDirGone)
        Add-CheckResult -ItemId $id -ChecklistItem $name -SubCheck 'Service, DNS, firewall, AMSI & VPN cleanup' -Mode Automated `
            -Status $(if ($okUninst) { 'PASS' } else { 'FAIL' }) `
            -Expected 'uninstall-service exits 0; service removed; baseline DNS intact; 0 Holdfast FW rules; AMSI keys gone; VPN cleaned' `
            -Actual ('Exit={0}, ServiceGone={1}, WebCfgGone={2}, DnsDiffs={3}, FwClean={4}, AmsiClean={5}, VpnSvcGone={6}, VpnDirGone={7}' -f $un.ExitCode, $svcGone, $webCfgGone, $dnsDiffs.Count, $fwClean, $amsiClean, $vpnSvcGone, $vpnDirGone) `
            -FinalState $(if (Test-Path -LiteralPath $EnvInfo.ServiceExePath) { 'Uninstalled (Program Files exe still present if in-use; remove manually after restart)' } else { 'Uninstalled cleanly' })
    } catch {
        Add-CheckResult -ItemId $id -ChecklistItem $name -SubCheck 'Uninstall cleanup' -Mode Automated -Status FAIL `
            -Expected 'uninstall-service cleans up all Holdfast state' -Actual $_.Exception.Message -FinalState 'Error during uninstall'
    }

    Add-CheckResult -ItemId $id -ChecklistItem $name -SubCheck 'Post-uninstall restart & baseline re-check' -Mode Manual -Status MANUAL `
        -Expected 'After guest reboot, Holdfast service/DNS/firewall/AMSI/VPN remain absent/baseline' `
        -Actual 'Requires human guest restart after uninstall.' `
        -FinalState 'Open until verified post-reboot'
    Add-ManualAction -ItemId $id -Instruction 'Restart the guest VM after uninstall, re-run `verify-guest.ps1 -DryRun` to confirm service/AMSI/WebShield/VPN are absent, and revert the VM checkpoint.'
}

# ---------------------------------------------------------------------------
# Main Execution
# ---------------------------------------------------------------------------
# One section throwing must not end the run: record it as a FAIL and continue.
function Invoke-StageSection {
    param(
        [Parameter(Mandatory = $true)][string]$ItemId,
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][scriptblock]$Body
    )
    try {
        & $Body
    } catch {
        Add-CheckResult -ItemId $ItemId -ChecklistItem $Name -SubCheck 'Section ran without an uncaught error' -Mode Automated -Status FAIL `
            -Expected 'Section runs to completion' `
            -Actual (Get-ShortText -Text $_.Exception.Message) `
            -FinalState 'Section aborted here; later sections still run'
    }
}
$envInfo = Get-EnvironmentSnapshot

# Safety guards: automatically enforce DryRun if not elevated or not in a guest VM
if ($DryRun) {
    [void]$script:DryRunReasons.Add('Explicit -DryRun switch')
}
if (-not $envInfo.IsAdmin) {
    $script:EffectiveDryRun = $true
    [void]$script:DryRunReasons.Add('Current shell is not elevated (Administrator required for live mode)')
}
if (-not $envInfo.IsGuestVm -and -not $AllowHost) {
    $script:EffectiveDryRun = $true
    [void]$script:DryRunReasons.Add('Host does not appear to be a disposable guest VM (use a VM or pass -AllowHost when elevated)')
}

$mapping = Get-ChecklistMapping -EnvInfo $envInfo

Write-Output '========================================================================'
Write-Output 'Holdfast Guest Validation Harness (tools/verify-guest.ps1)'
Write-Output '========================================================================'
Write-Output ('Mode              : {0}' -f $(if ($script:EffectiveDryRun) { 'DRY-RUN (read-only; zero changes)' } else { 'LIVE (elevated guest validation)' }))
if ($script:DryRunReasons.Count -gt 0) {
    Write-Output ('DryRun Reason(s)  : {0}' -f ($script:DryRunReasons -join '; '))
}
Write-Output ('Windows Build     : {0} {1} (Build {2})' -f $envInfo.ProductName, $envInfo.DisplayVersion, $envInfo.BuildFull)
Write-Output ('Holdfast Revision : {0}' -f $envInfo.HoldfastRevision)
Write-Output ('Elevated (Admin)  : {0}' -f $envInfo.IsAdmin)
Write-Output ('Guest VM Check    : {0} ({1})' -f $envInfo.IsGuestVm, $envInfo.VmEvidence)
Write-Output ('Holdfast Installed: ServiceExe={0} (Exists={1}), Service={2}, FallbackExe={3}' -f $envInfo.ServiceExePath, $envInfo.ServiceExeExists, $envInfo.ServiceStatus, $(if ($envInfo.RepoFallbackExe) { $envInfo.RepoFallbackExe } else { 'none' }))
Write-Output ('DataDir           : {0} (Exists={1})' -f $envInfo.DataDirPath, $envInfo.DataDirExists)
Write-Output ('AMSI              : DllAvailable={0}, Registered={1}, FeatureBits={2}' -f $envInfo.AmsiDllAvailable, $envInfo.AmsiRegistered, $envInfo.AmsiFeatureBits)
Write-Output ('Web Shield        : ConfigPresent={0}, ActiveIPv4Adapters={1}' -f $envInfo.WebShieldEnabled, $envInfo.ActiveAdapterCount)
Write-Output ('WireGuard / VPN   : Installed={0}, TunnelSvc={1}, VpnConfigExists={2}' -f $envInfo.WireGuardInstalled, $envInfo.VpnTunnelExists, $envInfo.VpnConfigExists)
Write-Output ('Stage 3 Driver    : TargetINF={0} ({1}), Registered={2}, Loaded={3}, TestSigning={4}' -f $envInfo.ExpectedInfRel, $envInfo.ExpectedInstanceKey, $envInfo.DriverRegistered, $envInfo.DriverLoadedState, $envInfo.TestSigningState)
Write-Output ('Driver Package    : {0}' -f $envInfo.DriverPkgSummary)
Write-Output ''

Write-Output '--- Checklist Coverage Mapping (PLAN.md Stage 2 + driver/README.md Steps 2-3) ---'
foreach ($m in $mapping) {
    Write-Output ('[{0}] {1}' -f $m.Id, $m.Item)
    Write-Output ('  Coverage    : {0}' -f $m.Coverage)
    Write-Output ('  This Host   : {0}' -f $m.Disposition)
    Write-Output ('  Automated   : {0}' -f $m.Automated)
    Write-Output ('  Manual      : {0}' -f $m.Manual)
}

if ($script:EffectiveDryRun) {
    $wouldLog = if (-not [string]::IsNullOrWhiteSpace($LogPath)) { $LogPath } else { Join-Path $env:TEMP ('holdfast-verify-guest-{0}.log' -f $script:RunId) }
    Write-Output ''
    Write-Output ('DryRun complete. Nothing was changed and no files/locks were written (live mode would write atomic log to: {0}).' -f $wouldLog)
    $code = Get-ReadinessExitCode -Failed 0 -Open 0 -IsDryRun $true -IsRelease ([bool]$Release)
    if ($code -ne 0) { Write-Output ('Release mode: a dry run never certifies a release. Exit code: {0}' -f $code) }
    exit $code
}

# ---------------------------------------------------------------------------
# Live Mode Execution (Elevated Guest VM)
# ---------------------------------------------------------------------------
$script:EffectiveLogPath = if (-not [string]::IsNullOrWhiteSpace($LogPath)) {
    $LogPath
} else {
    Join-Path $env:TEMP ('holdfast-verify-guest-{0}.log' -f $script:RunId)
}

$runTemp = Join-Path $env:TEMP ('hf-verify-guest-' + $script:RunId)
$initialDnsBaseline = @(Get-NetworkDnsBaseline)

try {
    Acquire-RunLock
    New-Item -ItemType Directory -Path $runTemp -Force | Out-Null
    Save-VerificationLog -EnvInfo $envInfo

    Invoke-StageSection -ItemId 'S2-1' -Name '1. Service' -Body { Invoke-Stage2ServiceChecks -EnvInfo $envInfo -RunTemp $runTemp }
    Save-VerificationLog -EnvInfo $envInfo

    Invoke-StageSection -ItemId 'S2-2' -Name '2. AMSI' -Body { Invoke-Stage2AmsiChecks -EnvInfo $envInfo -RunTemp $runTemp }
    Save-VerificationLog -EnvInfo $envInfo

    Invoke-StageSection -ItemId 'S2-3' -Name '3. Web Shield' -Body { Invoke-Stage2WebShieldChecks -EnvInfo $envInfo -RunTemp $runTemp }
    Save-VerificationLog -EnvInfo $envInfo

    Invoke-StageSection -ItemId 'S2-4' -Name '4. Firewall' -Body { Invoke-Stage2FirewallChecks -EnvInfo $envInfo -RunTemp $runTemp }
    Save-VerificationLog -EnvInfo $envInfo

    Invoke-StageSection -ItemId 'S2-5' -Name '5. Recovery (VSS & Canary)' -Body { Invoke-Stage2RecoveryChecks -EnvInfo $envInfo -RunTemp $runTemp }
    Save-VerificationLog -EnvInfo $envInfo

    Invoke-StageSection -ItemId 'S2-6' -Name '6. VPN' -Body { Invoke-Stage2VpnChecks -EnvInfo $envInfo -RunTemp $runTemp }
    Save-VerificationLog -EnvInfo $envInfo

    Invoke-StageSection -ItemId 'S2-7' -Name '7. Optimizer and vault' -Body { Invoke-Stage2OptimizerAndVaultChecks -EnvInfo $envInfo -RunTemp $runTemp }
    Save-VerificationLog -EnvInfo $envInfo

    Invoke-StageSection -ItemId 'S3-2/3' -Name '9. Stage 3 Driver (Steps 2-3)' -Body { Invoke-Stage3DriverChecks -EnvInfo $envInfo -RunTemp $runTemp }
    Save-VerificationLog -EnvInfo $envInfo

    Invoke-StageSection -ItemId 'S2-8' -Name '8. Uninstall' -Body { Invoke-Stage2UninstallChecks -EnvInfo $envInfo -InitialDnsBaseline $initialDnsBaseline }
    Save-VerificationLog -EnvInfo $envInfo
} finally {
    Remove-DisposablePath -Path $runTemp
    Release-RunLock
}

Write-Output ''
Write-Output '========================================================================'
Write-Output 'Verification Summary'
Write-Output '========================================================================'
$rollupRows = Get-RollupSummary
foreach ($r in $rollupRows) {
    Write-Output ('{0} {1,-6} {2,-30} {3,-16} (pass={4}, fail={5}, skip={6}, manual={7})' -f $r.Box, $r.Id, $r.Item, $r.Rollup, $r.Pass, $r.Fail, $r.Skipped, $r.Manual)
}
Write-Output ''
Write-Output ('Log written atomically to: {0}' -f $script:EffectiveLogPath)

if ($script:ManualActions.Count -gt 0) {
    Write-Output ''
    Write-Output '--- Remaining Manual Operator Steps ---'
    $idx = 1
    foreach ($ma in $script:ManualActions) {
        Write-Output ('  {0}. [{1}] {2}' -f $idx, $ma.ItemId, $ma.Instruction)
        $idx++
    }
}

$totalFails = @($script:Results | Where-Object { $_.Status -eq 'FAIL' }).Count
$totalOpen = @($rollupRows | Where-Object { $_.Box -ne '[x]' }).Count
$code = Get-ReadinessExitCode -Failed $totalFails -Open $totalOpen -IsDryRun $script:EffectiveDryRun -IsRelease ([bool]$Release)
Write-Output ''
if ($totalFails -gt 0) {
    Write-Output ('Finished with {0} failed check(s). Exit code: {1}' -f $totalFails, $code)
} elseif ($totalOpen -gt 0) {
    Write-Output ('Finished with 0 automated failures; {0} checklist item(s) remain OPEN (manual/skipped parts). Exit code: {1}{2}' -f $totalOpen, $code, $(if ($Release) { ' (release gate not met)' } else { ' (diagnostic run; use -Release for the release gate)' }))
} else {
    Write-Output ('All checks passed and closed. Exit code: {0}' -f $code)
}
exit $code

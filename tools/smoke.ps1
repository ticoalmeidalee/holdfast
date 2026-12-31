# Checks that a built holdfast.exe works on its own, on any Windows PC or cloud VM: it downloads its rules and scans.
# Uses a throwaway data folder and changes no system settings. It avoids the test marker, which an installed guard would grab.
# Usage: powershell -NoProfile -ExecutionPolicy Bypass -File tools\smoke.ps1 <path to holdfast.exe>
param([Parameter(Mandatory)][string]$Exe)
$ErrorActionPreference = 'Stop'
$Exe = (Resolve-Path $Exe).Path
$root = Join-Path $env:TEMP "holdfast-smoke-$([guid]::NewGuid())"
$failures = 0
function Check($name, $expected, [string[]]$arguments) {
    & $Exe @arguments | Out-Host  # the pipe makes PowerShell wait for a windowed program
    if ($LASTEXITCODE -eq $expected) { Write-Output "ok   $name" }
    else { Write-Output "FAIL $name (expected exit $expected, got $LASTEXITCODE)"; $script:failures++ }
}

$before = $env:HOLDFAST_DATA
try {
    New-Item -ItemType Directory $root | Out-Null
    $env:HOLDFAST_DATA = Join-Path $root 'data'
    $clean = Join-Path $root 'clean.txt'
    $listed = Join-Path $root 'listed.txt'
    $hashes = Join-Path $root 'hashes.txt'
    Set-Content $clean 'an ordinary file'
    Set-Content $listed "a harmless file listed as malware for this check, $root"
    (Get-FileHash $listed -Algorithm SHA256).Hash | Set-Content -Encoding ascii $hashes

    # Signing reads the version from the file without running it, so an optimised build must still hold it.
    $version = (& $Exe version | Out-String).Trim()
    if ($version -and [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes($Exe)).Contains("HOLDFAST-VERSION:$version;")) { Write-Output "ok   states its version ($version)" }
    else { Write-Output "FAIL the version '$version' is not readable in the file"; $failures++ }
    Check 'no rules is never clean' 2 @('scan', $clean)
    Check 'downloads its own rules' 0 @('update')
    Check 'clean file' 0 @('scan', '--fresh', $clean)
    Check 'imports a hash' 0 @('add-hashes', $hashes)
    Check 'finds the listed file' 1 @('scan', $listed)
} finally {
    $env:HOLDFAST_DATA = $before
    if (Test-Path $root) { Remove-Item -Recurse -Force $root }
}
if ($failures) { Write-Output "$failures failure(s)"; exit 1 }
Write-Output 'holdfast works on this machine'
exit 0  # GitHub would otherwise report the last scan's exit code, which is 1 on purpose

# Tests the release-gate exit codes of tools/verify-guest.ps1. Read-only: the live run is a dry run.
# Usage: powershell -NoProfile -ExecutionPolicy Bypass -File tools\test-readiness.ps1
$ErrorActionPreference = 'Stop'
$script = Join-Path $PSScriptRoot 'verify-guest.ps1'
$ast = [System.Management.Automation.Language.Parser]::ParseFile($script, [ref]$null, [ref]$null)
$fn = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Get-ReadinessExitCode' }, $true)
if (-not $fn) { throw 'Get-ReadinessExitCode not found in verify-guest.ps1' }
. ([scriptblock]::Create($fn.Extent.Text))

$failures = 0
function Check($name, $expected, $actual) {
    if ($expected -eq $actual) { Write-Output "ok   $name" } else { Write-Output "FAIL $name (expected $expected, got $actual)"; $script:failures++ }
}

# Release gate: 0 only for a complete pass.
Check 'release all passed'       0 (Get-ReadinessExitCode -Failed 0 -Open 0 -IsDryRun $false -IsRelease $true)
Check 'release failed'           1 (Get-ReadinessExitCode -Failed 2 -Open 3 -IsDryRun $false -IsRelease $true)
Check 'release open/skip/manual' 2 (Get-ReadinessExitCode -Failed 0 -Open 1 -IsDryRun $false -IsRelease $true)
Check 'release missing items'    2 (Get-ReadinessExitCode -Failed 0 -Open 9 -IsDryRun $false -IsRelease $true)
Check 'release dry run'          2 (Get-ReadinessExitCode -Failed 0 -Open 0 -IsDryRun $true  -IsRelease $true)
# Diagnostic use keeps the old behavior.
Check 'diagnostic open'          0 (Get-ReadinessExitCode -Failed 0 -Open 4 -IsDryRun $false -IsRelease $false)
Check 'diagnostic failed'        1 (Get-ReadinessExitCode -Failed 1 -Open 0 -IsDryRun $false -IsRelease $false)

# End to end: a dry run of the real script never certifies a release.
$ps = (Get-Process -Id $PID).Path
& $ps -NoProfile -ExecutionPolicy Bypass -File $script -DryRun -Release *> $null
Check 'script -DryRun -Release'  2 $LASTEXITCODE
& $ps -NoProfile -ExecutionPolicy Bypass -File $script -DryRun *> $null
Check 'script -DryRun'           0 $LASTEXITCODE

if ($failures) { Write-Output "$failures failure(s)"; exit 1 }
Write-Output 'all readiness checks passed'

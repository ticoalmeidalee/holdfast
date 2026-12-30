# Offline only. Never installs the service or loads a driver.
param([string]$InfVerif)
$ErrorActionPreference = 'Stop'

$current = Join-Path $PSScriptRoot 'holdfast_minifilt.inf'
$earlier = Join-Path $PSScriptRoot 'pre-24h2\holdfast_minifilt.inf'
function Read-HoldfastInf([string]$Path) {
    return ((Get-Content -LiteralPath $Path | Where-Object { $_ -notmatch '^\s*(;|$)' }) -join [Environment]::NewLine)
}

$modern = Read-HoldfastInf $current
$legacy = Read-HoldfastInf $earlier
if (!$modern.Contains('[DefaultInstall.NTamd64.Services]') -or !$modern.Contains('AddReg         = MiniInstances')) {
    throw 'The x64 service must register its minifilter instance.'
}
foreach ($line in @(
    'HKR,"Instances","DefaultInstance",0x00000000,%InstanceName%',
    'HKR,"Instances\%InstanceName%","Altitude",0x00000000,%Altitude%',
    'HKR,"Instances\%InstanceName%","Flags",0x00010001,0'
)) {
    if (!$legacy.Contains($line) -or !$modern.Contains($line.Replace('"Instances', '"Parameters\Instances'))) {
        throw "Missing or incorrect instance registration: $line"
    }
}
if ($modern.Replace('"Parameters\Instances', '"Instances') -cne $legacy) {
    throw 'The two source INFs must agree except for their instance key locations.'
}
if ($InfVerif) {
    foreach ($path in @($earlier, $current)) {
        & $InfVerif /w $path
        if ($LASTEXITCODE -ne 0) { throw "InfVerif failed for $path ($LASTEXITCODE)" }
    }
}
Write-Output 'Windows 10 22H2 and Windows 11 x64 instance layouts agree.'

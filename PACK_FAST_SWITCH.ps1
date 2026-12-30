[CmdletBinding()]
param(
    [ValidateRange(1,8)][int]$Speed=4,
    [string]$OutDir='',
    [string]$LLVMBin='F:\Program Files\LLVM\bin',
    [string]$SDKRoot='C:\Program Files (x86)\Windows Kits\10'
)
$ErrorActionPreference='Stop'
if (!$OutDir) { $OutDir=Join-Path $PSScriptRoot 'dist' }
& (Join-Path $PSScriptRoot 'fast_switch\build.ps1') -LLVMBin $LLVMBin -SDKRoot $SDKRoot
$stage=Join-Path ([IO.Path]::GetTempPath()) ('ff7r-fast-switch-'+[Guid]::NewGuid().ToString('N'))
try {
    $mod=Join-Path $stage 'FastCombatSwitching'
    New-Item -ItemType Directory -Path (Join-Path $mod 'Native') -Force | Out-Null
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'FastCombatSwitching\Scripts') -Destination $mod -Recurse
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'FastCombatSwitching\enabled.txt') -Destination $mod
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'fast_switch\build\FastCombatSwitching.dll') -Destination (Join-Path $mod 'Native')
    $utf8=New-Object Text.UTF8Encoding($false)
    [IO.File]::WriteAllText((Join-Path $mod 'Scripts\config.lua'),"return { speed = $Speed }`n",$utf8)
    [IO.File]::WriteAllText((Join-Path $mod 'fast-switch-owner.txt'),'spiritsoftheuniverse/ff7r:FastCombatSwitching:v1',$utf8)
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'FAST_COMBAT_SWITCHING.md') -Destination (Join-Path $mod 'README.md')
    New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
    $zip=Join-Path $OutDir 'FastCombatSwitching.zip'
    Compress-Archive -LiteralPath $mod -DestinationPath $zip -Force
    Get-Item -LiteralPath $zip | Select-Object FullName,Length
} finally {
    if (Test-Path -LiteralPath $stage) { Remove-Item -LiteralPath $stage -Recurse -Force }
}

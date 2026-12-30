[CmdletBinding()]
param(
    [string]$UE4SSRoot='F:\SteamLibrary\steamapps\common\FINAL FANTASY VII REBIRTH\End\Binaries\Win64\ue4ss',
    [ValidateRange(1,8)][int]$Speed=4,
    [string]$LLVMBin='F:\Program Files\LLVM\bin',
    [string]$SDKRoot='C:\Program Files (x86)\Windows Kits\10'
)
$ErrorActionPreference='Stop'
$owner='spiritsoftheuniverse/ff7r:FastCombatSwitching:v1'
$mods=Join-Path $UE4SSRoot 'Mods'
$target=Join-Path $mods 'FastCombatSwitching'
if (Get-Process -Name 'ff7rebirth*' -ErrorAction SilentlyContinue) { throw 'Close Rebirth first.' }
if (!(Test-Path -LiteralPath $mods -PathType Container)) { throw "Missing UE4SS Mods directory: $mods" }
if (Test-Path -LiteralPath (Join-Path $mods 'UnrealProbe')) { throw 'UnrealProbe conflicts. Run UNINSTALL.ps1 first (or move it outside Mods).' }
$exe=Join-Path (Split-Path $UE4SSRoot -Parent) 'ff7rebirth_.exe'
if (!(Test-Path -LiteralPath $exe -PathType Leaf) -or
    (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash -ine '752807180c4ed919667ff0ec163046410187e873888dd75248e78aaa72e363dc') {
    throw 'Unsupported executable SHA-256; no files installed.'
}
function Assert-Owned([string]$p) {
    if ((Get-Item -LiteralPath $p -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Refusing reparse point: $p" }
    $marker=Join-Path $p 'fast-switch-owner.txt'
    if (!(Test-Path -LiteralPath $marker -PathType Leaf) -or (Get-Content -LiteralPath $marker -Raw).Trim() -ne $owner) {
        throw "Refusing to replace unowned mod: $p"
    }
}
if (Test-Path -LiteralPath $target) { Assert-Owned $target }
$work=Join-Path $UE4SSRoot ('.fast-switch-stage-'+[Guid]::NewGuid().ToString('N'))
$backup=Join-Path $UE4SSRoot ('.fast-switch-backup-'+[Guid]::NewGuid().ToString('N'))
try {
    & (Join-Path $PSScriptRoot 'PACK_FAST_SWITCH.ps1') -Speed $Speed -OutDir $work -LLVMBin $LLVMBin -SDKRoot $SDKRoot
    Expand-Archive -LiteralPath (Join-Path $work 'FastCombatSwitching.zip') -DestinationPath $work
    $stage=Join-Path $work 'FastCombatSwitching'
    Assert-Owned $stage
    foreach ($file in @('enabled.txt','Scripts\main.lua','Scripts\config.lua','Native\FastCombatSwitching.dll')) {
        if (!(Test-Path -LiteralPath (Join-Path $stage $file) -PathType Leaf)) { throw "Package missing $file" }
    }
    if (Test-Path -LiteralPath $target) { Move-Item -LiteralPath $target -Destination $backup }
    try { Move-Item -LiteralPath $stage -Destination $target }
    catch {
        if ((Test-Path -LiteralPath $backup) -and !(Test-Path -LiteralPath $target)) { Move-Item -LiteralPath $backup -Destination $target }
        throw
    }
    if (Test-Path -LiteralPath $backup) { Assert-Owned $backup; Remove-Item -LiteralPath $backup -Recurse -Force }
} finally {
    if (Test-Path -LiteralPath $work) { Remove-Item -LiteralPath $work -Recurse -Force }
}
Write-Host "Installed $target at ${Speed}x. Launch Rebirth normally."

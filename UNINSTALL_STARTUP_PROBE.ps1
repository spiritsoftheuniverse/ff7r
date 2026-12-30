[CmdletBinding()]
param(
    [string]$UE4SSRoot = 'F:\SteamLibrary\steamapps\common\FINAL FANTASY VII REBIRTH\End\Binaries\Win64\ue4ss'
)
$ErrorActionPreference = 'Stop'
$owner = 'spiritsoftheuniverse/ff7r:RebirthStartupProbe:v1'
$target = Join-Path $UE4SSRoot 'Mods\RebirthStartupProbe'
if (!(Test-Path -LiteralPath $target)) { Write-Host 'RebirthStartupProbe is not installed.'; return }
$item = Get-Item -LiteralPath $target -Force
if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Refusing to remove reparse point: $target" }
$marker = Join-Path $target '.startup-probe-owner'
if (!(Test-Path -LiteralPath $marker -PathType Leaf) -or (Get-Content -LiteralPath $marker -Raw).Trim() -ne $owner) {
    throw "Refusing to remove unowned mod directory: $target"
}
Remove-Item -LiteralPath $target -Recurse -Force
Write-Host "Removed $target. Other mods, saves, caches and captures were left untouched."

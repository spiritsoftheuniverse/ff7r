[CmdletBinding()]
param(
    [string]$UE4SSRoot = 'F:\SteamLibrary\steamapps\common\FINAL FANTASY VII REBIRTH\End\Binaries\Win64\ue4ss'
)
$ErrorActionPreference = 'Stop'
$owner = 'spiritsoftheuniverse/ff7r:UnrealProbe:v1'
$target = Join-Path $UE4SSRoot 'Mods\UnrealProbe'
if (Get-Process -Name 'ff7rebirth*' -ErrorAction SilentlyContinue) { throw 'Close Rebirth first.' }
if (!(Test-Path -LiteralPath $target)) { Write-Host 'UnrealProbe is not installed.'; return }
$item = Get-Item -LiteralPath $target -Force
if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Refusing reparse point: $target" }
$marker = Join-Path $target '.unrealprobe-owner'
if (!(Test-Path -LiteralPath $marker -PathType Leaf) -or (Get-Content -LiteralPath $marker -Raw).Trim() -ne $owner) {
    throw "Refusing to remove an unowned mod: $target"
}
Remove-Item -LiteralPath $target -Recurse -Force
Write-Host 'UnrealProbe removed. External captures and all other mods left untouched.'

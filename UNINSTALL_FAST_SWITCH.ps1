[CmdletBinding()]
param([string]$UE4SSRoot='F:\SteamLibrary\steamapps\common\FINAL FANTASY VII REBIRTH\End\Binaries\Win64\ue4ss')
$ErrorActionPreference='Stop'
if (Get-Process -Name 'ff7rebirth*' -ErrorAction SilentlyContinue) { throw 'Close Rebirth first.' }
$target=Join-Path $UE4SSRoot 'Mods\FastCombatSwitching'
if (!(Test-Path -LiteralPath $target)) { Write-Host 'Not installed.'; return }
$marker=Join-Path $target 'fast-switch-owner.txt'
if ((Get-Item -LiteralPath $target -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Refusing reparse point.' }
if (!(Test-Path -LiteralPath $marker -PathType Leaf) -or
    (Get-Content -LiteralPath $marker -Raw).Trim() -ne 'spiritsoftheuniverse/ff7r:FastCombatSwitching:v1') { throw 'Refusing to remove an unowned mod.' }
Remove-Item -LiteralPath $target -Recurse -Force
Write-Host 'FastCombatSwitching removed. No game files or other mods changed.'

[CmdletBinding()]
param(
    [string]$UE4SSRoot = 'F:\SteamLibrary\steamapps\common\FINAL FANTASY VII REBIRTH\End\Binaries\Win64\ue4ss',
    [string]$CaptureDir = '',
    [string]$SdkPlan = '',
    [ValidateSet('transition','minimal','empty','full')][string]$SampleMode = 'transition',
    [ValidateRange(16,1000)][int]$IntervalMs = 16,
    [ValidateRange(1,120)][int]$DurationSeconds = 60,
    [switch]$LuaOnly,
    [ValidateRange(1,8)][int]$SwitchSpeed = 4,
    [switch]$LeaderProbe,
    [string[]]$ExtraHook = @(),
    [string]$CameraClass = 'EndPlayerCameraManager',
    [string]$ControllerClass = 'EndPlayerControllerBP_C'
)
$ErrorActionPreference = 'Stop'
if ([string]::IsNullOrWhiteSpace($CaptureDir)) { $CaptureDir = Join-Path $PSScriptRoot 'captures' }
$owner = 'spiritsoftheuniverse/ff7r:UnrealProbe:v1'
$mods = Join-Path $UE4SSRoot 'Mods'
$target = Join-Path $mods 'UnrealProbe'
$source = Join-Path $PSScriptRoot 'UnrealProbe'
if (Get-Process -Name 'ff7rebirth*' -ErrorAction SilentlyContinue) { throw 'Close Rebirth first.' }
if (Test-Path -LiteralPath (Join-Path $mods 'FastCombatSwitching')) { throw 'FastCombatSwitching conflicts. Run UNINSTALL_FAST_SWITCH.ps1 first.' }
if (!(Test-Path -LiteralPath $mods -PathType Container)) { throw "UE4SS Mods directory does not exist: $mods" }
if (!(Test-Path -LiteralPath (Join-Path $source 'Scripts\main.lua') -PathType Leaf)) { throw 'Probe source missing.' }
function Assert-Owned([string]$Path) {
    $item = Get-Item -LiteralPath $Path -Force
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Refusing reparse point: $Path" }
    $marker = Join-Path $Path '.unrealprobe-owner'
    if (!(Test-Path -LiteralPath $marker -PathType Leaf) -or (Get-Content -LiteralPath $marker -Raw).Trim() -ne $owner) {
        throw "Refusing to overwrite an unowned mod: $Path"
    }
}
if (Test-Path -LiteralPath $target) { Assert-Owned $target }
$abs = [IO.Path]::GetFullPath($CaptureDir)
$targetAbs = [IO.Path]::GetFullPath($target).TrimEnd('\')
if ($abs.TrimEnd('\') -ieq $targetAbs -or $abs.StartsWith($targetAbs + '\', [StringComparison]::OrdinalIgnoreCase)) {
    throw 'Capture directory must be outside the installed mod.'
}
foreach ($hook in $ExtraHook) {
    if ($hook -notmatch '^/[^\s]+:[^\s]+$') { throw "Invalid exact UFunction path: $hook" }
}
foreach ($class in @($CameraClass,$ControllerClass)) {
    if ($class -notmatch '^[A-Za-z0-9_]+$') { throw "Invalid short class name: $class" }
}
New-Item -ItemType Directory -Path $abs -Force | Out-Null
function LuaString([string]$Value) {
    if ($Value -match '[\x00-\x1f]') { throw 'Control characters in Lua config value.' }
    return '"' + $Value.Replace('\','\\').Replace('"','\"') + '"'
}
$planConfig = 'nil'
if ($SdkPlan) {
    $SdkPlan = (Resolve-Path -LiteralPath $SdkPlan).Path
    if (!(Test-Path -LiteralPath $SdkPlan -PathType Leaf) -or (Get-Item -LiteralPath $SdkPlan).Length -gt 65536) { throw 'SDK plan must be a file of at most 64 KiB.' }
    $planConfig = LuaString ((Join-Path $targetAbs 'Scripts\sdk_plan.tsv').Replace('\','/'))
}
$nativeConfig = 'nil'
if (!$LuaOnly) { $nativeConfig = LuaString ((Join-Path $targetAbs 'Native').Replace('\','/')) }
$hooks = ($ExtraHook | ForEach-Object { LuaString $_ }) -join ', '
$config = @"
return {
    capture_dir = $(LuaString ($abs.Replace('\','/'))),
    profile = "profiles.rebirth_camera",
    native_root = $nativeConfig,
    sample_mode = "$SampleMode",
    interval_ms = $IntervalMs,
    duration_s = $DurationSeconds,
    extra_hooks = {$hooks},
    sdk_plan = $planConfig,
    leader_probe = $($LeaderProbe.IsPresent.ToString().ToLowerInvariant()),
    sample_classes = {PlayerCameraManager=$(LuaString $CameraClass), PlayerController=$(LuaString $ControllerClass)}
}
"@
# Stage outside Mods, so even a failed deployment never leaves an enabled second copy.
$stage = Join-Path $UE4SSRoot ('.unrealprobe-stage-' + [Guid]::NewGuid().ToString('N'))
$backup = Join-Path $UE4SSRoot ('.unrealprobe-backup-' + [Guid]::NewGuid().ToString('N'))
try {
    New-Item -ItemType Directory -Path $stage | Out-Null
    Copy-Item -LiteralPath (Join-Path $source 'Scripts') -Destination $stage -Recurse
    Copy-Item -LiteralPath (Join-Path $source 'enabled.txt') -Destination $stage
    if (!$LuaOnly) {
        $native = Join-Path $stage 'Native'
        New-Item -ItemType Directory -Path $native | Out-Null
        $exe = Join-Path (Split-Path $UE4SSRoot -Parent) 'ff7rebirth_.exe'
        # Validate before replacing the previous installation.
        & py -3 (Join-Path $PSScriptRoot 'tools\unified_config.py') --exe $exe --out (Join-Path $native 'unified.template.txt') --switch-speed $SwitchSpeed
        if ($LASTEXITCODE -ne 0) { throw 'Native probe validation failed; existing installation unchanged.' }
        & (Join-Path $PSScriptRoot 'native_tracer\build.ps1')
        Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'native_tracer\build\UnrealProbeNativeTracer.dll') -Destination $native
    }
    if ($SdkPlan) { Copy-Item -LiteralPath $SdkPlan -Destination (Join-Path $stage 'Scripts\sdk_plan.tsv') }
    [IO.File]::WriteAllText((Join-Path $stage 'Scripts\local_config.lua'), $config, (New-Object Text.UTF8Encoding($false)))
    [IO.File]::WriteAllText((Join-Path $stage '.unrealprobe-owner'), $owner)
    if (Test-Path -LiteralPath $target) { Move-Item -LiteralPath $target -Destination $backup }
    try { Move-Item -LiteralPath $stage -Destination $target }
    catch {
        if ((Test-Path -LiteralPath $backup) -and !(Test-Path -LiteralPath $target)) {
            Move-Item -LiteralPath $backup -Destination $target
        }
        throw
    }
    if (Test-Path -LiteralPath $backup) { Assert-Owned $backup; Remove-Item -LiteralPath $backup -Recurse -Force }
} finally {
    if (Test-Path -LiteralPath $stage) { Remove-Item -LiteralPath $stage -Recurse -Force }
}
Write-Host "Installed $target"
Write-Host "Captures: $abs"
if (!$LuaOnly) { Write-Host "F8 camera-switch trial: ${SwitchSpeed}x; F10 stops/restores and exports." }
Write-Host 'No mods.txt, PAKs, saves or other mods changed. Restart the game.'

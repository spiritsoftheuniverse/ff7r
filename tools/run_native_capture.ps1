[CmdletBinding()]
param(
    [ValidateSet('baseline', 'switching', 'movement')]
    [string]$Scenario = 'baseline',
    [string]$Exe = 'F:\SteamLibrary\steamapps\common\FINAL FANTASY VII REBIRTH\End\Binaries\Win64\ff7rebirth_.exe',
    [string]$OutDir = '',
    [ValidateRange(5, 120)][int]$DurationSeconds = 30,
    [ValidateRange(0, 30)][int]$CountdownSeconds = 5,
    [ValidateRange(256, 65536)][int]$Capacity = 32768,
    [ValidateSet('phase_a', 'phase_b', 'phase_b_input')][string]$Profile = 'phase_b_input',
    [switch]$AllowExperiment,
    [switch]$SkipCameraLeapCheck
)
$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($OutDir)) { $OutDir = Join-Path $repo 'captures' }
if (!(Test-Path -LiteralPath $Exe -PathType Leaf)) { throw "Executable not found: $Exe" }
$game = @(Get-Process | Where-Object { $_.Path -eq $Exe })
if ($game.Count -ne 1) { throw "Expected exactly one running Rebirth process, found $($game.Count)" }
$gamePid = $game[0].Id
$tool = Join-Path $PSScriptRoot 'native_trace.py'
$build = Join-Path $repo 'native_tracer\build.ps1'
$dll = Join-Path $repo 'native_tracer\build\UnrealProbeNativeTracer.dll'
if (!(Test-Path -LiteralPath $dll -PathType Leaf)) {
    Write-Host 'Building native tracer DLL...'
    & powershell -NoProfile -ExecutionPolicy Bypass -File $build
    if ($LASTEXITCODE -ne 0) { throw 'native tracer build failed' }
}
# Preflight: read-only CameraLeapTime inspection. Never change it here.
if (!$SkipCameraLeapCheck.IsPresent) {
    $inspect = & py -3 (Join-Path $PSScriptRoot 'camera_leap_runtime.py') --pid $gamePid --exe $Exe 2>&1 | Out-String
    try { $state = $inspect | ConvertFrom-Json } catch { throw "CameraLeapTime preflight failed: $inspect" }
    if ($null -eq $state.live_value) { throw "CameraLeapTime preflight did not return a live value: $inspect" }
    if ($state.live_value -eq 1) {
        throw 'CameraLeapTime is still set to the v13 trial value 1. Restore the original value (3 or 4) before collecting evidence.'
    }
    if (@(3, 4) -notcontains [int]$state.live_value) {
        throw "CameraLeapTime live value is $($state.live_value), not an original value (3 or 4). Refusing capture."
    }
    Write-Host "CameraLeapTime live value = $($state.live_value) (original; baseline condition satisfied)"
}
& py -3 $tool validate --exe $Exe --profile $Profile | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'executable validation failed' }
New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
$stamp = Get-Date -Format 'yyyyMMdd-HHmmssfff'
$out = Join-Path (Resolve-Path $OutDir) ("native_{0}_{1}_{2}.jsonl" -f $Scenario, $gamePid, $stamp)
Write-Host ''
Write-Host "=== Native capture scenario: $Scenario ==="
switch ($Scenario) {
    'baseline' {
        Write-Host 'Stationary combat baseline: stand still in battle, do NOT switch characters and do NOT move.'
    }
    'switching' {
        Write-Host 'Switch between Cloud, Tifa and Barret repeatedly. Wait ~2 seconds for each transition to settle before the next switch.'
    }
    'movement' {
        Write-Host 'Move the currently controlled character (walk/run/strafe). Do NOT switch characters.'
    }
}
Write-Host "Profile: $Profile. In UnrealProbe: press F8 to start the JSONL capture when recording begins; keep F7 (UFunction hooks) detached."
Write-Host 'Markers read the shared high-resolution clock file native_clock_shared.bin from the UnrealProbe capture directory.'
Write-Host 'phase_b_input records a pre-trigger ring and only flushes around SetPartyLeaderType dispatch hits; press D-pad Left/Right during the window.'
Write-Host "The native tracer starts in $CountdownSeconds s and runs for $DurationSeconds s."
Write-Host 'Press F10 near the end to export the matching UnrealProbe capture.'
for ($i = $CountdownSeconds; $i -gt 0; $i--) {
    Write-Host "  starting in $i..."
    Start-Sleep -Seconds 1
}
Write-Host "Starting: $out"
$startArgs = @('--pid', $gamePid, '--exe', $Exe, '--out', $out, '--capacity', $Capacity, '--profile', $Profile)
if ($AllowExperiment.IsPresent) { $startArgs += '--allow-experiment' }
& py -3 $tool start @startArgs
if ($LASTEXITCODE -ne 0) { throw 'native tracer start failed' }
Write-Host "RECORDING ($DurationSeconds s). Perform the scenario now."
Start-Sleep -Seconds $DurationSeconds
Write-Host 'Stopping and restoring all patched bytes...'
& py -3 $tool stop --pid $gamePid --exe $Exe --out $out
if ($LASTEXITCODE -ne 0) { throw 'native tracer stop failed; check restore status above' }
Write-Host "Native trace: $out"
Write-Host 'Use the matching UnrealProbe capture_*.jsonl for marker correlation in analyze_native_trace.py.'

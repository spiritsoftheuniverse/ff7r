[CmdletBinding()]
param(
    [ValidateSet('auto', 'full', 'ue4ss_only', 'vanilla')][string]$ModConfiguration = 'auto',
    [ValidateSet('unknown', 'warm', 'post_reboot')][string]$CacheCondition = 'unknown',
    [ValidateSet('auto', 'ue4ss', 'external_only')][string]$ProbeConfiguration = 'auto',
    [ValidateSet('full', 'etw_only', 'etw_process_sampler', 'etw_window_observer', 'etw_probe')][string]$CaptureMode = 'full',
    [ValidateRange(20, 3600)][int]$TimeoutSeconds = 300,
    [string]$OutDir = '',
    [string]$Exe = 'F:\SteamLibrary\steamapps\common\FINAL FANTASY VII REBIRTH\End\Binaries\Win64\ff7rebirth_.exe',
    [ValidateSet('direct', 'steam')][string]$LaunchMode = 'steam',
    [switch]$ManualLaunch,
    [ValidateRange(20, 1000)][int]$ProcessIntervalMs = 100,
    [ValidateRange(50, 2000)][int]$ThreadIntervalMs = 250,
    [ValidateRange(100, 2000)][int]$WindowIntervalMs = 250,
    [switch]$NoEtw,
    [switch]$NoWindowObserve,
    [switch]$WindowAutoStop,
    [switch]$KeepThumbnails,
    [string]$ManualMarkerFile = '',
    [switch]$NoElevate,
    [switch]$DryRun,
    [switch]$AllowRunning,
    [switch]$KeepProbe,
    [switch]$ElevatedChild
)
$ErrorActionPreference = 'Stop'
$repo = $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($OutDir)) { $OutDir = Join-Path $repo 'captures\startup' }
$OutDir = [IO.Path]::GetFullPath($OutDir)

function Quote-Arg([string]$a) {
    if ($a -match '[\s"]') { return '"' + ($a -replace '"', '\"') + '"' }
    return $a
}

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
$isAdmin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

if (!$isAdmin -and !$NoElevate -and !$DryRun -and !$ElevatedChild) {
    Write-Host 'WPR kernel/file/stack tracing requires elevation. Requesting elevated child process (UAC)...'
    $argTokens = @('-ElevatedChild',
                   '-ModConfiguration', $ModConfiguration,
                   '-CacheCondition', $CacheCondition,
                   '-ProbeConfiguration', $ProbeConfiguration,
                   '-CaptureMode', $CaptureMode,
                   '-TimeoutSeconds', $TimeoutSeconds,
                   '-OutDir', $OutDir,
                   '-Exe', $Exe,
                   '-LaunchMode', $LaunchMode,
                   '-ProcessIntervalMs', $ProcessIntervalMs,
                   '-ThreadIntervalMs', $ThreadIntervalMs,
                   '-WindowIntervalMs', $WindowIntervalMs)
    if ($NoEtw) { $argTokens += '-NoEtw' }
    if ($NoWindowObserve) { $argTokens += '-NoWindowObserve' }
    if ($WindowAutoStop) { $argTokens += '-WindowAutoStop' }
    if ($KeepThumbnails) { $argTokens += '-KeepThumbnails' }
    if ($ManualLaunch) { $argTokens += '-ManualLaunch' }
    if ($ManualMarkerFile) { $argTokens += @('-ManualMarkerFile', $ManualMarkerFile) }
    if ($AllowRunning) { $argTokens += '-AllowRunning' }
    if ($KeepProbe) { $argTokens += '-KeepProbe' }
    $tmp = Join-Path ([IO.Path]::GetTempPath()) ('startup-capture-' + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $tmp -Force | Out-Null
    $logPath = Join-Path $tmp 'child.log'
    $wrapper = Join-Path $tmp 'elevated-run.ps1'
    function SingleQ([string]$s) { return "'" + ($s -replace "'", "''") + "'" }
    $quoted = ($argTokens | ForEach-Object { SingleQ $_ }) -join ' '
    $scriptQ = SingleQ $PSCommandPath
    $logQ = SingleQ $logPath
    $wrapperText = "& $scriptQ $quoted *> $logQ`r`nexit `$LASTEXITCODE`r`n"
    [IO.File]::WriteAllText($wrapper, $wrapperText, (New-Object Text.UTF8Encoding($false)))
    try {
        # Start-Process -Verb RunAs cannot be combined with output redirection; the
        # wrapper redirects the child's full output to a log file instead.
        $p = Start-Process -FilePath 'powershell.exe' -Verb RunAs -Wait -PassThru -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $wrapper)
        if (Test-Path -LiteralPath $logPath) { Get-Content -LiteralPath $logPath -Raw | Write-Host -NoNewline }
        exit $p.ExitCode
    } catch {
        Write-Host "Elevation failed or was cancelled: $($_.Exception.Message)"
        Write-Host 'Re-run with -NoElevate to capture without ETW (degraded: no CPU stacks, context switches, file IO or GPU present events).'
        exit 1
    } finally {
        Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Push-Location $repo
try {
    $pyArgs = @('-3', '-m', 'tools.startup.run_capture',
        '--out-dir', $OutDir,
        '--exe', $Exe,
        '--launch-mode', $LaunchMode,
        '--capture-mode', $CaptureMode,
        '--mod-configuration', $ModConfiguration,
        '--cache-condition', $CacheCondition,
        '--probe-configuration', $ProbeConfiguration,
        '--timeout', $TimeoutSeconds,
        '--process-interval-ms', $ProcessIntervalMs,
        '--thread-interval-ms', $ThreadIntervalMs,
        '--window-interval-ms', $WindowIntervalMs)
    if ($NoEtw) { $pyArgs += '--no-etw' }
    if ($NoWindowObserve) { $pyArgs += '--no-window-observe' }
    if ($WindowAutoStop) { $pyArgs += '--window-auto-stop' }
    if ($KeepThumbnails) { $pyArgs += '--keep-thumbnails' }
    if ($ManualLaunch) { $pyArgs += '--manual-launch' }
    if ($ManualMarkerFile) { $pyArgs += @('--manual-marker-file', $ManualMarkerFile) }
    if ($DryRun) { $pyArgs += '--dry-run' }
    if ($AllowRunning) { $pyArgs += '--allow-running' }
    if ($KeepProbe) { $pyArgs += '--keep-probe' }
    & py @pyArgs
    exit $LASTEXITCODE
} finally {
    Pop-Location
}

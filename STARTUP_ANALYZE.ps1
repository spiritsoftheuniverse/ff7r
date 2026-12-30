[CmdletBinding()]
param(
    [switch]$Latest,
    [Parameter(Position = 0)][string]$RunDir = '',
    [string]$CapturesRoot = '',
    [int]$Disassemble = 0,
    [switch]$Quiet
)
# Offline re-analysis of an existing capture.  Reuses etw_events.jsonl, probe,
# window, UE4SS log and manifest evidence; never relaunches Rebirth, never
# re-extracts ETW, and requires no elevation.
$ErrorActionPreference = 'Stop'
$repo = $PSScriptRoot
$pyArgs = @('-3', '-m', 'tools.startup.analyze_startup')
if (![string]::IsNullOrWhiteSpace($RunDir)) {
    $pyArgs += @('--run', $RunDir)
} else {
    # Default / -Latest both analyze the newest run with captured evidence.
    $pyArgs += '--latest'
    if (![string]::IsNullOrWhiteSpace($CapturesRoot)) { $pyArgs += @('--captures-root', $CapturesRoot) }
}
if ($Disassemble -gt 0) { $pyArgs += @('--disassemble', $Disassemble) }
if ($Quiet) { $pyArgs += '--quiet' }
Push-Location $repo
try {
    & py @pyArgs
    exit $LASTEXITCODE
} finally {
    Pop-Location
}

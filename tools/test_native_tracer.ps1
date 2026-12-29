[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
Write-Host '=== Build tracer DLL ==='
& powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $repo 'native_tracer\build.ps1')
if ($LASTEXITCODE -ne 0) { throw 'build failed' }
Write-Host '=== Unit tests ==='
& py -3 (Join-Path $repo 'tests\test_native_trace.py') -v
if ($LASTEXITCODE -ne 0) { throw 'unit tests failed' }
Write-Host '=== Native hook integration test (mock x64 process) ==='
& py -3 (Join-Path $repo 'tests\test_native_tracer_integration.py') -v
if ($LASTEXITCODE -ne 0) { throw 'integration test failed' }
Write-Host 'All native tracer tests passed.'

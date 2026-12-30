[CmdletBinding()]
param([string]$LLVMBin='F:\Program Files\LLVM\bin',
      [string]$SDKRoot='C:\Program Files (x86)\Windows Kits\10')
$ErrorActionPreference='Stop'
$root=Split-Path $PSScriptRoot -Parent
& (Join-Path $root 'fast_switch\build.ps1') -LLVMBin $LLVMBin -SDKRoot $SDKRoot
& py -3 -m unittest discover -s (Join-Path $root 'tests') -p 'test_fast_switch.py' -v
if ($LASTEXITCODE -ne 0) { throw 'Standalone contract tests failed' }
# The existing portable tests use assert and can be run with MSYS2 g++.
$gxx=Get-Command g++ -ErrorAction Stop
$tmp=Join-Path ([IO.Path]::GetTempPath()) ('fast-switch-test-'+[Guid]::NewGuid().ToString('N')+'.exe')
try {
    & $gxx.Source -std=c++17 -Wall -Wextra -Werror (Join-Path $root 'tests\test_fast_switch.cpp') -o $tmp
    if ($LASTEXITCODE -ne 0) { throw 'C++ regression build failed' }
    & $tmp
    if ($LASTEXITCODE -ne 0) { throw 'C++ regression failed' }
} finally {
    if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force }
}

# Run the Lua bootstrap mock if a standalone Lua interpreter is available.
$lua=Get-Command lua -ErrorAction SilentlyContinue
if ($lua) {
    Push-Location $root
    try {
        & $lua.Source (Join-Path $root 'tests\mock_fast_switch.lua')
        if ($LASTEXITCODE -ne 0) { throw 'Lua bootstrap mock failed' }
    } finally { Pop-Location }
}

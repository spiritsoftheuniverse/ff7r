[CmdletBinding()]
param(
    [string]$OutDir = '',
    [string]$LLVMBin = 'F:\Program Files\LLVM\bin',
    [string]$SDKRoot = 'C:\Program Files (x86)\Windows Kits\10'
)
$ErrorActionPreference = 'Stop'
if ([string]::IsNullOrWhiteSpace($OutDir)) { $OutDir = Join-Path $PSScriptRoot 'build' }
$source = $PSScriptRoot
$clang = Join-Path $LLVMBin 'clang.exe'
$clangCl = Join-Path $LLVMBin 'clang-cl.exe'
$lld = Join-Path $LLVMBin 'lld-link.exe'
foreach ($tool in @($clang, $clangCl, $lld)) {
    if (!(Test-Path -LiteralPath $tool -PathType Leaf)) { throw "Missing LLVM tool: $tool" }
}
$incRoot = Join-Path $SDKRoot 'Include'
$libRoot = Join-Path $SDKRoot 'Lib'
$ver = Get-ChildItem -LiteralPath $incRoot -Directory -ErrorAction SilentlyContinue |
    Where-Object { Test-Path (Join-Path $_.FullName 'ucrt') } |
    Sort-Object Name -Descending | Select-Object -First 1
if (!$ver) { throw "No Windows SDK include version found under $incRoot" }
$libVer = Join-Path $libRoot $ver.Name
if (!(Test-Path (Join-Path $libVer 'um\x64\kernel32.lib'))) {
    $libVer = (Get-ChildItem -LiteralPath $libRoot -Directory | Sort-Object Name -Descending | Select-Object -First 1).FullName
}
$incUcrt = Join-Path $ver.FullName 'ucrt'
$incShared = Join-Path $ver.FullName 'shared'
$incUm = Join-Path $ver.FullName 'um'
$libUcrt = Join-Path $libVer 'ucrt\x64'
$libUm = Join-Path $libVer 'um\x64'
New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
$asmObj = Join-Path $OutDir 'tracer_entry.obj'
$cppObj = Join-Path $OutDir 'fast_switch.obj'
$dll = Join-Path $OutDir 'FastCombatSwitching.dll'
& $clang --target=x86_64-pc-windows-msvc -c (Join-Path $source '..\native_tracer\tracer_entry.s') -o $asmObj
if ($LASTEXITCODE -ne 0) { throw 'assembly build failed' }
& $clangCl /nologo /c /std:c++17 /O2 /GS- /GR- /EHs-c- /D_HAS_EXCEPTIONS=0 /I $incUcrt /I $incShared /I $incUm (Join-Path $source 'fast_switch.cpp') /Fo:$cppObj
if ($LASTEXITCODE -ne 0) { throw 'C++ build failed' }
& $lld /nologo /dll /nodefaultlib /entry:DllMain /libpath:$libUm /libpath:$libUcrt /out:$dll $asmObj $cppObj kernel32.lib advapi32.lib
if ($LASTEXITCODE -ne 0) { throw 'link failed' }
Write-Host "Built $dll"
Get-Item -LiteralPath $dll | Select-Object FullName, Length, LastWriteTime

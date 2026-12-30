[CmdletBinding()]
param(
    [Parameter(ValueFromRemainingArguments = $true)][string[]]$CompareArgs
)
$ErrorActionPreference = 'Stop'
Push-Location $PSScriptRoot
try {
    & py -3 -m tools.startup.compare_startup @CompareArgs
    exit $LASTEXITCODE
} finally {
    Pop-Location
}

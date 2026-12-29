# CameraLeapTime experiment (offline, v8 investigation)
 
## Evidence and chosen parser

The v7 discovery header was camera-data-v7, with 186 retained / zero dropped
events, 21 resolved data objects, 16 typed override reads, 32 notify blend reads,
zero resident storage probes and zero getter checks. The SDK defines
`FEndDataTableCommonSaveDataConfig.CameraLeapTime` as `uint8`; its 36 reflected
row fields are all uint8. The resident asset resolved at
`/Game/DataObject/Resident/CommonSaveDataConfig.CommonSaveDataConfig`. Its class
inherits UEndDataObjectBase -> UMemoryMappedAsset -> UObject with no reflected
row fields. This is configuration data, not proof of the active saved setting,
time units, legal setting choices or the leader-switch consumer.

Existing tools avoid reinventing the frozen format:
- [FModel](https://github.com/4sval/FModel) can export the original IoStore
  package. Select Rebirth's game preset and export **raw data** from the stock
  archive, not converted legacy UAsset/UEXP or JSON.
- [FF7RebirthDataObjectEditor](https://github.com/Yoraiz0r/FF7RebirthDataObjectEditor/tree/c415409b230404951aa086350cb0d1156dbc3dc2)
  opens those packages using FF7R2.DataObject.API, and can export CSV for
  visual cross-checking. Its CSV importer applies rows by position, so do not
  use CSV import for the isolated experiment.
- [FF7R2.DataObject.API 1.2.1](https://www.nuget.org/packages/FF7R2.DataObject.API/1.2.1)
  is the pinned dependency. Reviewed parser source at
  [Synthlight/FF7R2-DataObject-Parser 5e7bef8](https://github.com/Synthlight/FF7R2-DataObject-Parser/tree/5e7bef8921ddec50b2feba36c8b37abd38bbe228):
  IoStoreAsset loads names, imports, exports, bundle and graph metadata and
  then the inner export containing a frozen object. FrozenObject reconstructs
  key/name lookups, property descriptors and entry arrays. ByteProperty reads
  an actual byte at the position discovered by parsing a row's descriptor.
  The API exposes DataAsByteProxy + OG_MODIFIED_BYTES to preserve original
  file layout. Do not mix this with WRITE_PARSED_DATA. The parser has
  [named CommonSaveDataConfig fields](https://github.com/Synthlight/FF7R2-DataObject-Parser/blob/5e7bef8921ddec50b2feba36c8b37abd38bbe228/DataObject%20API/Constants/CommonSaveDataConfigProperties.cs)
  and [row names](https://github.com/Synthlight/FF7R2-DataObject-Parser/blob/5e7bef8921ddec50b2feba36c8b37abd38bbe228/DataObject%20API/Constants/CommonSaveDataConfigRows.cs)
  (Default, E3, Expansion1/2/3, MediaDemo, PlayableDemo). Those are upstream
  declarations, not verified contents of this installation.
- [UnrealReZen](https://github.com/rm-NoobInCoding/UnrealReZen) packages an
  edited raw asset; use a Rebirth-compatible build. A
  [Rebirth community example](https://www.nexusmods.com/finalfantasy7rebirth/mods/1824)
  uses GAME_UE4_26 and End/Content/Paks. Generic builds may produce an
  incompatible container; no container header patching or encryption bypass
  is attempted by this workflow. Stop if the packer fails or cannot reopen.

## 1. Read only

Close the game. From PowerShell:

```powershell
cd F:\dev\ff7r
git pull --ff-only origin main
$game = 'F:\SteamLibrary\steamapps\common\FINAL FANTASY VII REBIRTH'
$work = Join-Path $PWD 'camera_leap_work'
New-Item -ItemType Directory -Force "$work\original" | Out-Null
dotnet --list-sdks
```

Install the .NET 8 SDK if not present (not merely the Desktop Runtime).
Use FModel with the game archive directory
`F:\SteamLibrary\steamapps\common\FINAL FANTASY VII REBIRTH\End\Content\Paks`.
Disable other mods in the archive view, select a stock container, navigate
`End/Content/DataObject/Resident/CommonSaveDataConfig.uasset`, right-click
**Export Raw Data**, and copy only that raw asset to
`F:\dev\ff7r\camera_leap_work\original\CommonSaveDataConfig.uasset`.
Keep the original export intact. Do not extract the entire game or commit
game assets. If FModel has a game-specific Rebirth version use it.

The existing v7 SDK report generated from the same game build is required.
If missing, regenerate it using the v7 README commands.

```powershell
$asset = "$work\original\CommonSaveDataConfig.uasset"
$sdk = Join-Path $PWD 'captures\sdk_camera.json'
$project = '.\tools\CameraLeap\CameraLeap.csproj'
dotnet build $project -c Release
if ($LASTEXITCODE -ne 0) { throw 'Build failed' }
dotnet run --project $project -c Release --no-build -- inspect $asset $sdk "$work\inspection.json"
if ($LASTEXITCODE -ne 0) { throw 'Inspection failed; do not patch' }
Get-Content "$work\inspection.json"
```

The adapter requires the exact filename, a matching asset name in the package
name map, a matching complete all-byte row schema from the SDK, unique row and
field names, a Default row, and matching parsed/backing bytes. It prints every
row's CameraLeapTime and writes all row values plus asset and SDK SHA-256.
Package provenance also requires the FModel stock source path above; a name-map
hit is not independent export identity proof. For an additional check, open
the original in the Rebirth Data Object Editor and compare the row values.

**First handoff: send inspection.json only.** No raw game asset or save file is
needed. If this fails, send the error, not guessed offsets. The baseline value
and application domain cannot be established with only the uploaded SDK report.

## 2. Prepare an isolated candidate after reviewing the inspection

Choose an exact existing row, old value as printed, and one new value.
The 0–255 byte range is a storage constraint, not a validated game setting
range. Do not automatically assume 0 is instantaneous. If the original is
already 0, choose another observed plausible setting value only after review.
Default is a candidate row, not proof it is consumed by the active save.

```powershell
$row = 'Default'
$old = Read-Host 'Enter the verified original byte from inspection.json'
$new = Read-Host 'Enter the agreed test byte'
$stage = Join-Path $work ('trial-' + (Get-Date -Format 'yyyyMMdd-HHmmss'))
dotnet run --project $project -c Release --no-build -- patch $asset $sdk "$work\inspection.json" $row $old $new $stage
if ($LASTEXITCODE -ne 0) { throw 'Patch rejected' }
py -3 .\tools\camera_leap_verify.py $asset $sdk $stage
if ($LASTEXITCODE -ne 0) { throw 'Verification failed; do not pack' }
```

This creates a new directory with only content/End/Content/DataObject/Resident/
CommonSaveDataConfig.uasset plus a patch.json outside the pack input.
It refuses stale inspections, mismatched original or ambiguous properties.
It reopens the result and verifies the entire parsed table changes at only
one row/field, with exactly one differing file byte and unchanged file length.
The separate Python verifier checks the reported parsed delta and actual file
bytes/hashes, not the serialized parser independently. The original is never
overwritten.

## 3. Pack away from the game and check before install

Do not run until step 2 succeeds. Use a Rebirth-compatible UnrealReZen build
installed locally. Set its executable path (or use its matching GUI).
The game directory argument follows the community Rebirth example; verify the
selected build's --help. The source input contains only the target asset.

```powershell
$rezen = Read-Host 'Full path to your Rebirth-compatible UnrealReZen.exe'
$pack = Join-Path $stage 'packed'
New-Item -ItemType Directory -Path $pack | Out-Null
$stem = 'zz_UnrealProbe_CameraLeapTime_Test_P'
& $rezen --content-path "$stage\content" --compression-format Zlib --engine-version GAME_UE4_26 --game-dir "$game\End\Content\Paks" --output-path "$pack\$stem.utoc"
if ($LASTEXITCODE -ne 0) { throw 'Packing failed' }
```

Open the generated container with FModel, confirm it contains exactly the
one target package, export its raw .uasset to a separate folder and compare
Get-FileHash SHA256 with patch.json patched_sha256. Stop on missing/unreadable
container or any mismatch. Do not install another mod that overrides the same
asset and check existing camera/gameplay mods for conflicting packages.
Keep your original save data backed up separately; configuration defaults
may only affect newly initialized settings. No save edits are part of this test.

## 4. Baseline / test / rollback

First record baseline **without** this mod. Use the existing v7 probe, F7
detached, transition mode, 16 ms. F8 start, wait one second, perform 3–5
identical character switches with settling time; F8 stop and F10 export.
Preserve that JSONL under a distinct baseline filename. Close the game.
For the verified test container, use only the exact expected three files:

```powershell
$mods = Join-Path $game 'End\Content\Paks\~mods'
$files = @('pak','ucas','utoc') | ForEach-Object { "$stem.$_" }
foreach ($name in $files) {
    if (!(Test-Path -LiteralPath "$pack\$name" -PathType Leaf)) { throw "Missing $name" }
    if (Test-Path -LiteralPath "$mods\$name") { throw "Existing $name; stop" }
}
New-Item -ItemType Directory -Force $mods | Out-Null
foreach ($name in $files) { Copy-Item -LiteralPath "$pack\$name" -Destination "$mods\$name" -ErrorAction Stop }
```

Repeat the same battle, character pair, approximate separation, game settings
and recording procedure. Retain the test capture and patch.json. Close game,
remove only the test files after confirming their hashes match the packed files:

```powershell
foreach ($name in $files) {
    $installed = "$mods\$name"
    if (Test-Path -LiteralPath $installed) {
        if ((Get-FileHash -LiteralPath $installed).Hash -ne (Get-FileHash -LiteralPath "$pack\$name").Hash) {
            throw "Changed $name; remove manually only after checking"
        }
        Remove-Item -LiteralPath $installed -ErrorAction Stop
    }
}
```

Repeat a rollback baseline if possible. Use the existing analyze_capture.py
and compare_captures.py for samples and markers. Sequence is canonical;
Lua clock is platform dependent. Do not infer exact real-time latency from
16 ms requested polling alone. A null result can mean a saved value overrides
default data, the row is inactive, the mod failed to load, or this setting
does not control leader switches.

## Validation and limits

Local Python synthetic verifier tests cover one-byte success, multi-byte
rejection, other-row changes, stale SDK/original and extra packaged content.
Existing Lua/Python mock tests remain unchanged. The work environment has no
dotnet or PowerShell; the new adapter was reviewed against the published
parser/API but was not built or run there. No real asset was supplied and no
actual byte, offset, legal setting range, game behavior or mod packing was
verified. No GitHub Actions. Only source is committed.

# CameraLeapTime experiment (offline, v9)
 
## v9: inner asset header fix

The reported FF7R2.DataObject.API 1.2.1 error ("Inner asset tags found. Not
supported yet.") is misleading for the supplied asset. The UE4 IoStore package
flags include PKG_UnversionedProperties (0x2000). The export begins with the
empty terminal unversioned fragment (little-endian uint16 0x0100), followed by
a uint32 zero (no export GUID). The upstream InnerAsset reader instead expects
an eight-byte tagged FName None followed by that uint32.

The new dependency-free Python decoder is the supported route for this asset;
it bypasses that upstream limitation without modifying the installed NuGet
assembly or normalizing the original header. Both empty tagged and empty
unversioned property headers are supported. Nonempty property streams, GUIDs,
other frozen layouts and non-byte columns are rejected, not skipped blindly.

Format references (pinned):
- [Upstream InnerAsset.cs](https://github.com/Synthlight/FF7R2-DataObject-Parser/blob/5e7bef8921ddec50b2feba36c8b37abd38bbe228/DataObject%20API/DataObject/InnerAsset.cs)
- [Upstream frozen-format source](https://github.com/Synthlight/FF7R2-DataObject-Parser/tree/5e7bef8921ddec50b2feba36c8b37abd38bbe228/DataObject%20API)
  (FrozenObject, Key, Property, MemoryImagePtr, SparseArrayProxy, ArrayProxy,
  MemoryImageName, FPackageSummary, FExportMapEntry).
- [CUE4Parse v1.2.1](https://github.com/FabianFG/CUE4Parse/tree/v1.2.1)
  (FFragment, FUnversionedHeader, EPackageFlags and FF7FPropertyTagType).

The supplied 3296-byte binary and v7 SDK report were decoded locally. The
single export is CommonSaveDataConfig, with 36 serialized ByteProperty
descriptors (all match the SDK field names), seven keys, and seven entries.
Serialized descriptor order differs from SDK declaration order. The decoder
follows the frozen relative pointers, relocates names and validates the
serialized row hash chains; it never uses a hardcoded row or field offset.

| Row | CameraLeapTime | Observed file offset |
|---|---:|---:|
| Default | 3 | 0x92B |
| E3 | 3 | 0x94F |
| PlayableDemo | 3 | 0x973 |
| MediaDemo | 3 | 0x997 |
| Expansion1 | 3 | 0x9BB |
| Expansion2 | 3 | 0x9DF |
| Expansion3 | 3 | 0xA03 |

These offsets are observations of the supplied binary only, not patch inputs.
All seven values are 3. This proves storage identity and original byte values,
not which row is used, whether the field is an enum, or whether it controls
battle leader-switch camera motion.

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
  is the pinned dependency of the legacy C# adapter. Reviewed parser source at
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
  declarations, now also confirmed in the uploaded asset.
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
```

Python 3 is sufficient for v9; no .NET build is needed.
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
py -3 .\tools\camera_leap_asset.py inspect $asset $sdk "$work\inspection-v9.json"
if ($LASTEXITCODE -ne 0) { throw 'Inspection failed; do not patch' }
Get-Content "$work\inspection-v9.json"
```

You can also point $asset directly to the original FModel raw export.
The decoder validates the internal package and export identity, declared
ranges, name relocations, scalar schema, sparse keys and row entries. It
prints every row's CameraLeapTime and writes all row values plus input SHA-256
hashes. Output inspection files must be new; use a fresh filename if rerunning.
The old C# adapter remains available for legacy packages, but is not the
supported route for this unversioned export.


## 2. Prepare an isolated candidate after reviewing the inspection

Choose an exact existing row, old value as printed, and one new value.
The 0–255 byte range is a storage constraint, not a validated game setting
range. Do not automatically assume 0 is instantaneous. If the original is
already 0, choose another observed plausible setting value only after review.
Default is a candidate row, not proof it is consumed by the active save.

```powershell
$row = 'Default'
$old = Read-Host 'Enter the verified original byte from inspection-v9.json'
$new = Read-Host 'Enter the agreed test byte'
$stage = Join-Path $work ('trial-' + (Get-Date -Format 'yyyyMMdd-HHmmss'))
py -3 .\tools\camera_leap_asset.py patch $asset $sdk "$work\inspection-v9.json" $row $old $new $stage
if ($LASTEXITCODE -ne 0) { throw 'Patch rejected' }
py -3 .\tools\camera_leap_verify.py $asset $sdk $stage
if ($LASTEXITCODE -ne 0) { throw 'Verification failed; do not pack' }
```

This creates a new directory with only content/End/Content/DataObject/Resident/
CommonSaveDataConfig.uasset plus a patch.json outside the pack input.
It refuses stale inspections, mismatched original or ambiguous properties.
It reopens the result and verifies the entire parsed table changes at only
one row/field, with exactly one differing file byte and unchanged file length.
The separate verifier checks the reported delta and actual file bytes/hashes,
then freshly decodes both binaries with the same frozen-image parser and
checks the derived offset. It is not a second independent parser. The original
is never overwritten.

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

Local Lua mock and Python suite passed (19 Python tests, including a private
actual-file regression). The fixtures exercise both header formats, shifted
layout, different SDK/serialized order, invalid pointers, hash chains,
unsupported property streams, stale inspection, forged manifest and exact
one-byte staging. The local private test decoded the uploaded binary and
staged a temporary Default 3 -> 1 trial, then verified the original was
unchanged. That trial does not establish legal setting values or effects.
No game installation, container packing or in-game test was performed.
The legacy C# project is unchanged and was not built here. The private asset,
SDK report and generated stages are not committed. No GitHub Actions.

To run the optional actual-asset regression locally:
```powershell
$env:UNREALPROBE_TEST_ASSET = $asset
$env:UNREALPROBE_TEST_SDK = $sdk
py -3 -m unittest discover -s tests -v
```

## Experimental 4× combat switch camera (F8 trial)

Close Rebirth, pull main and deploy with:
```powershell
cd F:\dev\ff7r
git pull --ff-only origin main
powershell -NoProfile -ExecutionPolicy Bypass -File .\DEPLOY.ps1 -SwitchSpeed 4
```
Enter battle, press F8, switch characters with D-pad left/right, then press F10 promptly (within two seconds of the last switch).
The trial is active only during the native recording (default 60 seconds);
it is deliberately not an always-on mod until verified in-game.
`-SwitchSpeed 1` is the unchanged diagnostic baseline; integers 2–8 are
supported. No external controller or experiment handshake is needed. Only
the 0.75-second duration and corresponding remaining time are changed,
at the paired transition initialization. Normalized progress, easing,
spatial offsets and game assets are untouched. A fresh sampled XInput
D-pad edge is required, so keyboard/non-XInput switches may be skipped.
The specific combat caller is supported by capture, not a universal
battle-state predicate; do not use the trial outside battle yet.

Send matching native/capture JSONL files. The native header reports
`switch_speed`; each initialization logs `switch_speed_action` (1 applied,
2 already scaled, 3 rejected, 4 restored before unrelated initialization)
and before/after float bits. Footer `switch_speed_restore`: 0 no change,
1 restored, 2 unsafe (restart game), 3 game already restored original.
If the native status says `restart_required`, close the game before
another trial. No saved bytes or assets are changed. The Windows DLL and
in-game behavior must be checked on the user's machine.

# UnrealProbe — FF7 Rebirth
A reusable UE4SS runtime diagnostic framework (no gameplay-value writes). Initial profile:
battle-camera movement and character switching in Final Fantasy VII Rebirth.
It is a probe, **not** a camera-speed mod. No game assets, executable, save,
PAK or binary dependency is included.

## Quick start (Windows PowerShell)
Existing UE4SS installation expected at:
`F:\SteamLibrary\steamapps\common\FINAL FANTASY VII REBIRTH\End\Binaries\Win64\ue4ss`.

If the repository is already cloned:
```powershell
Set-Location F:\dev\ff7r
git pull --ff-only origin main
powershell -NoProfile -ExecutionPolicy Bypass -File .\DEPLOY.ps1
```
If the local directory is empty, clone first:
```powershell
git clone https://github.com/spiritsoftheuniverse/ff7r.git F:\dev\ff7r
```

**Default recording workflow (see trial above):** launch the game, enter combat, press **F8**, play normally and switch characters, then press **F10** to stop and export (or F8 to stop first). No external process reader, PID, live-context wait, F6/F7 or experiment command is required. Each recording is capped at 60 seconds by default. Native and Lua files share the same capture ID; wait for the native footer before uploading them.

Deployment builds the native DLL locally and validates all 24 probe sites against the pinned executable (requires the existing LLVM/Windows SDK and Python capstone). Native functions are loaded via Lua `package.loadlib`; if unavailable or validation fails, the Lua log explicitly reports native failure rather than claiming a complete capture. `-LuaOnly` explicitly disables native deployment. Native hooks temporarily patch executable memory and restore it on stop; with `-SwitchSpeed 1` no camera values are written. Do not run the legacy external tracer or experiment concurrently. Native support in the installed UE4SS build and live hook behavior must be verified locally.

Close the game before deployment or removal. DEPLOY stages the mod, checks
an ownership marker before replacing an existing installation, enables it using
UE4SS's `enabled.txt` and writes the absolute capture directory into
`Scripts/local_config.lua`. It regenerates the installed local config on each
deployment; pass the same custom parameters again to preserve them. Nothing is
written into `mods.txt`, existing mods, game assets or saves. Captures default to
`F:\dev\ff7r\captures` and are gitignored. The native trace exports after recording stops; F10 exports the Lua capture; no telemetry or network traffic occurs.

Launch Rebirth normally. Check UE4SS's log for `[UnrealProbe] ready`.
Run discovery while in a real battle, not at startup or in a loading screen.

| Key | Action |
| --- | --- |
| F6 | Discover named camera/controller/actor/component fields; export discovery JSONL immediately |
| F7 | Attach selected, already-loaded UFunctions; second press detaches |
| F8 | Start recording; second press stops (unexported recording protected) |
| F9 | Numbered event marker (while recording) |
| F10 | Stop if necessary and export recorded JSONL |
| F11 | Cycle transition, minimal, empty, full (when stopped) |
 
If F6-F10 overlap existing mod keybinds, edit the key names in `Scripts/main.lua`
before redeploying. No hooks or object enumeration happen automatically at startup.
Hooks only trace when recording. Restart rather than hot-reloading while debugging
the first runtime integration. F7 detach after export.

### First evidence collection
1. Enter battle with at least two controllable party members; press F6 and wait for export.
2. Press F8, wait a second, switch between party members 3–5 times.
   Pawn changes are automatically marked; F9 is optional. Allow transitions to settle.
   F8 stops, F10 exports. Default capture auto-stops after about 20 seconds.
   This is the sample-only baseline; keep F7 detached.
3. Press F7; inspect which hooks actually attached in the UE4SS log. Repeat step
   2 to capture sample + selected hooks. Stop/export, then F7 detaches.
4. Run the analyzer on both files; share the raw JSONL and UE4SS log excerpt.
   Do not commit raw captures. Include what each marker was intended to mark.
5. Find exact Rebirth-specific UFunction paths and camera classes from discovery.
   Only add reviewed candidates; do not hook Tick, every ProcessEvent, delegates,
   or entire reflected classes. If needed, redeploy with exact paths/short class
   names (example paths below are illustrative placeholders, **not discovered Rebirth names**):

```powershell
.\DEPLOY.ps1 -ExtraHook @('/Script/Example.CameraController:ExampleSwitch') -CameraClass 'ExampleCameraManager' -ControllerClass 'ExamplePlayerController'
```

The confirmed camera manager and controller are EndPlayerCameraManager and
EndPlayerControllerBP_C. The default profile tries a small number of generic Engine functions, retains
actual registration results in the capture header and tries sampled camera fields
including camera cache POV location/rotation/FOV, current and pending view targets,
blend time, controller pawn and control rotation. Camera manager lookup first tries
the first resolved controller's reflected PlayerCameraManager property, then the
configured short class. The default candidates are not verified against Rebirth
runtime; no engine property is assumed to exist and unresolved fields are listed.
First-instance resolution is heuristic, not proof of the active battle camera.
Rebirth may drive transitions entirely through native, non-reflected C++.

## Analyze a capture
Python 3.10+, standard library only. Replace the paths with actual export names:
```powershell
Get-ChildItem .\captures\*.jsonl | Sort-Object LastWriteTime -Descending
py -3 .\tools\analyze_capture.py .\captures\capture_EXAMPLE.jsonl --out .\captures\summary.json
py -3 .\tools\analyze_capture.py .\captures\discovery_EXAMPLE.jsonl
py -3 .\tools\compare_captures.py .\captures\capture_A.jsonl .\captures\capture_B.jsonl --out .\captures\comparison.json
```
The analyzer validates schema, sequence and footer accounting; reports candidate
classes/functions/properties, hook counts, sample ranges and field changes,
missing fields, and marker neighborhoods. `--window 20` means 20 **events** on
each side, not milliseconds. Comparison includes hook count differences and both
sample summaries/marker neighborhoods. Compare equal-duration trials cautiously.

### Capture format (JSONL schema 1)
One JSON object per line: header, ordered event lines, footer. Events have
`seq`, `kind`, `unix_s`, `lua_clock_s`, `data`. Sample events also contain
a shared per-poll `sample_index` (one index across camera and controller).
Discovery includes object identities, component links, readable named fields,
exact function probes and a discovery-limit summary. Offline SDK parsing provides inheritance and member lists. Hooks include exact path,
callback phase, context name and up to eight immediate primitive/object-name
argument snapshots. Unknown values are omitted, with Lua type shown. No remote
wrapper survives a callback. Native hooks may have first/pre and native_post
records; Blueprint/script hooks may only produce first (post). Do not interpret
first as universally pre. Markers are manual or automatic observed pawn changes, not exact engine events.

`unix_s` is coarse wall clock and `lua_clock_s` is the Lua platform-specific
clock; no measured frame-exact or millisecond wall-time claim is made. Sequence
and sample indices are the canonical order. Nominal polling defaults to 16 ms, subject to
game-thread scheduling and workload; use a separately validated high-resolution
clock in a later iteration before computing physical camera transition latency.

### Limits and read-only contract
- No engine property assignment, parameter setters, function return override,
  gameplay UFunction invocation, memory writes, native patches, console commands,
  actor spawning, or game asset changes. RegisterHook itself is instrumentation;
  observational hooks can still add overhead or crash an incompatible build.
- Up to 12 exact hooks, 8 args each; callbacks return no values to UE4SS.
  All recorded arguments are immediate primitive snapshots; UObject names are
  copied, not references. UE4SS hook callbacks run where the engine calls them
  (usually but not necessarily on the game thread). Discovery and samples are
  explicitly game-thread scheduled. Arbitrary custom hooks are not guaranteed
  safe; add only reviewed game-thread functions.
- Trace: max 6,000 buffered primitive events. Encoding is deferred to export;
  8 MiB encoded event bytes and 16 KiB individual event limits are applied then.
  Default duration 20 seconds (configurable 1–120, coarse wall clock).
  Drop-new policy, footer counts attempted, retained and dropped. The footer and
  header are outside the event byte budget. Unexported recordings are protected.
- Discovery: F6 only, up to 16 runtime objects, direct named field reads,
  at most 128 SDK plan rows and 96 SDK field probes, no global object or native
  member iteration. The persistent actor path must match exactly. Component names
  and values are observable candidates, not a proof of camera-speed control.
- Sampling: one pending game-thread task; object lookup once per capture,
  per-sample shared-path caching, no remote structs retained across ticks.
  Cached UObject wrappers are validity-checked and dropped at stop. Avoid
  loading screens/world changes during recording. Poll count, skipped pending
  ticks, maximum queue clock delta, resolution and sample clock cost are logged
  in metadata. 16 ms (nominal 62.5 Hz) is not a frame-rate guarantee. Lua pcall
  cannot protect against native engine crashes.
- Files can contain runtime object names and gameplay traces. Review before
  sharing. Capture paths are external to the installed mod.

## Structure
- `UnrealProbe/Scripts/main.lua`: lifecycle, input, game-thread scheduling, sample dispatcher.
- `probe/reflection.lua`: filtered reflection, safe field reads and conversion.
- `probe/hooks.lua`: exact-path hook registration/teardown and snapshots.
- `probe/recorder.lua`, `probe/json.lua`: bounded capture and JSONL serialization.
- `profiles/rebirth_camera.lua`: initial camera terms, exact hook candidates and sample fields.
- `tools/`: offline analysis and comparison.
- `tests/`: mocked runtime and analyzer tests; no CI/GitHub Actions.

To use with another Unreal title, add a Lua profile with an id, discovery_terms,
hooks and samples (each sample defines short class plus field path arrays, with
optional via class/property for lookup). Point local_config.profile to its module
and deploy to that game's UE4SS Mods directory with a separate capture folder.

## Uninstall
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\UNINSTALL.ps1
```
Removes only the owned installed UnrealProbe folder; repository and external
captures are preserved.

## Local validation
```powershell
py -3 -m unittest discover -s tests -v
# Optional end-to-end Lua mock (Lua 5.3+ installed and on PATH):
$mockDir = Join-Path $env:TEMP ('UnrealProbeMock-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory $mockDir | Out-Null
lua .\tests\mock_probe.lua $mockDir
$env:UNREALPROBE_TEST_CAPTURES = $mockDir
py -3 -m unittest discover -s tests -v
Remove-Item Env:UNREALPROBE_TEST_CAPTURES
```
Verified in the development environment with LuaTeX's Lua interpreter and Python
unittest (including targeted discovery, simulated native iterator failure,
inheritance, deferred export, pawn changes, minimal-mode selection and empty mode). Windows
deployment scripts are source-reviewed, not executed here; no game installation
or Rebirth runtime was available in the development environment.

See [UE4SS_API.md](UE4SS_API.md) for verified API/source references and caveats.

## Offline SDK revision (v4)
The supplied capture from 09:37 confirmed 1,130 polls, 11 automatic pawn-change
markers, and an unchanged manager ViewTarget.Target:
`CameraActor /Game/Level/Game/EndGame.EndGame:PersistentLevel.EndCameraActor`.
The pending target was not resolved; blend parameters were not readable.
No camera-speed tuning parameter has yet been confirmed.

The supplied F6 traceback still fails in the native member enumerator even
outside global iteration. This revision calls neither ForEachProperty nor
ForEachFunction, nor ForEachUObject. F6 follows the manager's actual ViewTarget,
verifies the exact persistent actor, and checks its CameraComponent and
RootComponent by name. Additional loaded component paths can be provided by
the offline SDK plan. F6 never calls gameplay UFunctions or changes properties.
The 16 ms sampler uses the same fixed transition fields as before, with no SDK
discovery work or new actor paths in the polling loop. F7 remains optional.

### Generate SDK and object dump (once, separately from recording)
1. In UE4SS-settings.ini, leave both LoadAllAssetsBeforeGeneratingCXXHeaders
   and LoadAllAssetsBeforeDumpingObjects set to 0. Do not force-load all assets.
2. Launch Rebirth and enter a battle. With recording and hooks off, press
   Ctrl+H (built-in Keybinds mod -> GenerateSDK). Wait for completion.
3. Press Ctrl+J (built-in Keybinds mod -> DumpAllObjects). Wait for completion.
   The default outputs are CXXHeaderDump and UE4SS_ObjectDump.txt under ue4ss.
   An altered object dump directory or customized keybind may change this.
   The UE4SS GUI also exposes Dump CXX Headers. These dumps can be expensive;
   do not benchmark or switch characters while they run.
4. Exit the game and parse locally, without committing generated dumps:

```powershell
Set-Location F:\dev\ff7r
$ue = 'F:\SteamLibrary\steamapps\common\FINAL FANTASY VII REBIRTH\End\Binaries\Win64\ue4ss'
py -3 .\tools\parse_sdk.py --sdk "$ue\CXXHeaderDump" --objects "$ue\UE4SS_ObjectDump.txt" --out .\captures\sdk_camera.json --plan .\captures\sdk_probe.tsv
.\DEPLOY.ps1 -SdkPlan .\captures\sdk_probe.tsv
```

The JSON describes parsed class inheritance, camera/transition field candidates,
function declarations, exact loaded function paths, and actor-owned component
paths. The TSV is bounded data only (no executable code, memory addresses or
automatic hooks). Runtime verifies class and exact object path, then records
named field results with source=sdk in F6. Reload and enter battle; hit F6,
wait for export, then F8, switch characters, F10 to export the short capture.
Share discovery JSONL, sdk_camera.json and the capture JSONL; keep raw dumps
local. The parser is intentionally scoped to UE4SS-generated headers; overloaded,
ambiguous, unsupported or unreflected native members may not be recovered.

Default deploy: transition, 16 ms, 20 s. Override as needed:
```powershell
.\DEPLOY.ps1 -SampleMode minimal -IntervalMs 16 -DurationSeconds 15
.\DEPLOY.ps1 -SampleMode empty -IntervalMs 16 -DurationSeconds 10
.\DEPLOY.ps1 -SampleMode transition -IntervalMs 33 -DurationSeconds 20
```
F11 cycles transition -> minimal -> empty -> full -> transition. F10 may also
open ConsoleEnabler's console; F10 previously exported successfully.
Stop/export before leaving battle. Restart after deployment.

## v6: party-entry and camera data discovery

The v5 capture confirmed the persistent MainCameraActor and pawn root transforms
are readable. This revision keeps the same 16 ms transition sampling paths and
adds a separate F6-only inspection of SDK-confirmed data owners.

The uploaded SDK report identified these targets:

- FEndDataTablePartyEntry.NoCameraInterpolationChangeLeader (uint8)
- FEndCameraOverrideParam.bOverrideFollowSpeed (bool), OverrideFollowSpeed (float)
- FEndDataTableCommonSaveDataConfig.CameraLeapTime (uint8), CameraMoveFollow,
  CameraAttackFollow, CameraLengthBattle
- FEndDataTableCameraSetting and FEndDataTableCameraModule blend fields

These declarations are not proof that combat switching uses the values.
The offline parser searches all generated headers for typed struct/array/map
references and relevant accessor signatures, and joins them to exact loaded
object paths from the object dump. The data_discovery section of sdk_camera.json
includes full target declarations, candidate owner paths, matching function
paths, and plan bounds. It never invokes the accessor candidates.

Regenerate the plan from the existing dumps and redeploy (game closed):

```powershell
cd F:\dev\ff7r
git pull --ff-only origin main
$ue = 'F:\SteamLibrary\steamapps\common\FINAL FANTASY VII REBIRTH\End\Binaries\Win64\ue4ss'
py -3 .\tools\parse_sdk.py --sdk "$ue\CXXHeaderDump" --objects "$ue\UE4SS_ObjectDump.txt" --out .\captures\sdk_camera.json --plan .\captures\sdk_probe.tsv
powershell -ExecutionPolicy Bypass -File .\DEPLOY.ps1 -SdkPlan .\captures\sdk_probe.tsv
```

Enter battle, F6, F8, switch characters with settling time between switches,
F10. Leave F7 detached. If practical, also F6 outside battle for comparison.
Send the new SDK report, discovery JSONL and capture JSONL. If no data object
resolves, regenerate Ctrl+H/Ctrl+J while in battle and reparse after exiting.

F6 checks at most 48 exact objects, 96 named schema probes and 192 value
records; it reads up to 16 entries per typed array and copies only primitive
fields. Array ordinals are not asserted to be active party row IDs. A generic
DataTable may expose RowStruct and, if both SDK signature and loaded function
are verified, GetDataTableRowNames (up to 128 copied names). The engine may
materialize the whole name list for that call. Generic row values are NOT read:
the wildcard GetDataTableRowFromName custom thunk is unsafe in this build,
and there is no supported Lua TMap binding. Known map owners are reported
without indexing the map. Unresolved objects and unavailable fields are
explicit; no assets are loaded, no defaults or game values modified, and no
hooks are installed automatically. SDK candidates are name/type heuristics,
not proof of runtime ownership or active rows.

`tools/analyze_capture.py` now reports data_objects, data_values, data_arrays,
data_maps, data_tables and data_summary for F6 exports. All discovery runs
outside F8's polling loop. No gameplay setters or invasive native memory reads.

## v7: prioritized resident data and typed animation overrides

The two uploaded v6 discoveries each resolved 32 candidates and exhausted 96
field probes without reaching the resident data objects. A shared scalar name
(such as BlendInTime) does not establish ownership of a camera row struct.
The v7 parser removes that inference and reserves candidates in this order:

- EndDataObjectPartyEntry
- EndDataObjectCameraSetting
- EndDataObjectCameraModule
- EndDataObjectBattleCharaCameraModuleID
- EndDataObjectCommonSaveDataConfig
- Up to eight each of EndAnimNotifyStateOverrideCameraParams and
  EndAnimNotifyStateStealCamera, selected across player battle-animation folders.
- Other SDK-typed owners, distributed by class within the remaining budget.

Replaying the uploaded v6 report's known typed relationships and 2,942 exact
candidate paths (not a new SDK dump) eliminated 2,567 false/non-target
candidates and selected all five resident assets plus 16 override notifies.
It cannot recover inherited declarations missing from that report.

The regenerated SDK JSON now contains priority_storage (full declaration
chains, including unresolved bases), accessor_declarations (including accessor
structs and Blueprint libraries), accessor_candidates (signatures, getter
heuristic and explicit runtime_call_allowed=false), loaded_accessor_paths,
accessor_identity_checks, and selected_objects. Inherited game-data scalar
fields are copied by name when the declaration supports a primitive read.
Maps, unknown row storage, object pointers and other complex storage are
reported as declaration metadata only. No row layouts are inferred from
names. F6 checks exact loaded getter UFunction identities but does not invoke
them: a reflected Get name/signature does not prove a read-only implementation
or provide a valid accessor instance. This is the next evidence gate.

Typed OverrideParameters reads include the verified follow-speed flag/value
and other declared primitive override fields. Notify BlendInTime/BlendOutTime
are reported separately under their own declaring class, not attributed to
data-table rows. These assets are not proof of active leader-switch settings.
For a typed BattleCharaCameraModuleID row, the declared CameraModuleID FName
can be copied via ToString. Generic wildcard row reads remain unsupported.

### Deploy and capture (v7)

Close the game. Reuse the existing CXXHeaderDump and UObject dump:

```powershell
cd F:\dev\ff7r
git pull --ff-only origin main
$ue = 'F:\SteamLibrary\steamapps\common\FINAL FANTASY VII REBIRTH\End\Binaries\Win64\ue4ss'
py -3 .\tools\parse_sdk.py --sdk "$ue\CXXHeaderDump" --objects "$ue\UE4SS_ObjectDump.txt" --out .\captures\sdk_camera.json --plan .\captures\sdk_probe.tsv
powershell -ExecutionPolicy Bypass -File .\DEPLOY.ps1 -SdkPlan .\captures\sdk_probe.tsv
```

The new SDK plan header is v2; v7 rejects v1 data discovery plans with
regenerate_v7_plan (the existing camera actor discovery remains compatible).
Launch, enter battle, press F6 once, and wait for the discovery export log.
Send sdk_camera.json and the new discovery JSONL; optionally send sdk_probe.tsv.
F8 is not needed for this inspection. If loaded identities fail, regenerate the
object dump in battle (Ctrl+J; Ctrl+H for the SDK headers if needed), close the
game, reparse and redeploy. Keep F7 detached.

F6 uses at most 32 planned data objects, eight tables, 96 typed field probes,
192 typed value records (at most 64 from arrays, 16 per array), 40 resident
storage probes, 32 notify blend probes, and 16 getter identity checks. The plan
remains bounded to 128 data rows / 64 KiB combined. F8 remains the existing
16 ms transform recorder; no discovery runs in its sampling loop.
analyze_capture.py exports data_storage and data_accessors alongside existing
data events. Readability and loaded identities are not evidence of active rows.

Verification is local mock testing only, not in-game v7 validation. There are
no gameplay writes, asset loads, native reflection iterator calls, raw memory
offsets, or GitHub Actions in this revision.

## CameraLeapTime offline experiment

See [CAMERA_LEAP.md](CAMERA_LEAP.md) for the targeted raw IoStore extraction,
v9 Python frozen-image inspection (including the empty unversioned inner
header that caused the upstream API error), single-byte guarded staging, verification,
isolated packing and baseline/test/rollback capture workflow. No change to the
v7 runtime recorder is required. Start with inspection only.

## v10: leader-change module evidence for Iceman

Iceman found float32 mapping sites for CameraLeapTime (+0x60 in an
unidentified native config structure) and the names EndLeaderChangeCameraModule,
EndSimpleLeaderChangeCameraModule, DefaultLeaderChange and CameraLeapTimeScale.
Neither a live owner of the configuration structure nor the actual camera
interpolation consumer was established. Do not write to +0x60, or transpose
the serialized asset offset 0x92B into a live UObject.

The previous stock and changed IoStore override trials both crashed during
startup; leave those packages removed. This revision needs no repack,
new SDK dump, game executable changes, or gameplay writes.

### Deploy (game closed)

```powershell
cd F:\dev\ff7r
git pull --ff-only origin main
powershell -ExecutionPolicy Bypass -File .\DEPLOY.ps1 -LeaderProbe -IntervalMs 16 -DurationSeconds 20 -SdkPlan .\captures\sdk_probe.tsv
```

If the previous SDK plan is not present, omit -SdkPlan and its argument
(the leader probe does not require it). Leave F7 detached. F6 is not required.

### Capture (two windows)

Launch Rebirth, load into battle. Before pressing F8, start the optional
read-only process companion from PowerShell:

```powershell
cd F:\dev\ff7r
$exe = 'F:\SteamLibrary\steamapps\common\FINAL FANTASY VII REBIRTH\End\Binaries\Win64\ff7rebirth_.exe'
$proc = @(Get-Process -Name 'ff7rebirth_' -ErrorAction Stop)
if ($proc.Count -ne 1) { throw 'Expected exactly one Rebirth process' }
py -3 .\tools\leader_vtables.py --pid $proc[0].Id --exe $exe --captures .\captures --seconds 90
```

Wait for Ready. Return to the game and press F8. Switch characters 3–4 times,
with about two seconds between switches. Press F8 to stop, then F10 to export.
Keep the game running until the companion finishes (or use Ctrl+C after the
observations have been logged). If Windows denies access, do not circumvent
protection; the Lua capture remains useful independently.

Send the fresh capture_*.jsonl, leader_*.jsonl (if produced), and
vtables_*.jsonl. The capture_id, scan number, marker_index and sample_index
join the evidence. An empty sidecar/no observations means the class search
did not yield accepted instances; check leader_scan events. A missing or
rejected vptr is not an address to use. The companion ignores preexisting
sidecars and accepts fresh observations at most three seconds old. It writes a
fingerprint and ASLR-relative vtable/slot RVAs, not a dump of arbitrary memory.
It does not assert that the first slots are the camera update functions.

With -LeaderProbe, transition/minimal/full F8 modes do two exact class searches
at the first sample, then following pawn changes and a follow-up at roughly
350 ms (scheduler-dependent), at least 250 ms apart in sample-count units.
At most 12 scan pairs and eight candidates per class per scan are inspected;
no object wrappers are cached by the new probe. Searches may themselves stall
a sample; existing perf counters remain available. Very short-lived modules
or derived classes can be missed. The presence of an object is not proof of
activation; absence from a bounded scan is not destruction. Fields are named
read-only observations (CameraLeapTimeScale, AimLeapTime, EyeLeapTime), missing
when not readable. No unverified native offsets or types are assigned.
The default deployment (without -LeaderProbe) retains the previous sampling
path; empty mode always bypasses the leader probe.

The Python/Lua mock suite includes synthetic PE/virtual-table fixtures,
rejection of stale/changed pointers, and marker-correlated snapshots. Windows
process access and real module availability remain untested in the development
environment. No GitHub Actions.

## v11: offline leader-change registration investigation

The actual v10 battle capture recorded 933 polls, nine pawn-change markers,
24 successful exact-class searches and zero matching instances. Maximum
sample-cycle time was 319 ms. The vtable companion produced a valid PE/PID
header but received no instance sidecar records. Do not repeat v10 or increase
its scan frequency. Zero results do not prove these classes do not exist;
native-only, differently named, or short-lived objects remain possible.

Instead run the new offline scanner on the unchanged executable. It does not
attach to a process, change files in the game directory, or need a new capture.
It compares the SHA-256 to the actual v10 companion header before using any
Iceman RVAs. If the game was updated, obtain new static analysis for that build
instead of reusing addresses.

```powershell
cd F:\dev\ff7r
git pull --ff-only origin main
$exe = 'F:\SteamLibrary\steamapps\common\FINAL FANTASY VII REBIRTH\End\Binaries\Win64\ff7rebirth_.exe'
$fp = '.\captures\vtables_90540_1798571443437521600.jsonl'
py -3 -m pip install capstone
py -3 .\tools\leader_static.py --exe $exe --fingerprint $fp --out .\captures\leader-static-v11.json
```

Use the original v10 header path if renamed; an actually empty file cannot
authenticate the binary. The uploaded header has SHA-256
752807180c4ed919667ff0ec163046410187e873888dd75248e78aaa72e363dc.
Capstone is optional for raw pointer evidence but needed for instruction
boundaries, call edges and possible vptr stores. Output must be a new filename.

The report contains ASCII/UTF-16 name RVAs, nearby absolute data/code pointers,
RIP-relative byte-pattern candidates (including nearby string-table references),
runtime-function ranges from .pdata, optional MSVC RTTI locator/table chains,
and up to 128 decoded unwind-backed functions with one direct-call/address-taken
hop. Read-only image pointer arrays with several executable slots are
candidate tables, not automatically proven vtables. A possible vptr store is
a nearby LEA/register-store pattern and requires disassembly review. The RTTI
chain is stronger structural evidence but does not identify the update slot.
RIP pattern hits not decoded from a function boundary remain unverified.
Unwind-less functions, indirect call paths, names without direct references,
and stripped RTTI can be missed; bounded scans are not exhaustive.

Send only leader-static-v11.json to Iceman. Its assignment is to resolve
registration/constructor ownership and update call paths, then identify a
leader-change-specific duration field or interpolation calculation. No live
writes, hooks, packaging, executable changes or save edits in this revision.
No UE4SS redeployment is needed. Mock tests exercise PE bounds and RVA mapping,
RIP candidates, registration pointers and a synthetic MSVC RTTI chain.

## v13: fingerprint-pinned runtime CameraLeapTime trial

This standalone Windows Python companion uses the v11 executable fingerprint and
Iceman's native disassembly, not the earlier float cache or asset patch. It checks
the disk SHA-256, PE timestamp/layout, loaded module identity, and exact native
instruction bytes (including the signed-byte load and downstream division).
The ASLR-aware chain is `*(base+0x91D8580)`, then `+0x100` dereferenced,
then `+0x28` dereferenced, then signed byte `+0x45`. The observed native scale
is proportional to this byte; reducing 3 or 4 to 1 may accelerate camera travel, but
actual leader-change settling time needs measurement.

Launch the game, enter a stable battle (no loading or menus), and use 64-bit
Python from PowerShell. Close any prior asset-patch experiment first.

```powershell
cd F:\dev\ff7r
git pull --ff-only origin main
$exe = "F:\SteamLibrary\steamapps\common\FINAL FANTASY VII REBIRTH\End\Binaries\Win64\ff7rebirth_.exe"
$game = Get-Process | Where-Object { $_.Path -eq $exe }
if (@($game).Count -ne 1) { throw "Expected exactly one running Rebirth process" }
$gamePid = $game.Id
$state = ".\captures\camera-leap-v13-$gamePid-$(Get-Date -Format yyyyMMdd-HHmmssfff).json"
New-Item -ItemType Directory -Force .\captures | Out-Null
py -3 .\tools\camera_leap_runtime.py --pid $gamePid --exe $exe
```

The default is read-only. Only proceed if it reports `live_value: 4` (as
observed in the v12 live inspection) and `eligible_for_trial: true`. If the
verified live byte is 3 instead, explicitly use `--expected-original 3`. F8 can capture a baseline; stop/finish the recorder
before applying. Explicit trial, then a second F8 capture:

```powershell
py -3 .\tools\camera_leap_runtime.py --pid $gamePid --exe $exe --expected-original 4 --apply 1 --state $state
```

Restore before leaving battle, saving, or changing camera settings:

```powershell
py -3 .\tools\camera_leap_runtime.py --pid $gamePid --exe $exe --restore --state $state
py -3 .\tools\camera_leap_runtime.py --pid $gamePid --exe $exe
```

The trial permits only 3-to-1 or 4-to-1 with an explicit expected original;
zero is rejected because the native calculation uses the result as a divisor.
The observed original is journaled before any write. Restore uses the journal
original (3 or 4), not the asset default, and requires matching process creation
time, executable, module base, entire pointer chain, memory allocation and
current byte (1, or already restored to that original). Existing v12 journals
are accepted only for original 3. Do not edit recovery journals. A new journal is flushed before any
write; no overwrite or automatic retry. Keep the journal until restoration is
confirmed. The tool checks committed private read/write memory and never changes
page protections. No executable, PAK, UE4SS, or save files are directly edited.
The process may independently serialize settings; avoid saving during the test.
An external read/check/write cannot make object lifetimes atomic; the game may
replace memory between checks. If the chain changes, the process exits, or
readback fails, do not force restoration: inspect again and, if unsafe, exit the
game without saving. Never reuse a journal across game launches. No injection
or new UE4SS deployment is needed for this companion. Existing F8 capture and
deployment remain unchanged. Mock tests are not live Windows/game validation.


## Native combat camera execution trace (Phase A)

This revision adds a standalone reversible native execution tracer for the
previously identified camera-leap and leader-change functions/callsites, plus
local build, capture, analysis and regression scripts. See
[COMBAT_CAMERA_NATIVE_TRACE.md](COMBAT_CAMERA_NATIVE_TRACE.md) for probe table,
validation rules, static hypothesis, build/test commands, the three capture
scenarios (stationary combat baseline, repeated character switching, ordinary
movement) and the analysis command. No gameplay parameter is changed by the
tracer; every patched byte is restored on stop and verified. No interactive
combat results are claimed in this revision.

Phase B static analysis confirms `+0x94`/`+0xA0` are spatial trajectory-shape
offsets (sinusoidal arc weight, zero at endpoints), not duration controls. The
actual temporal parameter is the interpolator duration at live `module+0x18`
(with remaining time at `module+0x24`). `tools/camera_transition_static.py`,
`tools/camera_transition_speed_runtime.py` and
`tools/analyze_transition_experiment.py` provide fingerprint-verified static
checks, a journaled probe-boundary 2x/4x duration trial and synchronized
Phase B + UnrealProbe metrics; details and exact commands are in
COMBAT_CAMERA_NATIVE_TRACE.md. No CameraLeapTime, asset, or cinematic changes.

Phase B adds the `phase_b` profile for the confirmed transition caller
`0x1384A40..0x1384F4C`, bounded before/after snapshots at `+0x90..+0xAF`, a
shared high-resolution clock file read by UnrealProbe markers, and fixes for
WindowsPath JSON output and `ctypes.WinError` handling. The input-driven
`phase_b_input` profile resolves `UEndPartyAPI:SetPartyLeaderType` (UFunction
wrapper `0x143D004D4`, native `0x140F89A30`, core call `0x140F89A6C`) and uses a
pre-trigger ring plus the confirmed camera chain to correlate manual D-pad
dispatch with leader reassignment and camera transition. See
COMBAT_CAMERA_NATIVE_TRACE.md for Phase A counts, Phase B static findings and
exact capture commands; no gameplay parameter is modified.


## Standalone FastCombatSwitching

The successful F8 trial is now available as a separate, automatically
activated 4x (configurable 1–8x) UE4SS mod. See [installation, local ZIP
packaging, compatibility and uninstall](FAST_COMBAT_SWITCHING.md).
Do not install alongside UnrealProbe.

## Startup profiler (RebirthStartupProbe)

See [STARTUP_PROFILING.md](STARTUP_PROFILING.md) for the one-command startup
capture/analyzer (.\STARTUP_CAPTURE.ps1), scenario comparison
(.\STARTUP_COMPARE.ps1), evidence bundle layout, ETW/TraceEvent native hotspot
pipeline and documented limitations. It is independent of UnrealProbe and
FastCombatSwitching and implements no startup optimizations.

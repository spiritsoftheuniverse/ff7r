# UnrealProbe — FF7 Rebirth
A reusable, read-only UE4SS Lua runtime diagnostic framework. Initial profile:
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

Close the game before deployment or removal. DEPLOY stages the mod, checks
an ownership marker before replacing an existing installation, enables it using
UE4SS's `enabled.txt` and writes the absolute capture directory into
`Scripts/local_config.lua`. It regenerates the installed local config on each
deployment; pass the same custom parameters again to preserve them. Nothing is
written into `mods.txt`, existing mods, game assets or saves. Captures default to
`F:\dev\ff7r\captures` and are gitignored. Only explicit export writes capture
files; no telemetry or network traffic occurs.

Launch Rebirth normally. Check UE4SS's log for `[UnrealProbe] ready`.
Run discovery while in a real battle, not at startup or in a loading screen.

| Key | Action |
| --- | --- |
| F6 | Scan live reflected object array, export discovery JSONL immediately |
| F7 | Attach selected, already-loaded UFunctions; second press detaches |
| F8 | Start recording; second press stops (unexported recording protected) |
| F9 | Numbered event marker (while recording) |
| F10 | Stop if necessary and export recorded JSONL |
 
If F6-F10 overlap existing mod keybinds, edit the key names in `Scripts/main.lua`
before redeploying. No hooks or object enumeration happen automatically at startup.
Hooks only trace when recording. Restart rather than hot-reloading while debugging
the first runtime integration. F7 detach after export.

### First evidence collection
1. Enter battle with at least two controllable party members; press F6.
2. Press F8, wait a second, press F9 immediately **before** switching to another
   party member. Allow the transition to settle. Repeat 2–3 times, with pauses.
   F8 stops, F10 exports. This is the sample-only baseline.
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

The default profile tries a small number of generic Engine functions, retains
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
Discovery includes object names, matched classes, superclass, reflected member
names, function paths and a discovery-limit summary. Hooks include exact path,
callback phase, context name and up to eight immediate primitive/object-name
argument snapshots. Unknown values are omitted, with Lua type shown. No remote
wrapper survives a callback. Native hooks may have first/pre and native_post
records; Blueprint/script hooks may only produce first (post). Do not interpret
first as universally pre. Markers are manual human input, not exact game events.

`unix_s` is coarse wall clock and `lua_clock_s` is the Lua platform-specific
clock; no measured frame-exact or millisecond wall-time claim is made. Sequence
and sample indices are the canonical order. Nominal polling is 100 ms, subject to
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
- Trace: max 6,000 events, 8 MiB encoded event bytes, 16 KiB individual event,
  120 seconds coarse wall-clock duration; no background export. Stops at the
  next poll after a limit is reached. Drop-new policy, footer counts attempted,
  retained and dropped; an event larger than the per-event limit is dropped.
  The footer/header are outside the event byte budget. New recording refuses to
  overwrite unexported in-memory data.
- Discovery: inspect at most 250,000 object callbacks, retain up to 350 objects,
  100 classes and 100 direct properties/functions per class, 600 records and
  4 MiB encoded events. UE4SS's ForEachUObject still traverses the whole array
  even after our inspection budget is exhausted; F6 may briefly stall gameplay.
  Parent metadata may be present but inherited members are not recursively dumped.
- Sampling: one pending game-thread task; missing objects/fields are represented
  explicitly. 10 Hz is a nominal initial diagnostic target, not a performance
  guarantee. A Lua pcall cannot protect against native engine crashes.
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
unittest (including generated discovery, bounded and trace captures). Windows
deployment scripts are source-reviewed, not executed here; no game installation
or Rebirth runtime was available in the development environment.

See [UE4SS_API.md](UE4SS_API.md) for verified API/source references and caveats.

## Low-overhead recording revision
F8 defaults to minimal sampling (camera XYZ/yaw and controller pawn). Object lookup and identity resolution occur once at recording start; invalid cached objects are not searched again until the next recording. F11 cycles minimal, empty (scheduler only with hooks detached), full. Deploy with `-SampleMode empty` or `-IntervalMs 33` to change defaults. Trace events are buffered as primitive Lua tables (6,000 event cap); encoded byte and individual event limits are enforced at export, not during recording. Discovery retains its original encoded budget. Export metadata includes poll count and Lua clock cost, not validated wall-clock latency. Full mode may still be expensive. Restart after changing deployment.

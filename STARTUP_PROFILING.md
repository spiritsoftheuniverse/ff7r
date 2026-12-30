# RebirthStartupProbe — FF7 Rebirth Startup Profiler

`RebirthStartupProbe` is an independent, evidence-driven startup profiler for
FF7 Rebirth (Steam, Windows x64). It answers what the game is doing from process
creation to a responsive main menu, with particular focus on the extended dark
interval before the loaded-data check and main menu.

It is separate from `UnrealProbe` (gameplay camera diagnostics) and
`FastCombatSwitching`. It installs no gameplay hooks, writes no gameplay values,
does not modify game assets/saves/caches, and does not implement optimizations.
Raw captures (ETL, JSONL, reports) stay local under `captures/startup/` and are
git-ignored.

---

## Quick start

Close Rebirth, then from the repository root:

```powershell
.\STARTUP_CAPTURE.ps1
```

Default behaviour:

1. Hashes/verifies the installed `ff7rebirth_.exe` against the pinned fingerprint.
2. Records pre-launch environment, UE4SS and installed mod inventory.
3. Refreshes the owned `RebirthStartupProbe` UE4SS mod for this run only.
4. If not elevated, requests an elevated child process (UAC) so WPR kernel/file/
   stack tracing can run. Use `-NoElevate` to capture degraded without ETW.
5. Starts WPR (profile `tools/startup/rebirth_startup.wprp!RebirthStartup`) before
   launching Rebirth.
6. Launches Rebirth, observes process/thread counters and the game window.
7. Stops when the probe reports a stable menu object **and** window pixels are
   stable/non-black, or on ENTER (user-observed marker), process exit, or timeout.
8. Stops only the WPR session this run started, extracts the ETL offline with the
   .NET TraceEvent utility, analyzes everything offline, and prints a summary.

Common options:

```powershell
# Degraded capture without WPR (no CPU stacks / CSwitch / FileIO / GPU present)
.\STARTUP_CAPTURE.ps1 -NoElevate

# Scenario dimensions (independent; actual installed state is always recorded)
.\STARTUP_CAPTURE.ps1 -ModConfiguration full -CacheCondition warm
.\STARTUP_CAPTURE.ps1 -ModConfiguration ue4ss_only
.\STARTUP_CAPTURE.ps1 -ModConfiguration vanilla
.\STARTUP_CAPTURE.ps1 -ProbeConfiguration external_only
.\STARTUP_CAPTURE.ps1 -ProbeConfiguration ue4ss

# Other useful options
.\STARTUP_CAPTURE.ps1 -TimeoutSeconds 180
.\STARTUP_CAPTURE.ps1 -LaunchMode steam
.\STARTUP_CAPTURE.ps1 -KeepThumbnails          # save tiny 64x36 milestone PNGs
.\STARTUP_CAPTURE.ps1 -WindowAutoStop          # pixel-only stop fallback (low confidence)
.\STARTUP_CAPTURE.ps1 -KeepProbe               # keep the installed probe after capture
.\STARTUP_CAPTURE.ps1 -ManualMarkerFile C:\temp\menu_ready.flag
.\STARTUP_CAPTURE.ps1 -DryRun -NoElevate       # validate profile/preflight only

# Compare runs (>= 3 comparable runs per group before conclusions)
.\STARTUP_COMPARE.ps1 --runs .\captures\startup\runA .\captures\startup\runB .\captures\startup\runC
```

**Manual completion marker.** With the probe active, the launcher auto-stops
once the probe reports a menu object stable and the screen has ~1 s of stable
non-black pixels. If that does not happen, press **ENTER** in the launcher console
(or create the `-ManualMarkerFile`) when the main menu is visible. This is
recorded as a *user-observed menu readiness* event, never as a native milestone
timestamp. The timeout always remains active.

**Elevation and existing WPR sessions.** WPR kernel/file/stack tracing requires an
elevated process. If the launcher is not elevated and `-NoElevate` is not given it
requests UAC. Before starting WPR it checks `wpr -status`; if any WPR recording is
already active it refuses to interfere, does not cancel it, and continues with
non-ETW observers (recorded as `existing_unrelated_wpr_session`). It only stops a
WPR session it started itself (`owned_session = true`).

**Probe cleanup.** The launcher installs the probe only for the run. When the game
has exited, the owned `RebirthStartupProbe` folder is removed. If the game is still
running (StartupClock.dll is loaded and locked), the launcher disables the probe
for future launches instead (removes `enabled.txt` / `local_config.lua`); the next
`STARTUP_CAPTURE.ps1` replaces the owned folder. A pre-existing owned probe is not
removed automatically. No other mods, `mods.txt`, proxy DLLs, caches, saves or
configs are touched.

---

## Repository layout

```text
STARTUP_CAPTURE.ps1                 one-command launcher / elevation / capture
STARTUP_COMPARE.ps1                 comparison wrapper
DEPLOY_STARTUP_PROBE.ps1            installs the owned UE4SS mod for a capture dir
UNINSTALL_STARTUP_PROBE.ps1         removes only the owned mod folder
RebirthStartupProbe/
  enabled.txt
  Scripts/main.lua                  low-cost milestone probe (no hooks, no F8)
  Native/startup_clock.cpp          lua_CFunction QPC+UTC shared-clock writer
  Native/build.ps1
tools/startup/
  schema.py                         constants, QPC clock, manifest skeleton
  fingerprint.py                    exe fingerprint + environment snapshot
  pe.py                             PE sections + .pdata function ranges
  rebirth_startup.wprp              bounded WPR profile
  run_capture.py                    capture orchestrator
  process_sampler.py                process/thread counter sampler (ctypes)
  window_observer.py                ~4 Hz GDI screen observation + statistics
  etw_extract.py                    builds/invokes the .NET extractor
  EtlExtractor/                     .NET TraceEvent ETL -> JSONL utility
  etw_analysis.py                   address/RVA/function resolution + thread/file analysis
  analyze_startup.py                offline analyzer + compact bundle
  compare_startup.py                cross-run/scenario comparison
tests/startup/                      synthetic fixture + unit/scenario tests
```

---

## Output structure

One directory per run under `captures/startup/<run_id>/`:

```text
manifest.json            scenario dimensions, actual installation, capture config, evidence
startup.etl              raw WPR trace (local only; present only if ETW ran)
milestones.jsonl         normalized milestones + separate raw observations
native_hotspots.json     ETW sampled-profile function hotspots (RVA + PE bounds)
thread_waits.json        main-thread accounting, waits, wake deps, CPU sampler
file_activity.json       file/disk activity, repeats, small reads, hard faults
asset_activity.json      IoStore/pak/shader/asset classes + early reads
mod_startup.json         UE4SS/mod attribution, DLL image loads, probe overhead
frame_timeline.json      window/pixel timeline, black interval, stable runs
critical_path.json       observed chain, wait nodes, wake dependency edges
summary.json             metrics, answers, ranked candidates, unresolved items
STARTUP_REPORT.md        human-readable report answering the five questions
etw_events.jsonl         compact extracted ETW stream (if ETW ran)
etw_meta.json            event-loss/stack-coverage metadata
probe_*.jsonl/json       probe raw events/status/samples
process_samples.jsonl    process counter timeline
thread_samples.jsonl     per-thread CPU timeline
window_timeline.jsonl    raw window/frame observations
ue4ss_log.txt            copied UE4SS log (bounded tail)
analysis_bundle/         compact evidence bundle for another coding model
thumbnails/              optional 64x36 milestone PNGs (-KeepThumbnails only)
```

`analysis_bundle/` contains:

```text
summary.json
startup_timeline.json
hotspot_functions.json
hotspot_stacks.json
blocking_functions.json
thread_dependencies.json
repeated_io.json
resident_data_candidates.json
milestone_evidence.json
reverse_engineering_targets.json
STARTUP_REPORT.md
```

Every derived record keeps its timestamp, source and confidence. Raw ETL is
never needed to read the bundle.

---

## Milestone semantics (no observation promoted to initialization)

| ID | Meaning | How it can be resolved | Confidence |
|---|---|---|---|
| S00 | Process created | ETW ProcessStart for target PID, else `GetProcessTimes(creation)` | measured / inferred |
| S01 | Initial executable execution | not directly observed; first main-image CPU sample is only a candidate | unresolved |
| S02 | Windows loader initialization | a phase, not a single observed instant; image-load evidence only | unresolved |
| S03 | UE pre-initialization | requires native instrumentation; candidates only | unresolved |
| S04 | UE4SS initialization begins | fresh UE4SS log first line; ETW UE4SS/proxy image load is an alternate candidate | inferred |
| S05 | UE4SS initialization completes | probe `game_thread_dispatch` (strict upper bound; includes engine busy time); candidates include last mod start | inferred |
| S06 | Game subsystem initialization | probe first sighting of `EndGameInstance` | inferred |
| S07 | Asset registry initialization | probe first sighting of `AssetManager` | inferred |
| S08 | Initial game-data loading | probe first sighting of `EndDataObjectChapter` / `EndDataObjectCommonSaveDataConfig`, else first IoStore/pak read | inferred |
| S09 | First GPU presentation | first DXGI Present event for PID | measured (requires ETW) |
| S10 | First meaningful non-black frame | 3 consecutive sampled frames with mean luma > 2 and near-black < 98% | measured by sampling, downgraded to inferred if occlusion risk |
| S11 | Loaded-data check begins | probe first sighting of `Com_Loading` | inferred |
| S12 | Loaded-data check completes | loading object absent for 2 consecutive polls | inferred (often unresolved: hidden loading widgets persist) |
| S13 | Main-menu construction | probe first sighting of `MainMenu_Base` | inferred |
| S14 | Main-menu visibility | start of last stable non-black pixel run (>= 0.75 s, low frame diff) | inferred |
| S15 | Main-menu input acceptance | only a user-observed marker (`user_observed_menu_ready`) | user_observed |

Hard rules enforced in code and tests:

* Launcher invocation is not process creation; probe loading is not UE4SS init
  beginning; probe setup is not UE4SS init completion.
* Object existence never proves subsystem initialization completion, widget
  visibility, or input acceptance.
* A GPU Present event does not prove a non-black frame; that needs pixel evidence.
* A milestone without sufficient evidence has `status: "unresolved"` and
  `time_utc_ns: null`. Candidate observations are listed separately.
* `launcher_invoked`, `launch_dispatched`, `process_observed`, `probe_loaded`,
  `probe_initialized`, `game_thread_dispatch`, window events, etc. are stored as
  **observations** in `milestones.jsonl` and `startup_timeline.json`.

---

## Native profiling pipeline (ETW + TraceEvent + PE bounds)

1. `tools/startup/rebirth_startup.wprp` enables kernel process/thread lifetimes,
   loader/image loads, CPU sampling (`SampledProfile`) with stacks, CSwitch and
   ReadyThread (with stacks), disk/file IO, hard faults, plus DXGI/D3D9/DxgKrnl/
   Win32k manifest providers. File mode with bounded buffers/files.
2. `STARTUP_CAPTURE.ps1` starts WPR before the game process exists. Raw trace is
   saved as `startup.etl`.
3. `tools/startup/EtlExtractor` (.NET 10 + `Microsoft.Diagnostics.Tracing.TraceEvent`
   3.2.8, offline build in `bin/Release`) converts the ETL into compact
   `etw_events.jsonl`: samples + stacks, CSwitch, ReadyThread, process/thread
   lifetimes, image loads (base/size), file creates/reads/writes, disk operations,
   hard/page faults, GPU presentation candidates, Win32k window events.
   It reports `events_lost`, stack coverage, truncation and sample interval.
4. `analyze_startup.py` resolves every stack address at the event timestamp against
   image mappings valid at that time, producing ASLR-independent RVAs. Local PE
   files (main exe, UE4SS DLLs, System32 modules) are parsed offline for `.pdata`
   exception-directory function ranges; no PDB symbols are required.
5. Function hotspots are statistical CPU-sampling estimates:
   * inclusive/exclusive sample counts and percentages,
   * estimated CPU ms (process CPU time normalised by sample share, or samples ×
     sample interval),
   * active threads/phases, common callers/callees (RVA/function keys),
     representative leaf-to-root stacks,
   * unresolved frames are retained and coverage fractions reported.
6. Optional `--disassemble N` on `analyze_startup.py` adds bounded Capstone
   disassembly (max 256 bytes) for top main-module targets. It is off by default
   and is never run during startup.

`reverse_engineering_targets.json` gives another model function RVA, range,
sample counts, estimated CPU, phases, callers/callees, representative stacks,
blocking correlation, evidence references and suggested static-analysis steps.

### Thread accounting

* Main/game-thread candidate is chosen from corroborating evidence, never assumed
  to be the first thread: window owner thread, per-thread CPU sampler ranking, and
  ETW sampled-stack ranking (windowed scoring; ties reported).
* From CSwitch + ReadyThread the analyzer builds per-thread intervals:
  running / ready / blocked / unknown, per phase. Blocked→ready pairing yields
  wait durations and wait-reason stacks; the CPU-running thread at ReadyThread
  time is recorded as the inferred waker (wake dependency graph).
* Switch-out stacks are attributed to the blocked thread. Waits without a ready
  event are flagged `ready_event_unobserved`.
* Without ETW, only per-thread CPU deltas are reported; ready/blocked time is
  `unknown` and is never inferred from process-wide CPU utilization.

### Window observation and black-screen analysis

* Optional companion runs as a Python thread at ~4 Hz (`-WindowIntervalMs`).
  It polls window existence every 50 ms, then samples the game client rect with
  GDI `StretchBlt` from the screen DC into a 64x36 grid (no Present hook, no
  full-resolution readback, no PrintWindow).
* Per frame: mean luminance, near-black percentage (luma < 16), mean absolute
  frame difference, foreground flag, capture status/lag. Optional thumbnails.
* Derived: first sustained non-black (3 consecutive frames, mean > 2, near-black
  < 98%), state transitions, large visual changes, stable non-black runs, and the
  start of the last stable run (S14 candidate).
* Window creation observed time is the first poll that saw a window (50 ms
  uncertainty). A GPU Present event (ETW) is kept separate from pixel evidence.
* **Occlusion risk:** if the game window was never foreground while capturing
  (e.g. launched from a background automation shell), screen-region pixels may
  belong to an overlapping window. `occlusion_risk` is recorded and pixel
  milestone confidence is downgraded to `inferred`. In an interactive user run
  the game window is foreground and this does not apply.
* PrintWindow was removed after a live run showed it blocking ~20 s during loading
  and returning black for D3D content.

### UE4SS and mod overhead

* The probe is a normal UE4SS Lua mod with `enabled.txt`; it loads automatically
  (no key bind), writes `probe_loaded`/`probe_initialized` events and polls targeted
  classes via `FindFirstOf` on the game thread with sticky caching and exponential
  backoff. It does no enumeration, no hooks, and no synchronous per-event console
  logging. `probe_status.json` records polls, queue delay, observation time
  (`max_observe_ms`, `avg_observe_ms`, `pending_skips`).
* UE4SS log is copied after collection. Its naive timestamps are parsed as both UTC
  and local time; the interpretation consistent with the capture window is chosen
  and recorded. `clock_basis` says which was used.
* Per-mod timing is a **log-gap upper bound** between consecutive mod start lines.
  A long gap containing no Lua mod start is classified as a UE4SS host/setup or
  signature-scan gap, not mod cost.
* Native mod DLLs are attributed with ETW image-load times when available.
* Total windows reported:
  * signature/setup window = first UE4SS log line → first Lua mod start,
  * mods-loaded window = first UE4SS log line → latest mod start / probe_loaded,
  * first log line → first game-thread dispatch (includes engine busy time; not
    UE4SS overhead alone).
* Stock UE4SS internals (exact signature-scan start/end, UObject/Lua init phases)
  are not instrumented; those remain inferred/partial.

---

## Scenario model

Dimensions are independent and recorded as requested labels, while the **actual**
configuration is detected and stored separately (the analyzer never trusts labels
over recorded state):

| Dimension | Values | Notes |
|---|---|---|
| Mod configuration | `auto`, `full`, `ue4ss_only`, `vanilla` | actual classification from UE4SS dir, proxy DLLs, `enabled.txt` mods; `vanilla` requires the user to remove/disable UE4SS manually — the tool never does |
| Cache condition | `unknown`, `warm`, `post_reboot` | label only; uptime recorded; the tool never deletes shader caches, saves or config |
| Probe configuration | `auto`, `ue4ss`, `external_only` | external-only runs no UE4SS probe (useful for vanilla or minimal observer overhead) |

Collect at least 3 comparable runs per scenario group before drawing performance
conclusions; `STARTUP_COMPARE` flags groups with fewer runs as insufficient.

---

## Analysis and candidate ranking

`summary.json` / `STARTUP_REPORT.md` / the bundle include:

* total observed startup duration (S00 → capture stop), black-screen duration,
  menu-readiness time, phase durations, CPU utilization per phase, process CPU /
  memory / IO trends, game-thread running/ready/blocked/unknown per phase,
  top hotspots, top blocking operations, repeated/slow file activity, per-mod
  overhead, critical-path chain/dependencies, ETW event-loss statistics and
  unresolved evidence.
* Ranked candidates with measured/estimated contribution, confidence, potential
  savings range, deferrable flag, dependencies, implementation risk and an
  `overlap_group`. **Never sum candidates:** overlap groups (e.g. UE4SS startup
  window, thread blocked time, exclusive CPU, disk elapsed time and file volume)
  are intentionally not additive. Candidates are hypotheses requiring targeted
  experiments/static analysis; none is labelled a confirmed bottleneck without
  comparison evidence.

`STARTUP_COMPARE.ps1` groups runs, computes median/min/max per milestone/metric
and baseline→comparison deltas, and marks groups/runs with insufficient evidence.

---

## Safety and bounded overhead

* No native function hooks, no gameplay/startup modifications, no exe/asset edits.
* Heavy work (hashing, mod inventory, SDK/PE parsing, JSON/report generation, ETL
  conversion, symbol/module parsing, optional disassembly) happens before launch
  or after collection stops.
* UE4SS probe does only timestamps and a few targeted `FindFirstOf` checks with
  backoff; overhead is recorded.
* Process/thread counters, window frames and probe events use bounded buffers and
  are never synchronously exported as large JSON during startup.
* WPR is bounded (file mode, max file size/count). No unrelated WPR session is
  cancelled.
* Partial captures are preserved on timeout, process exit or failure.

---

## Build and test (local only; no GitHub Actions)

```powershell
# Build the probe clock DLL (normally built automatically by deploy)
powershell -NoProfile -ExecutionPolicy Bypass -File .\RebirthStartupProbe\Native\build.ps1

# Build the ETL extractor offline (.NET SDK 10 + NuGet TraceEvent 3.2.8)
dotnet build .\tools\startup\EtlExtractor\EtlExtractor.csproj -c Release

# Startup profiler tests (synthetic fixture + scenario variants + comparison)
py -3 -m unittest discover -s .\tests\startup -v

# Existing repository tests (regression check)
py -3 -m unittest discover -s .\tests -p "test_*.py"
```

Deploy/uninstall the probe manually when needed:

```powershell
.\DEPLOY_STARTUP_PROBE.ps1 -CaptureDir .\captures\startup\manual
.\UNINSTALL_STARTUP_PROBE.ps1
```

---

## Known limitations

* **ETW requires elevation.** Without it the capture degrades gracefully and
  records `not_elevated`; native CPU hotspots, CSwitch/ReadyThread accounting,
  file/disk IO, hard faults and GPU Present events are then unavailable. The
  report explicitly lists these as unresolved.
* **Native hotspot extraction** was compiled and validated against a real
  TraceEvent conversion (manifest-provider ETL) and synthetic event fixtures, but
  kernel `SampledProfile`/`CSwitch` stack extraction from a real Rebirth ETL
  requires an elevated live capture to validate end-to-end.
* **Function boundaries** are PE exception-directory ranges; other modules are
  parsed only when their file is locally accessible; otherwise module-level
  aggregation is used. No PDB symbol names are invented.
* **UE4SS log timestamp basis** is chosen by capture-window consistency; the
  clock basis is recorded.
* **Per-mod attribution** is a log-gap upper bound for Lua/enabled mods; native
  mod internals are not individually instrumented.
* **Pixel observation** is ~4 Hz screen capture of the window client rect. It may
  include an occluding window if the game is not foreground (flagged), may fail
  in exclusive fullscreen/protected surfaces (failures recorded), and measures
  luminance, not UI identity.
* **S01/S02/S03/S15** have no authoritative automatic observation and normally
  remain unresolved. S12 often remains unresolved because hidden loading widgets
  may persist as objects after the check completes.
* **S05/S06/S07/S08/S11/S13** are probe/object-presence inferences, not proof of
  initialization completion; S14 is a pixel-stability inference.
* **IoStore offsets** are not mapped to package identities; package resolution
  would require additional metadata.
* **No GPU utilization metric** beyond DXGI/DxgKrnl events and present timing;
  GPU utilisation counters are not collected.

---

## Local validation status (this implementation)

* Unit/scenario tests: `tests/startup` 19 tests pass; full repository suite 98
  tests pass (2 skipped by existing tests).
* ETL extractor: builds with .NET 10 / TraceEvent 3.2.8; conversion tested on a
  real non-kernel system ETL and synthetic JSONL fixtures exercise resolution,
  function grouping, thread waits, file classes, milestones, candidates, bundle,
  comparison and degraded/partial modes.
* Probe: Lua syntax/logic exercised under Lua 5.4 (Lupa) with a mocked UE4SS API;
  deploy/uninstall tested on a temporary UE4SS root; own-folder ownership checks
  verified.
* Live captures: two non-elevated captures of the installed game with all mods
  (including FastCombatSwitching) were collected locally under
  `captures/startup/` (not committed):
  * run 1 observed the game process exiting during startup (partial capture);
  * run 2 auto-stopped ~40.1 s after process creation once the probe reported a
    stable menu object and screen pixels stabilized; the UE4SS log showed a
    ~13.8 s host setup/signature-scan gap before Lua mod startup, and all installed
    mods started within ~0.1 s at the end of that gap.
  * Because the machine was not elevated, ETW evidence (native function hotspots,
    CSwitch waits, file/disk IO, GPU Present) is unresolved in both live captures.
    Because the capture was launched from a background automation shell, the game
    window was never foreground; window pixel evidence from run 2 is flagged with
    occlusion risk and marked inferred.
* A live elevated run (`.\STARTUP_CAPTURE.ps1` with UAC accepted) is required to
  validate ETW extraction on Rebirth and produce the first full native hotspot /
  thread-wait / file-IO baseline.

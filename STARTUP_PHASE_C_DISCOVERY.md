# Rebirth Startup — Phase C: Suspension Attribution and Signature Resolution

Status: **discovery + implementation of collector diagnostics and analyzer fixes complete**.
No Rebirth relaunch was performed. No new ETW data was generated. Raw captures and
temporary analysis artifacts remain local (git-ignored / temp only).

Evidence base:
- Existing elevated capture `captures/startup/20261230-012826-624692` (PID 5620, pinned exe SHA256 `752807180c4ed919667ff0ec163046410187e873888dd75248e78aaa72e363dc`).
- Installed UE4SS `UE4SS.dll` SHA256 `3F5E8D934FE91FF26BE2CE3585CEF0940D3C73B40295ADC09FA6E7B62BC0018F`, log `v3.0.1 Beta #0 - Git SHA #c0a8d4c`, build `Game__Shipping__Win64 (MSVC)`.
- Upstream source revision `c0a8d4cb259dccb8d7b58aec8b89e51c97222f9b` (`UE4SS-RE/RE-UE4SS`) and submodule `deps/first/Unreal` at `b4a6e7e44cfb8c1aafb3ab5d13fec2aeecc035a3` (source layout confirmed from `UE4SSProgram.cpp`/`Signatures.cpp`/asset settings; UEPseudo source itself is not publicly fetchable, so retry-loop details were confirmed from the installed DLL disassembly).
- Offline re-analysis of the existing capture using the corrected analyzer (68 s local run; derived outputs kept in a temp hardlink copy, raw capture untouched).

---

## 1. C1 — Profiler-induced suspension audit

### 1.1 What was inspected

| Component | File(s) | Thread/process suspension, debugger, thread-context or blocking UI calls found |
|---|---|---|
| Launcher / elevation wrapper | `STARTUP_CAPTURE.ps1` | None. Only starts elevated child with `Start-Process -Verb RunAs -Wait`, invokes `py -m tools.startup.run_capture`, waits for it. |
| Orchestrator | `tools/startup/run_capture.py` | None. Uses `subprocess.Popen/Popen.run` for launch/WPR/extractor; polls process list at 20 Hz, sleeps 50 ms. No `SuspendThread`, `ResumeThread`, `DebugActiveProcess`, `WaitForDebugEvent`, `Get/SetThreadContext`, no `SendMessage`. Timeouts are 20 s (pre-launch CIM/env), 30–300 s (WPR/deploy/uninstall), 1200 s (offline extractor); no 5 s timeout. |
| External process/thread sampler | `tools/startup/process_sampler.py` | Query-only: `OpenProcess(PROCESS_QUERY_INFORMATION|PROCESS_VM_READ or LIMITED)`, `GetProcessTimes`, `GetProcessIoCounters`, `GetProcessMemoryInfo`, `GetProcessHandleCount`, `GetExitCodeProcess`; `CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD)` + `OpenThread(THREAD_QUERY_INFORMATION|LIMITED)` + `GetThreadTimes`; `CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS)`. No thread/process control APIs. |
| GDI window observer | `tools/startup/window_observer.py` | Uses `EnumWindows` + `GetWindowRect/GetClientRect/GetWindowTextW/IsWindowVisible/IsIconic/GetWindowThreadProcessId`, and screen-DC `StretchBlt(..., SRCCOPY | CAPTUREBLT)` into a 64×36 DIB at ~4 Hz. **No `PrintWindow` is called** on the active path (the helper remains in the file but the code only selects `screen_gdi_stretchblt`; the comment records that PrintWindow blocked ~20 s earlier and was removed). No `SendMessage`/`PostMessage`, no synchronous cross-thread window messages, no suspension APIs. |
| UE4SS startup probe | `RebirthStartupProbe/Scripts/main.lua` | In-process UE4SS Lua mod. Uses `LoopAsync(500 ms)` + `ExecuteInGameThread`, `os.clock/os.time`, file IO, and `FindFirstOf(class)` (reads the game UObject array). No suspend/resume/debug/context APIs, no hooks, no gameplay writes. |
| Shared clock DLL | `RebirthStartupProbe/Native/startup_clock.cpp` | `DllMain` + exported `StartupClockTick` write a 64-byte `clock_shared.bin` via `CreateFileW(CREATE_ALWAYS)`/`WriteFile` on every stamp. No suspension or blocking cross-process waits. |
| ETW/WPR configuration | `tools/startup/rebirth_startup.wprp` | Kernel providers only: CPU config, CSwitch, ReadyThread, SampledProfile, Loader, ProcessThread, ThreadPriority, DiskIO/FileIO/HardFaults, plus DXGI/D3D9/DxgKrnl/Win32k manifest providers. No stack-walking API that suspends threads (WPR uses kernel stack capture). |
| Child/helper processes | `wpr.exe`, `.NET EtlExtractor`, `powershell` (deploy probe, env snapshot, uninstall) | All query/offline tools. `wpr` is started before launch and stopped after collection; `EtlExtractor` and `powershell` deployment run before launch or after stop; `fingerprint.environment_snapshot()` runs before launch. None target game threads. |

### 1.2 Correlation with the four suspension intervals

Intervals (relative to S00 process creation):
`24.995669–29.995166 s`, `29.998037–34.997740 s`, `35.174401–40.174433 s`, `40.176320–45.176710 s`.

Findings from the existing capture:

- During each ~5 s interval the window observer produced **19 captured frames** (about one every 250 ms); the largest frame gap in the whole capture was **294.8 ms**, not seconds. The observer thread was not blocked and the screen was still being sampled.
- The process/thread sampler stayed active across the intervals; its largest gap across the whole run was **804 ms** (not 5 s). It recorded normal process/thread counters during the window.
- The launcher readiness loop and probe polling were independent of TID 32988; the collector did not stall.
- Only **TID 32988** shows `Suspended` waits in `S13→S10` (22 Suspended waits total in the window: the four long ones plus small ones; other target-process threads have 0–3 Suspended waits overall, none in-window). This is a per-thread suspension, not a whole-process freeze.
- TID 32988 has **0 CPU samples inside the four long suspended ranges** and normal samples immediately before/after, confirming the suspension is real, not an accounting artifact.
- No 5 s periodic worker exists in the collector: sampler intervals are 100/250 ms; window observer 250 ms (window poll 50 ms); probe 500 ms; launcher wait loop 50 ms.
- The capture was already run with `PrintWindow` disabled; the active GDI screen capture path uses `CAPTUREBLT`, which can add compositor work but is not a thread-suspension API. It is still a plausible *environmental interaction candidate* worth excluding experimentally, not a verified cause.

### 1.3 Conclusion for C1

**Verified:** no profiler component calls any thread/process suspension, debugger attachment, thread-context API, synchronous window message, or periodic 5 s blocking operation. The active observer components kept running throughout the suspension windows. **Therefore the collector code as written is not a supported explanation for the four 5 s suspensions.**

**Not verified / hypotheses to test:** a GDI/DWM interaction from `CAPTUREBLT` screen capture, a security/injected component (Bitdefender `bdhkm64.dll` is present but this is **not** proof it suspended the thread), or game/system behavior. The controlled `etw_only` versus full comparison in C2 is designed to discriminate these without assuming Bitdefender. If suspensions persist in `etw_only`, the next step is supported Windows diagnostics (e.g., WPR suspension stacks / Procmon / vendor logs) rather than patching security or `SuspendThread`.

---

## 2. C2 — Controlled diagnostic modes and target identity

Implemented in `STARTUP_CAPTURE.ps1` and `tools/startup/run_capture.py`:

| `-CaptureMode` | ETW | Process/thread sampler | Window observer | UE4SS probe | Readiness |
|---|---:|---:|---:|---:|---|
| `full` (default) | yes | yes | yes | yes (when UE4SS present) | probe + pixels auto-stop; ENTER/file marker always available |
| `etw_only` | yes | no | no | no | **manual marker required** (ENTER or file) |
| `etw_process_sampler` | yes | yes | no | no | manual marker required |
| `etw_window_observer` | yes | no | yes | no | manual marker required unless `-WindowAutoStop` explicitly set |
| `etw_probe` | yes | no | no | yes | probe auto-stop (menu object stable); marker still accepted |

- Modes other than `full` require ETW (`-NoEtw` is rejected).
- For modes requiring manual readiness, if `-ManualMarkerFile` is not given the collector uses `<run_dir>/.manual_menu_ready_marker` and prints that exact path; ENTER in an interactive console also records `user_observed_menu_ready`. The timeout remains active.
- Manifest records `capture_mode.selected`, `capture.components`, and `capture.components.manual_readiness_required`.
- No game installation, security configuration, mods, saves, or caches are modified by these modes.

Target identity hardening:

- Direct launch records the launched child PID; Steam launch records the launcher snapshot (Steam/steamwebhelper/ff7rebirth.exe/ff7rebirth_.exe chain).
- `process` records PID, parent PID, full image path (`QueryFullProcessImageNameW`), creation time (`GetProcessTimes`), launch method and launcher child PID.
- Discovery refuses (`AmbiguousTargetError`) if >1 process matches the executable name, if the launched child is still alive while another PID is selected, or if the candidate image path differs from the requested exe path. Ambiguity during discovery or mid-capture sets `status = failed_ambiguous_instance` and stop reason `ambiguous_instance`.
- Mid-capture 2 Hz checks verify the target PID is still alive and no second Rebirth instance appeared; a second instance stops the capture as ambiguous.
- Process sampler, window observer, probe and ETW are cross-checked after collection:
  - sampler PID and creation time vs manifest target;
  - window owner PID on every captured frame/window event vs target PID (the observer now records `owner_pid` and mismatch counts);
  - probe events/status now include `pid` (from the shared clock written inside the game process) and are checked against target PID;
  - ETW metadata `target_pid`, target process start event, and any other process events for the same executable overlapping the capture window (multi-instance detection).
- Any inconsistency or ambiguity sets `target_identity` with explicit `inconsistent_sources`/`ambiguous` fields, sets `status = failed_ambiguous_instance`, and **skips combined offline analysis**. Such a capture is refused rather than silently mixing instances.
- The probe (`RebirthStartupProbe/Scripts/main.lua`) and window observer changes are backwards-compatible with the existing analyzer (new fields are optional).

**Smallest useful comparison (documented command sequence; not run in this phase because relaunching was out of scope):**

```powershell
# 1) ETW-only baseline (manual readiness marker)
.\STARTUP_CAPTURE.ps1 -CaptureMode etw_only -TimeoutSeconds 180
#    press ENTER or create the printed marker path when the main menu is visible

# 2) Existing full capture for comparison (fresh run; security/install unchanged)
.\STARTUP_CAPTURE.ps1 -CaptureMode full -TimeoutSeconds 180
```

If the four 5 s suspensions disappear in `etw_only`, progressively re-add components in this order:
`etw_process_sampler` → `etw_window_observer` → `etw_probe` → `full` (or test the combined ETW+window mode first if the GDI path is the prime suspect). If they persist in `etw_only`, the source is outside these collector components; collect supported OS/vendor diagnostics rather than patching suspend APIs or assuming a specific security product.

---

## 3. C4 — Analyzer fixes and regression tests

Implemented in `tools/startup/etw_stream.py`, `tools/startup/etw_analysis.py`, `tools/startup/analyze_startup.py`.

1. **ThreadStop termination and lifetime-aware TID identity**
   - `etw_stream.build_thread_lifetimes()` pairs ThreadStart/ThreadStop into per-lifetime records, splits a reused TID into separate lifetimes, closes a missing stop at the next start, and keeps stop-only lifetimes.
   - `analyze_threads()` accounts state per lifetime identity, clamps every interval to `[max(capture start, lifetime start), min(capture end, lifetime stop when observed)]`, and never extends a terminated thread to the capture endpoint. Stale kernel switch records after a ThreadStop do not create phantom lifetimes. TID reuse is reported in `tid_reuse_detected`.
   - Verified on the existing capture: **TID 32972** lifetime `309.810–1985.847 ms from S00` (≈1.676 s), `terminated=true`, `running_ms=1674.222`, `blocked/ready=0`, `unknown=1.815`. The old 52.75 s running interval is gone.
2. **Stack coverage separation**
   - `analyze_samples()` now counts only samples with at least one captured stack frame as `samples_with_stack`; IP-only records are counted as `ip_only_fallback_samples` and never inflate stack coverage.
   - Existing capture after re-analysis: `sample_count=118143`, captured-stack `114179` (**96.64%**), IP-only fallback `3964` (**3.36%**), no-stack-no-IP `0`; CSwitch stack coverage `703972/918254` (**76.66%**). These are now also emitted in `native_hotspots.json`/`summary.json` and the report; the old "100%" claim is removed.
3. **Wait extraction vs phase accounting reconciliation**
   - Direct CSwitch waits are clipped to lifetime bounds and phase boundaries for the main thread and compared with the state-machine blocked totals per phase in `wait_phase_reconciliation`.
   - Verified on the existing capture: total main blocked **28955.881 ms = 28955.881 ms**, delta **0.000 ms** for every phase; `S13→S10` blocked **23675.119 ms** with **12399** direct waits.
4. **Independent main-thread wait rankings**
   - `thread_waits.json` now includes `main_thread_waits` (top 250 sorted by duration, never crowded out by global waits), `main_thread_wait_reason_ranking`, and `main_thread_blocking_functions` alongside the global rankings.
   - Existing capture main-thread reason ranking starts: Suspended 26 waits / 20023.552 ms; UserRequest 10302 / 5558.292 ms; Executive 1438 / 1835.670 ms.
5. **Regression tests** (`tests/startup/test_lifetime_accounting.py`, `tests/startup/test_capture_modes.py`):
   - TID 32972-shaped synthetic trace: lifetime ~1.68 s, running capped (<2 s, not ~52.75 s), terminated entry present.
   - TID reuse: two lifetimes for same TID, no extension to endpoint.
   - Wait capped at ThreadStop.
   - Direct wait/phase reconciliation and independent main-thread rankings.
   - IP-only sample is not counted as captured stack coverage (0.5 coverage with 1 captured + 1 fallback).
   - Capture mode component mapping and identity ambiguity refusal.

---

## 4. C3 — FName_Constructor scanning retry discovery

### 4.1 Installed configuration

- Installed `ue4ss/UE4SS_Signatures/` contains overrides: `FName_Constructor.lua`, `FText_Constructor.lua`, `GNatives.lua`, `GUObjectArray.lua`.
- `FName_Constructor.lua` currently:
  - `Register()` returns `41 B8 01 00 00 00 48 8D 4C 24 ?? E8 ?? ?? ?? ?? C6 44 24 48 00`.
  - `OnMatchFound(matchAddress)` returns `matchAddress + 16 + DerefToInt32(matchAddress + 12)` (the rel32 CALL target at offset +12).
- `FText_Constructor.lua` is already a function-entry-anchored custom override (for a different exe SHA note, but it succeeds here: `FText::FText address 0x7ff7834a773c <- Lua Script`). `GNatives.lua` and `GUObjectArray.lua` also resolve successfully immediately. **No conflicting override was found**; the only failing signature is FName_Constructor.
- Settings: `UseCache=1`, `InvalidateCacheIfDLLDiffers=1`, `bUseUObjectArrayCache=false`, `SigScannerNumThreads=8`. There is **no `ue4ss/cache` directory or cache file** in the installation after the run (source sets `config.CachePath = m_root_directory / "cache"`).

### 4.2 What the log proves

- First log line 01:28:36.431; retry scan messages start 01:28:36.459 and continue until **01:28:52.846**, when `FName::FName address: 0x7ff782df17c4 <- Lua Script` is logged. Duration ≈ **16.39 s**.
- Failure text: `AOB scans could not be completed because of the following reasons: Lua script 'FName_Constructor.lua' did not return a valid address for FName::FName.`
- Each failed attempt logs that error **three times**. That matches the code semantics: the single Lua override produces **two pattern matches**; each match's `OnMatchFound` callback fails validation and appends an error, then the scan-complete callback appends a third error because `FName::ConstructorInternal` is still unset. Log totals: 272 failure reports / 816 individual error lines.
- UE4SS source (`UE4SS/src/Signatures.cpp`, c0a8d4c) shows the FName override callback does **not** accept the returned address directly:
  - it calls `Unreal::FName name = Unreal::FName(STR("bCanBeDamaged"), Unreal::FNAME_Find, address);`
  - only if `name == STR("bCanBeDamaged")` does it log success and assign the constructor address.
- Therefore the observed failure is **validation rejection**, not a missing pattern match; and both matches resolve to the same address, so it is not an ambiguous-target problem either.

### 4.3 Static verification against the pinned executable

- Pattern matches across all PE sections: exactly **two** hits, both in `.text`:
  - RVA `0x457961B` → `call rel32` target `0xB517C4`
  - RVA `0x4579763` → `call rel32` target `0xB517C4`
- Target `0xB517C4` is a **`.pdata` function entry** with range `0xB517C4–0xB519E4` (544 bytes). Runtime success address `0x7ff782df17c4` minus module base `0x7ff7822a0000` = RVA `0xB517C4`. **The signature already resolves to the correct function entry.**
- Disassembly of `0xB517C4` matches `FName::FName(const WCHAR*, EFindName)`: `rcx` = `FName* this`, `rdx` = wide string pointer, `r8d` = `EFindName`; it scans the UTF-16 string, parses trailing-number suffixes, and calls internal helper `0xB52360` with `this`, an `FString` view, find type and parsed number. It has **22,959 direct call sites across 9,475 caller functions**, consistent with a ubiquitous FName constructor.
- Why it fails early: validation constructs an FName using the candidate constructor and compares it to the literal `"bCanBeDamaged"`. During early engine initialization (before the game's FName/GName pool state is usable) this comparison fails even though the function address is correct; once engine initialization has progressed (~16 s of retries), the same address validates and is logged. This is a timing/readiness validation issue, not a wrong signature.
- A unique function-entry-anchored alternative was derived and verified **offline only** (fingerprint-gated by the pinned exe SHA256 and PE fields):
  `48 89 5C 24 10 48 89 6C 24 18 56 57 41 56 B8 40 04 00 00 E8 ?? ?? ?? ?? 48 2B E0 48 8B 05 ?? ?? ?? ?? 48 33 C4 48 89 84 24 30 04 00 00 45 33 F6`
  It matches exactly once in the whole image, at `.text` RVA `0xB517C4`, which is the `.pdata` function entry. **It was not installed** because:
  1. the existing signature is already correct and resolves to the same address;
  2. the retry cost is driven by the C++ validation waiting for engine name-system readiness, which an entry-anchored pattern does not remove;
  3. changing the installed file provides no verified startup saving and adds risk.
  If ever needed for a future exe/UE4SS update, this pattern can be applied reversibly with an explicit fingerprint check and rollback; do not skip validation or cache failed resolutions.
- Retry-loop behavior (confirmed from installed UE4SS.dll):
  - Loop function near RVA `0x6F0210` logs `Lua Scan attempt {}` (wide string at file offset `0x11B5B80`), calls the Lua scan override, then retries while any required signature failed and elapsed time is below `config.SecondsToScanBeforeGivingUp` (`[config+0x308]`, default 30 s, installed 30 s). It exits as soon as validation succeeds.
  - It re-runs all active Lua signature overrides on each attempt (FText/GNatives/GUObjectArray are re-logged on every retry even though they had already succeeded), which explains the high CPU in the signature-scanner worker while FName validation is refused.
  - Cache: `UE4SSProgram.cpp` sets `config.CachePath = root/"cache"`, `bEnableCache = UseCache`, `bInvalidateCacheIfSelfChanged = InvalidateCacheIfDLLDiffers`; the cache is for successful signature scans. No cache directory/file exists in the installed tree after the run, and cache cannot bypass the FName validation callback / failed-resolution retry loop. **No new cache system is recommended.**

### 4.4 C3 conclusion

- Correct FName constructor: RVA **`0xB517C4`** (range `0xB517C4–0xB519E4`), wide-string `FName::FName(const WCHAR*, EFindName)`.
- Existing pattern: correct target, two call-site matches, unique resolved address.
- Failure classification: **validation rejection due to engine name-system readiness**, not missing match or ambiguous target.
- No override replacement was applied; no failed resolution was cached; no signature was skipped. Optional verified entry-anchored pattern documented above for future fingerprint-gated use only.

---

## 5. Local validation commands

```powershell
# Analyzer and collector unit/regression tests (no game launch)
python tests/startup/test_startup.py -v
python tests/startup/test_lifetime_accounting.py -v
python tests/startup/test_capture_modes.py -v

# Offline re-analysis of the existing capture (no relaunch, no re-extract)
.\STARTUP_ANALYZE.ps1 -RunDir .\captures\startup\20261230-012826-624692

# Collector dry-run / component selection sanity (no game launch)
.\STARTUP_CAPTURE.ps1 -CaptureMode etw_only -DryRun -NoElevate
.\STARTUP_CAPTURE.ps1 -DryRun -NoElevate

# Controlled comparison when relaunch is authorized
.\STARTUP_CAPTURE.ps1 -CaptureMode etw_only -TimeoutSeconds 180
.\STARTUP_CAPTURE.ps1 -CaptureMode full -TimeoutSeconds 180
```

(Use the actual run directory name for `-RunDir`; the existing capture is
`captures\startup\20261230-012826-624692`.)

---

## 6. Verified vs hypotheses summary

**Verified**
- Collector audit: no suspension/debug/context APIs, no 5 s periodic worker; observer/sampler remained active during the four suspensions.
- The four suspensions are per-thread (TID 32988 only), real (zero CPU samples inside), and not explained by profiler code.
- UE4SS FName_Constructor failure is validation rejection; pattern resolves uniquely (via two call sites) to function entry `0xB517C4`; retry loop reruns Lua scans until validation passes or `SecondsToScanBeforeGivingUp`.
- Analyzer now caps thread lifetimes at ThreadStop, handles TID reuse, reports stack coverage 96.64% (sample) / 76.66% (CSwitch), separates 3964 IP-only fallback samples, reconciles direct waits with phase accounting (0 ms delta), and ranks main-thread waits independently.
- Existing capture TID 32972 is now reported as ~1.674 s running within a ~1.676 s lifetime (original ~52.75 s was an accounting artifact).

**Hypotheses / unresolved**
- Identity of the external agent that suspended TID 32988 in the existing capture: unresolved; Bitdefender `bdhkm64.dll` (SHA256 `A4453EC769C4A52192F0E762EEEC7CC1252C87DED735BC936D0C91ED312F7549`, BitDefender Hooking DLL 1.13.238.0) is loaded in the process but causation is **not** established.
- Whether GDI `CAPTUREBLT` screen capture interacts with the suspender/DWM: untested until the `etw_only` comparison is run.
- Exact wall-clock saving from correcting FName validation dependency: not quantified live; log window is ~16.4 s of repeated whole-signature scans on UE4SS worker threads while waiting for validation readiness.
- No speculative game startup patches were made.

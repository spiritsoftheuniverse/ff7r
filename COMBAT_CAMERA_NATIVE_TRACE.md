## Unified-capture evidence: paired switch-speed trial

Audit of native_20261229-183353_058478_001.jsonl (upload, not committed):
566 entries, all return RVA 0xD51048, candidate = state-0x218 = R14,
all candidate vtable RVA 0x5B4B690, all duration 0.75. All 17 init
pairs have pre flag 0 and post flag 1 with matching invocation/state/thread;
post-init occurs 16.587–67.598 ms after a sampled D-pad edge.
The pair is the camera trajectory initializer, not the earlier interpolation
constructor. The first interpolator tick has already occurred at this point,
so the expected duration is approximately 187.5 ms at 4× (not an exact
wall-clock guarantee). The patch changes remaining proportionally, rather
than resetting progress; the first tick runs at original speed.
The observed vtable identity replaces the previously failing guessed
alpha-getter-slot requirement for this specific caller.

See README for the F8-only trial and restore status. No external controller.
Run `py -3 tools\audit_switch_capture.py <original-native-jsonl>` to
reproduce original evidence; run `g++ -std=c++11 tests/test_switch_speed.cpp -o test_switch_speed`
and the executable for portable math tests. Native post-init readback
and F10 restoration must still be validated in game. Timing remains
in-memory until restored; a failed restore requires game restart.

# Unified F8 recording (current default)

Deploy once with `DEPLOY.ps1` while the game is closed. In battle press F8, play normally (switch, rotate, move), then F10. F9 is optional. No external runtime commands or experimental override. F8 again stops without exporting the Lua buffer; F10 exports it. Native export runs in a worker after restoration. Default 60 seconds, 16 ms Lua polling, 65,536 native events, 8,192 XInput changes. No guessed module identity gates recording. The 24 sites are the existing phase A, phase B and input-dispatch anchors; raw candidate bytes at state minus 0x218 are explicitly unverified. Capture includes QPC clock, pawn, camera transforms/FOV, input button changes when XInput is available, native counters/registers/transition snapshots. XInput is polled and may miss short presses or non-XInput controllers. Lua samples can miss clock snapshots or scheduler deadlines. Hooks modify code in process memory only; native inline-patch concurrency and Lua DLL loading still require Windows/game validation.

Files: `capture_<id>.jsonl`, `native_<id>.jsonl`, `clock_<id>.bin`. Send the two JSONL files with matching IDs plus the game UE4SS log if native status is not recording/exported. Analyze offline:

```powershell
py -3 .\tools\analyze_unified.py (Get-ChildItem .\captures\capture_*.jsonl | Sort-Object LastWriteTime -Descending | Select-Object -First 1).FullName
```

Existing experimental tooling remains for historical reproducibility only; it is not used by the unified workflow.

---

# Native combat camera execution trace (Phase A + Phase B)

## Executable fingerprint

- Path: `F:\SteamLibrary\steamapps\common\FINAL FANTASY VII REBIRTH\End\Binaries\Win64\ff7rebirth_.exe`
- SHA-256: `752807180c4ed919667ff0ec163046410187e873888dd75248e78aaa72e363dc`
- PE timestamp `0x6a16ced2`, image size `0x99d9000`, preferred base `0x140000000`.
- All addresses below are ASLR-relative RVAs. Disk and live signatures are
  validated before every attachment; every patched byte is restored on stop and
  verified.

No gameplay parameter was changed. No asset was repackaged. No executable was
permanently modified. UnrealProbe v13 functionality is preserved.

## Phase A results (live capture)

Three captures with the Phase A 12-probe profile, zero dropped events:

| Probe | Baseline | Switching | Movement |
| --- | ---: | ---: | ---: |
| `default_leader_change_entry` (`0xD4AD88`) | 6 | 21 | 2 |
| All other 11 Phase A probes | 0 | 0 | 0 |

- Total: 29 executions of `0xD4AD88`; every one was called from callsite
  **`0x1384F42`**, return address **`0x1384F47`** (enclosing `.pdata` function
  `0x1384A40..0x1384F4C`).
- Shared `RCX/RBX = 0x7FEDE0ED0B38`, thread `68968`, PID `94396`.
- The CameraLeapTime scale function (`0x10D2E20`), interpolation function
  (`0x10D11AC`), the `0xD4A7F0` update path and the other Phase A probes did
  not execute in these windows. They are deprioritized for combat switching.
- Baseline and movement also contain `0xD4AD88` executions; a hit is not by
  itself proof of a player-initiated switch. Use pawn-change markers and the
  invocation/state correlation in Phase B.

## Phase B: confirmed caller and consumer chain

### Enclosing function `0x1384A40..0x1384F4C` (verified `.pdata` bounds)

Arguments at entry (Windows x64):

- `RCX` = transition-state structure pointer; saved to `RBX` at `0x1384A7A`
  and preserved as the structure base through the function (`rbx+offset`).
- `RDX` = pointer to a 16-byte vector (used as `r15`; `[rdx]`, `[rdx+4]`,
  `[rdx+8]`).
- `R8` = pointer to a 16-byte vector (used as `r14`; copied with `vmovups`).
- `R9` = pointer to a 16-byte vector (copied to `[rsp+0x50]` in the
  initialization branch).
- Stack arguments: `[entry_rsp+0x28]` and `[entry_rsp+0x30]` are pointers to
  12-byte vectors (`rbp+0x60`/`rbp+0x68`); `[entry_rsp+0x38]` is a float
  (`rbp+0x70`, loaded into `xmm7` at `0x1384A8F`).
- The structure is caller-provided (not allocated inside this function);
  caller sites include `0xD49ECE`, `0xD51043` and `0x15097D2`.

Transition flag and initialization path:

- `0x1384A65` (`80b99000000000`): `cmp byte ptr [rcx+0x90],0`.
- When `[state+0x90] == 0`, control goes to `0x1384EDD..0x1384F47` which
  builds three 16-byte/four-word copies of the input vectors and calls
  `0xD4AD88` at `0x1384F42` (`e8415e9cff`, target `0xD4AD88`).
- After return at `0x1384F47` (`e996fbffff`, `jmp 0x1384AE2`), execution
  continues at `0x1384AE2`, which consumes the calculated fields:
  - `0x1384B2D` (`c5fa10b394000000`): `vmovss xmm6,[rbx+0x94]`
  - `0x1384B3A` (`c5fa1083a0000000`): `vmovss xmm0,[rbx+0xA0]`

### Transition structure offsets (Phase B snapshot range +0x90..+0xAF)

| Offset | Width/type | Meaning in disassembly |
| --- | --- | --- |
| `+0x90` | byte | transition flag read at `0x1384A65` |
| `+0x94` | float32 | calculated parameter; loaded into `xmm6` at `0x1384B2D` |
| `+0x98` | float32 | cap used by `0xD4AD88` (`min(dist*+0x9C, +0x98)`) |
| `+0x9C` | float32 | distance multiplier for `+0x94` |
| `+0xA0` | float32 | calculated parameter; loaded at `0x1384B3A`, saved to `[rbp+0x70]` at `0x1384B42` |
| `+0xA4` | float32 | floor used by `0xD4AD88` (`max(dist*+0xA8, +0xA4)` when >0) |
| `+0xA8` | float32 | distance multiplier for `+0xA0` |
| `+0xAC` | byte | read at `0x1384CBC` (`cmp byte ptr [rbx+0xac],0`) |
| `+0xAD` | byte | read at `0x1384D31` (`cmp byte ptr [rbx+0xad],0`) |
| `+0xAE` | byte | gate read in `0xD4AD88` (`cmp byte ptr [rsi+0xae],0`) |

### Arithmetic consuming `xmm6` (+0x94) and `[rbp+0x70]` (+0xA0)

- `0x1384B05..0x1384B16`: compute `2π * xmm7 - π/2` (constants at
  `0x145F098A8`=6.2831855, `0x145F098AC`=1.5707964) and call `sinf` via import
  thunk `0x215DDCA`; then `0x1384B25/0x1384B35` compute
  `xmm15 = 0.5 * sinf(2π*xmm7 - π/2) + 0.5` (component `0x145F09810` = 0.5).
  This is a smooth sinusoidal weight, not a duration field.
- `0x1384C9D` (`c4e201b9d6`): `vfmadd231ss xmm2,xmm15,xmm6` ->
  `xmm2 = xmm2 + xmm15 * [state+0x94]`; result stored to `[rsp+0x38]`
  (`0x1384CA2`, `c5fa11542438`) and the 16-byte camera position vector at
  `[rsp+0x30]` is copied to `[rbx+0x30]` (`0x1384CAE`).
- `0x1384E3B` (`c4e201b94570`): `vfmadd231ss xmm0,xmm15,[rbp+0x70]` ->
  `xmm0 = xmm0 + xmm15 * [state+0xA0]`; result stored to `[rbx+0x84]`
  (`0x1384E41`, `c5fa118384000000`); the other components go to `[rbx+0x88]`
  and `[rbx+0x8C]` at `0x1384E49/0x1384E53`.

**Conclusion:** `+0x94` and `+0xA0` are **additive distance/offset components**
scaled by the sinusoidal interpolation weight. They are not interpolation
durations, divisors, or rates. They are derived from distance by `0xD4AD88`:
`+0x94 = min(distance * +0x9C, +0x98)` and
`+0xA0 = max(distance * +0xA8, +0xA4)` (normal branch).

## Phase B native tracer profile

`native_trace.py --profile phase_b` installs only the 8 confirmed caller/consumer
sites, not the 11 inactive Phase A sites. `phase_b_input` (documented below)
extends this with the SetPartyLeaderType trigger chain and pre-trigger ring:

| Probe | Kind | RVA | Stolen bytes | Flags/role |
| --- | --- | ---: | --- | --- |
| `transition_func_entry` | func | `0x1384A40` | `488bc448895808` (7) | starts per-thread invocation; snapshot `+0x90..+0xAF`; args RDX/R8/R9 |
| `transition_flag_read` | func | `0x1384A65` | `80b99000000000` (7) | snapshot `+0x90..+0xAF` |
| `transition_param_94_read` | func | `0x1384B2D` | `c5fa10b394000000` (8) | snapshot |
| `transition_param_a0_read` | func | `0x1384B3A` | `c5fa1083a0000000` (8) | snapshot |
| `transition_fma_z_result` | func | `0x1384CA2` | `c5fa11542438` (6) | after `vfmadd231ss xmm2,xmm15,xmm6` |
| `transition_fma_vec_result` | func | `0x1384E41` | `c5fa118384000000` (8) | after `vfmadd231ss xmm0,xmm15,[rbp+0x70]` |
| `transition_pre_init` | call | `0x1384F42` | `e8415e9cff` (5) | saves RCX; before snapshot; arg vectors RDX/R8/R9 |
| `transition_post_init` | jmp | `0x1384F47` | `e996fbffff` (5) | after return; uses saved struct pointer, never assumes RCX survived |

Snapshot details:

- Bounded 32-byte snapshot at `state_ptr + 0x90` before/after the call and at
  each parameter/consumer probe. Pointer validity is checked with
  `VirtualQuery` over the whole range before copying; invalid/unmapped ranges
  produce no snapshot and never crash the target.
- Per-thread invocation id is created at `transition_func_entry` (`0x1384A40`)
  and reused for all probes in that invocation. `transition_pre_init` stores
  the structure pointer from RCX; `transition_post_init` loads that saved
  pointer instead of current RCX.
- RDX/R8/R9 argument vectors are captured as bounded 16-byte reads at the
  function entry and pre-init callsite. The static bounds come from
  `vmovups xmm0,[rdx/r8/r9]` in the function/disassembly.
- `kind=jmp` support was added for `0x1384F47` so the original relative jump is
  relocated to an absolute continuation instead of being copied verbatim.
- Shared high-resolution clock: while active, the DLL updates a 64-byte
  seqlock file `native_clock_shared.bin` (QPC, UTC FILETIME, QPC frequency, PID)
  at ~1 ms cadence. UnrealProbe `probe/clock.lua` reads it when emitting
  `recording_start`, pawn-change and manual markers and stores `native_clock`
  in the capture. Analysis matches marker QPC directly to native event QPC;
  coarse `unix_s` is only a fallback when no shared clock was present.

## Python controller fixes

- `print_json` now uses `default=str`, fixing WindowsPath JSON serialization
  (regression test covers nested `Path` values).
- Removed `ctypes.WinError` from the `except` tuple; `ctypes.WinError` is a
  factory returning an `OSError`, not an exception class. Regression test raises
  `ctypes.WinError(5)` and verifies `main()` returns 1 instead of crashing.

## Local verification (passed)

- `native_tracer/build.ps1`: builds `UnrealProbeNativeTracer.dll`.
- `tools/test_native_tracer.ps1`: 13 unit tests + 1 native integration test.
- Integration test (mock x64 target, `/Od`):
  - validates function, call and jmp relocation;
  - verifies per-thread invocation pre/post pairing and saved struct pointer;
  - verifies valid 16-byte snapshot contents and invalid-snapshot rejection;
  - verifies shared clock file updates and seqlock parsing;
  - verifies target checksum/exit 0 (register preservation) and exact byte
    restoration of every patched site.
- Phase B camera-only/input captures were collected on the live game; current
  results and the temporal-speed experiment workflow are documented below.

## Exact local commands

Build and tests:

```powershell
cd F:\dev\ff7r
powershell -NoProfile -ExecutionPolicy Bypass -File .\native_tracer\build.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File .\tools\test_native_tracer.ps1
py -3 .\tools\native_trace.py validate --profile phase_b_input
```

Deploy the updated UnrealProbe Lua (adds shared-clock marker timestamps); close
the game first:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\DEPLOY.ps1
```

Capture (game running in a real battle, original `CameraLeapTime` 3 or 4, F7
detached; press F8 at recording start and F10 near the end):

```powershell
# Ensure CameraLeapTime is original (read-only; refuses if still 1)
$exe = "F:\SteamLibrary\steamapps\common\FINAL FANTASY VII REBIRTH\End\Binaries\Win64\ff7rebirth_.exe"
$gamePid = (Get-Process | Where-Object { $_.Path -eq $exe } | Select-Object -First 1).Id
py -3 .\tools\camera_leap_runtime.py --pid $gamePid --exe $exe

# Phase B input-driven scenarios (default Profile is phase_b_input)
powershell -NoProfile -ExecutionPolicy Bypass -File .\tools\run_native_capture.ps1 -Profile phase_b_input -Scenario baseline  -DurationSeconds 30
powershell -NoProfile -ExecutionPolicy Bypass -File .\tools\run_native_capture.ps1 -Profile phase_b_input -Scenario switching -DurationSeconds 45
powershell -NoProfile -ExecutionPolicy Bypass -File .\tools\run_native_capture.ps1 -Profile phase_b_input -Scenario movement  -DurationSeconds 30
```

The launcher's `OutDir` must match UnrealProbe's configured `capture_dir` so
both read/write `native_clock_shared.bin` in the same folder (both default to
`F:\dev\ff7r\captures`).

Analyze with the matching UnrealProbe captures:

```powershell
py -3 .\tools\analyze_native_trace.py `
  --trace baseline=.\captures\native_baseline_<pid>_<stamp>.jsonl --capture baseline=.\captures\capture_<...>.jsonl `
  --trace switching=.\captures\native_switching_<pid>_<stamp>.jsonl --capture switching=.\captures\capture_<...>.jsonl `
  --trace movement=.\captures\native_movement_<pid>_<stamp>.jsonl --capture movement=.\captures\capture_<...>.jsonl `
  --out .\captures\native_trace_phase_b_report.json
```

The report includes per-probe counts/rates, high-resolution marker windows
(`clock_source: native_clock_qpc`), `transition_pairs` (pre/post snapshot
deltas per invocation and duration in ms), and `transition_events`.

Manual start/stop if not using the launcher:

```powershell
py -3 .\tools\native_trace.py start --pid $gamePid --profile phase_b_input --out .\captures\native_phaseb_$gamePid.jsonl
# perform capture, then:
py -3 .\tools\native_trace.py stop --pid $gamePid --out .\captures\native_phaseb_$gamePid.jsonl
py -3 .\tools\native_trace.py status --pid $gamePid --exe $exe
```

## Input-driven Phase B (`phase_b_input` profile)

### Resolved `SetPartyLeaderType` implementation and argument mapping

Static resolution from the pinned executable:

- Reflected UFunction lazy getter for `SetPartyLeaderType`: `0x143CFF068`
  (returns the cached `UFunction*`; table entry `0x14610B1A8`). Not instrumented.
- Reflected UFunction exec wrapper: **`0x143D004D4`** (table entry
  `0x146703BD0` with the name pointer; re-exported in the reflection table at
  `0x146E40B60`).
  - Parses the three serialized UFunction parameters from `FFrame*` in RDX
    through helpers `0x141998680` / `0x1419986DC`.
  - After parsing, at `0x143D005AA..0x143D005C3` it calls native
    `0x140F89A30` with the verified mapping:
    - `CL` = first parameter byte = `EPlayerType InLeader`
    - `DL` = second parameter bool = `bIsInputTrigered`
    - `R8B` = third parameter bool = `bForce`
  - This was established from disassembly, not by assuming the wrapper shares
    the native calling convention (RDX is `FFrame*` at wrapper entry, not
    `bIsInputTrigered`).
- Native implementation: **`0x140F89A30`**.
  - `DIL = R8B` (`bForce`), `SIL = DL` (`bIsInputTrigered`), checks singleton
    pointer `[base+0x91E8510]` non-null, copies `DL = CL` (`InLeader`) and
    calls `0x1409AE1E8` (`CL=0`, `DL=InLeader`) to resolve the player/actor
    entry.
  - Loads `RCX = [base+0x91E8510]` (party singleton), `RDX = resolved actor`,
    `R8B = bIsInputTrigered`, `R9B = bForce`, then calls core
    `0x140F8AD68` at callsite **`0x140F89A6C`**.
- Original leader identity: `GetPartyLeaderType` native `0x14092E134` reads
  `byte [[base+0x91E8510] + 0x150]` (returns `0x10` NONE if singleton is
  null). A bounded snapshot of `party_singleton + 0x150` at
  `set_leader_core_call` therefore records the original leader before the
  core call runs.
- `EPlayerType` (EndDataBase_enums.hpp): CLOUD=0, BARRET=1, TIFA=2, AERITH=3,
  REDXIII=4, YUFFIE=5, CAITSITH=6, ZACK=7, SEPHIROTH=8, VINCENT=9, CID=10,
  Reserve_1..3=12..14, MAX/ALL=15, NONE=16.

### Input-driven probes and trigger behavior

`tools/native_probe_specs.py` profile `phase_b_input` (12 probes; the inactive
Phase A probes are not installed):

| Probe | RVA | Kind | Role |
| --- | ---: | --- | --- |
| `set_leader_ufunction_entry` | `0x3D004D4` | func | UFunction wrapper entry; starts per-thread invocation and **arms trigger** |
| `set_leader_wrapper_call_native` | `0x3D005C3` | call | wrapper calls native `0x140F89A30`; logs CL/DL/R8B argument mapping |
| `set_leader_native_entry` | `0x140F89A30` | func | native entry; alias **trigger** for direct calls |
| `set_leader_core_call` | `0x140F89A6C` | call | calls core `0x140F8AD68`; snapshots `[RCX+0x150]` (original leader) and logs requested actor in RDX |
| `transition_func_entry` | `0x1384A40` | func | camera caller entry; `SET_STRUCT_PTR` + snapshot `+0x90..+0xAF` + arg vectors; shares input invocation id |
| `transition_flag_read` | `0x1384A65` | func | `+0x90` flag read snapshot |
| `transition_param_94_read` | `0x1384B2D` | func | `+0x94` read into xmm6 snapshot |
| `transition_param_a0_read` | `0x1384B3A` | func | `+0xA0` read snapshot |
| `transition_fma_z_result` | `0x1384CA2` | func | after `xmm2 += xmm15 * xmm6` |
| `transition_fma_vec_result` | `0x1384E41` | func | after `xmm0 += xmm15 * [rbp+0x70]` |
| `transition_pre_init` | `0x1384F42` | call | before `0xD4AD88`; snapshots `+0x90..+0xAF`, saves struct ptr, arg vectors |
| `transition_post_init` | `0x1384F47` | jmp | after `0xD4AD88` returns; uses saved struct ptr, not current RCX |

Pre-trigger ring:

- `pre_trigger=128` by default for `phase_b_input`. Before any trigger hit,
  events are written into a bounded ring buffer (chronological flush later);
  the first `set_leader_ufunction_entry` or `set_leader_native_entry` hit
  marks the trigger, flushes retained pre-trigger events, then records the
  trigger and subsequent events into the main bounded buffer.
- Triggering is unconditional on call entry and does **not** test
  `bIsInputTrigered`; its semantics (manual switch vs automatic reassignment)
  are to be established from the captured boolean values.
- Footer fields: `triggered`, `trigger_qpc`, `trigger_seq`, `trigger_probe`,
  `pre_trigger_capacity`, `pre_trigger_events_kept`, `pre_trigger_dropped`.
- Analysis `leader_sequences` decodes requested leader, `bIsInputTrigered`,
  `bForce`, original leader, requested actor pointer, input dispatch time,
  core call time and camera initialization/termination deltas in ms.
- The camera before/after snapshots of `DefaultLeaderChange` remain in place.

`bIsInputTrigered` is captured but not used as a gate or trigger condition.
`phase_b_input` triggers on every wrapper/native entry, so initial captures can
establish whether it reliably distinguishes manual combat switching from
automatic leader reassignment.

## Phase B live capture results (camera-only profile)

The Phase B camera-only capture (PID 91212 baseline input run and PID 92904
camera-only run) confirmed the structure and coefficients:

- 7,328 native events, zero drops, 1,208 `0x1384A40` camera invocations,
  40 paired transition initializations, stable state pointer throughout.
- `+0x98 = 300.0f`, `+0x9C = 0.25f`, `+0xA4 = -10.0f`, `+0xA8 = -0.02f`.
- `+0x94 = min(distance * 0.25f, 300.0f)` (139.1545..300.0 range; 33/40 hit cap).
- `+0xA0 = max(distance * -0.02f, -10.0f) = -10.0f` in all 40 observed inits.
- Camera-only capture mean transition estimate: ~700 ms across 40 inits.

## Static analysis: spatial trajectory vs temporal duration

Verified by `tools/camera_transition_static.py` against the pinned executable:

- `0x1384A40` receives progress `alpha` in `xmm7` from stack argument
  `[rbp+0x70]` (same value as module `+0x40` returned by vtable+0x40 getter
  `0x195D450`: `vmovss xmm0,[rcx+0x40]; ret`).
- `alpha >= 1.0` takes the snap branch at `0x1384EBE` and the caller clears
  the transition flag (`module+0x218+0x90` and `+0x2c4`) at `0xD51048..0xD5105C`.
- `w(alpha) = 0.5 + 0.5*sin(2*pi*alpha - pi/2) = 0.5*(1 - cos(2*pi*alpha))`
  (`0x1384B05..0x1384B35`). It is zero at `alpha=0` and `alpha=1`, peaking at
  `alpha=0.5`. It is a mid-transition arc weight, not progress.
- `+0x94` contributes only `w(alpha) * [+0x94]` to camera position Z
  (`0x1384C9D..0x1384CAE`); `+0xA0` contributes only
  `w(alpha) * [+0xA0]` to the orientation/vector output (`0x1384E3B..0x1384E53`).
- Therefore `+0x94`/`+0xA0` are spatial trajectory shape offsets, not velocity,
  acceleration, duration, or rate. Scaling them would change framing/trajectory
  and is explicitly **not** done.
- Coefficients source: `0xD4AD88` copies config object fields
  `+0x10,+0x14,+0x18,+0x1c` into state `+0x98,+0x9C,+0xA4,+0xA8`. The config
  object is resolved through global `0x9180A50` / `0x141436798`.

### Actual temporal parameter

- Module interpolation object at `module+0x10`:
  - `+0x08` = `module+0x18`: **duration in seconds**
  - `+0x0c` = `module+0x1c`: normalized progress
  - `+0x14` = `module+0x24`: remaining seconds
  - `+0x18` = `module+0x28`: current value copied to `module+0x40` (alpha)
  - `+0x1c`/`+0x20` = `module+0x2c`/`module+0x30`: start/end values
  - `+0x24` byte = `module+0x34`: easing curve id
- `0xD53780` advances:
  `progress += delta * (1 - progress) / remaining; remaining -= delta`.
- `0xCA2D70` initializes `remaining = (1 - progress) * duration`.
- `0xD51A1C` calls `0xD53780`, evaluates the curve via `0x147AE38`, copies
  `module+0x28` to `module+0x40`; `0xD51BD8` compares current vs target for
  completion.
- `0xD49C28` copies the duration from the runtime module list entry
  (`[module+0x50]+0x6e0`, index `0x17`, field `+0x24`) into `module+0x18`.
- **Experiment target:** live `module+0x18` duration and matching
  `module+0x24` remaining pair, resolved dynamically from the verified native
  probe context. Smaller duration (e.g. speed 2x => duration/2) accelerates
  convergence without changing the spatial curve shape or other camera modes.

## Reversible temporal-speed experiment

- Guarded runtime tool: `tools/camera_transition_speed_runtime.py`.
- Tracer opt-in: `native_trace.py start --allow-experiment` (config
  `allow_experiment=1`). The tracer publishes live module/duration/progress
  telemetry and performs pair writes only at the existing
  `transition_func_entry` probe boundary on the game thread. No new probes,
  no external memory writes.
- Journal: each `--apply` writes a new persistent JSON journal (fsync, never
  overwritten) with process identity, module base, module/vtable, original
  duration/remaining/progress bits and trial speed. Restore reads that journal
  and verifies identity/module before the boundary write.
- Per-trial command sequence (replace `<PID>` with the running game PID):
```powershell
cd F:\dev\ff7r
$exe = 'F:\SteamLibrary\steamapps\common\FINAL FANTASY VII REBIRTH\End\Binaries\Win64\ff7rebirth_.exe'
$gamePid = (Get-Process | Where-Object { $_.Path -eq $exe }).Id
# 1) Synchronized baseline (Phase B camera-only + UnrealProbe F8/F10 capture)
powershell -NoProfile -ExecutionPolicy Bypass -File .\tools\run_native_capture.ps1 -Profile phase_b -Scenario switching -DurationSeconds 45
# 2) Trial window with opt-in experiment handshake (start this, then in a second PowerShell during RECORDING apply; then switch characters)
powershell -NoProfile -ExecutionPolicy Bypass -File .\tools\run_native_capture.ps1 -Profile phase_b -Scenario switching -DurationSeconds 45 -AllowExperiment
# Second PowerShell, during RECORDING (2x first; scaled duration = original/2):
py -3 .\tools\camera_transition_speed_runtime.py --pid $gamePid --exe $exe --apply --speed 2 --state .\captures\transition_2x_$gamePid.json
# Perform repeated equivalent character switches; then restore at the probe boundary:
py -3 .\tools\camera_transition_speed_runtime.py --pid $gamePid --exe $exe --restore --state .\captures\transition_2x_$gamePid.json
# Read-only check (also verifies live module/vtable/telemetry):
py -3 .\tools\camera_transition_speed_runtime.py --pid $gamePid --exe $exe
```
- Only escalate to 4x (or 0.5x comparison) if 2x is safe and still needs more
  convergence speed. Never leave a trial journal unrestored; stop tracer only
  after `--restore` succeeds. Do not change `CameraLeapTime`; do not repack
  assets.
- Static verification: `py -3 tools\camera_transition_static.py --exe $exe --out .\captures\transition_static.json`.
- Metrics analysis (native trace + UnrealProbe capture):
```powershell
py -3 .\tools\analyze_transition_experiment.py --trace .\captures\native_switching_<PID>_<STAMP>.jsonl --capture .\captures\capture_<STAMP>.jsonl --out .\captures\transition_metrics.json
```
  Reports per-transition `duration_estimate_ms`, alpha trajectory, and per
  pawn-change camera `settling_ms`, `overshoot_ratio`, `camera_distance` and
  sampled camera trajectory for comparing equivalent switches.
- No gameplay/cinematic/CameraLeapTime/asset changes are included. Live trial
  results must be captured on the running game; local tests validate static
  facts, config/journal/command guards, tracer build and hook restoration.

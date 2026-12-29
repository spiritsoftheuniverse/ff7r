# Native combat camera execution trace (Phase A)

## Status

Instrumentation, local build, launch automation, regression tests and the trace
analysis utility are implemented and tested locally. **No interactive gameplay
was available in this environment, so no combat execution counts are reported
here.** The capture commands below produce the raw JSONL needed to establish
whether the known `CameraLeapTime` path is accountable during combat character
switching and, if not, to proceed to the Phase B transform-writer target.

No executable, save, asset, or gameplay parameter was modified. No asset was
repackaged. UnrealProbe v13 behaviour is untouched.

## Executable fingerprint

- Path: `F:\SteamLibrary\steamapps\common\FINAL FANTASY VII REBIRTH\End\Binaries\Win64\ff7rebirth_.exe`
- SHA-256: `752807180c4ed919667ff0ec163046410187e873888dd75248e78aaa72e363dc`
- PE timestamp `0x6a16ced2`, image size `0x99d9000`, preferred base `0x140000000`.
- All probe addresses are ASLR-relative RVAs from this image base.

## Instrumented probes (validated instruction boundaries)

Validation is performed on disk and again on the live loaded image before any
patch. Every site is checked against .pdata function bounds, linear decoding
from the enclosing function start, and exact stolen instruction bytes.

| Probe | Kind | RVA | Stolen bytes | Enclosing .pdata function | Purpose |
| --- | --- | ---: | --- | --- | --- |
| `scale_calc` | func entry | `0x10D2E20` | `b848000000` (5) | `0x10D2E20-0x10D2ED9` | camera leap scale function |
| `scale_cfg_read_pre` | mid-function boundary | `0x10D2E7F` | `0fbe4845c5fa2ac1` (8) | `0x10D2E20-0x10D2ED9` | before signed byte load; `rax` is config pointer |
| `scale_cfg_read_post` | mid-function boundary | `0x10D2E87` | `c5fa59c14883c448` (8) | `0x10D2E20-0x10D2ED9` | after byte load: `rcx` = signed byte value, `xmm0`=float(byte), `xmm1`=table float, `rax`=config pointer |
| `interp_scale_call` | callsite | `0x10D1280` | `e89b1b0000` (5) | `0x10D11AC-0x10D140C` | calls `0x10D2E20` from interpolation function |
| `interp_rate_div` | mid-function boundary | `0x10D1285` | `c5a25ec8c572594f04` (9) | `0x10D11AC-0x10D140C` | `vdivss xmm1,xmm11,xmm0` then `vmulss`; captures returned scale in `xmm0` |
| `interp_entry` | func entry | `0x10D11AC` | `48895c2408` (5) | `0x10D11AC-0x10D140C` | candidate camera interpolation/update function |
| `leader_update_entry` | func entry | `0xD4A7F0` | `488bc448895808` (7) | `0xD4A7F0-0xD4AD85` | leader-change camera update; `0xD4A980` is mid-function |
| `leader_scale_call` | callsite | `0xD4A9FD` | `e81e843800` (5) | `0xD4A7F0-0xD4AD85` | calls `0x10D2E20` |
| `leader_interp_call` | callsite | `0xD4AA30` | `e877673800` (5) | `0xD4A7F0-0xD4AD85` | calls `0x10D11AC` |
| `default_leader_change_entry` | func entry | `0xD4AD88` | `488bc448895808` (7) | `0xD4AD88-0xD4B280` | `DefaultLeaderChange` distance-dependent parameter calculation |
| `scale_caller_312061C` | callsite | `0x312061C` | `e8ff27fbfd` (5) | `0x31205B8-0x31206D9` | additional caller of `0x10D2E20` |
| `scale_caller_3120696` | callsite | `0x3120696` | `e88527fbfd` (5) | `0x31205B8-0x31206D9` | additional caller of `0x10D2E20` |

Notes on correctness:

- `0xD4A980` is **not** a function start: .pdata places it inside the function
  starting at `0xD4A7F0`. The probe is attached to the true start `0xD4A7F0`.
- Function probes copy complete position-independent instructions into a nearby
  trampoline. Callsite probes do not copy `E8 rel32`; their continuation pushes
  the original return address and jumps to the original call target so the callee
  sees the exact stack and return address.
- `rcx` is recorded raw, never assumed to be `this`. `stack_top` is raw `[rsp]`
  at the probe site; it is labelled `stack_top`, not `caller_rva`.
- All probes log the same raw register snapshot: `rcx, rdx, r8, r9`, all general
  registers, `rflags`, `xmm0_bits`..`xmm5_bits`, `rsp`, `stack_top`, thread ID
  and a QPC timestamp.

## Static findings to test with the traces (not runtime-confirmed)

These are the previously established static results that the Phase A trace is
designed to confirm or reject:

- Verified v13 pointer chain (unchanged):
  `root = read_u64(module_base + 0x91D8580); owner = read_u64(root + 0x100);
   config = read_u64(owner + 0x28); CameraLeapTime = read_i8(config + 0x45)`.
- `0x10D2E20` returns `(float)(int8)config[+0x45] * table_float(+0x1C | default)`
  (`vmulss xmm0,xmm0,xmm1` at `0x10D2E87`). The live byte was observed as `4`
  in v12/v13 despite the serialized asset default being `3`.
- `0xD4A7F0` calls `0x10D2E20` at `0xD4A9FD` only when `byte [rbx+0x3F0] != 0`
  (guard at `0xD4A9F4`), then calls `0x10D11AC` at `0xD4AA30`.
- `0x10D11AC` calls `0x10D2E20` at `0x10D1280`, then computes
  `vdivss xmm1, xmm11, xmm0` at `0x10D1285` (`xmm11` loaded from VA
  `0x145F09708`), followed by `vmulss xmm9, xmm1, [rdi+4]` and
  `vmulss xmm8, xmm1, [rdi]`. Larger returned scale therefore means a smaller
  per-step rate in this candidate path.
- `0xD4AD88` outputs distance-dependent fields at `+0x90` (instant flag),
  `+0x94` (capped rate), `+0x98` (cap), `+0x9C` (distance multiplier),
  `+0xA0` (floored rate), `+0xA4` (floor), `+0xA8` (distance multiplier),
  `+0xAC` (cleared word), `+0xAE` (enable byte).
- Whether these paths execute during **combat character switching**, and
  whether their inputs/outputs respond to pawn changes, is exactly what the
  captured traces will decide. Continuous execution counts alone are not
  treated as proof or disproof.

## Instrumentation design

- `native_tracer/tracer_agent.cpp` + `native_tracer/tracer_entry.s`: small x64
  DLL with reversible inline hooks. Hooks are installed only by explicit
  `TracerStart`; `TracerStopAndWrite` sets an inactive flag, restores every
  original stolen byte, flushes the instruction cache, then writes the trace.
- Bounded memory buffer (default 32768 events, max 65536); every hit updates
  per-probe and per-thread counters even when the event buffer is full. Disk
  output is deferred until stop.
- High-resolution timestamps: `QueryPerformanceCounter` per event plus
  `qpc_freq`, `start_qpc`/`end_qpc` and `GetSystemTimePreciseAsFileTime`
  UTC anchors in header/footer. Analysis converts events to Unix seconds and
  correlates with UnrealProbe `unix_s` pawn-change markers.
- `tools/native_trace.py`: validates the disk SHA-256/PE identity/signatures and
  instruction boundaries, verifies the live module and bytes, injects the DLL,
  writes config, and exposes `validate`, `start`, `stop`, `status`, `unload`.
- `tools/analyze_native_trace.py`: compares counts, per-thread counts, distinct
  register/input/output values, transition counts and marker-window events
  across baseline / switching / movement traces.

## Build

Requires the local LLVM toolchain (`F:\Program Files\LLVM\bin`) and Windows SDK
already present on this machine. No network or GitHub Actions is used.

```powershell
cd F:\dev\ff7r
powershell -NoProfile -ExecutionPolicy Bypass -File .\native_tracer\build.ps1
```

Output: `native_tracer\build\UnrealProbeNativeTracer.dll` (gitignored build
artifact). Automated regression tests:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\tools\test_native_tracer.ps1
```

The unit tests validate the pinned executable/probe signatures, config/mapping
round-trip, and analysis logic. The integration test compiles a local mock x64
target process, injects the DLL, verifies events and register snapshots are
captured from function-entry and callsite hooks, stops tracing, and verifies
every patched byte was restored.

## Capture procedure (three independent scenarios)

Prerequisite: game running in a real battle with at least two controllable
party members (for the switching capture). Ensure the v13 experimental
containers are removed. **Restore `CameraLeapTime` to its original value (3 or
4) before baseline evidence.** `run_native_capture.ps1` performs a read-only
preflight with `tools/camera_leap_runtime.py` and refuses to run if the live
value is `1` or another unexpected value. If a v13 journal is still applied,
restore it first with the existing v13 command (`--restore`), not this tool.

Each command starts the native tracer, waits the countdown, records for the
given duration, stops, restores all code bytes and prints the JSONL paths.
In UnrealProbe press `F8` when recording starts and `F10` near the end; keep
`F7` (UFunction hooks) detached. Keep the game stationary in menus/loading and
do not switch scenes while recording.

### 1. Stationary combat baseline

```powershell
cd F:\dev\ff7r
powershell -NoProfile -ExecutionPolicy Bypass -File .\tools\run_native_capture.ps1 `
  -Scenario baseline -DurationSeconds 30
```

In game: stand still in battle. Do not switch characters and do not move.

### 2. Repeated combat character switching

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\tools\run_native_capture.ps1 `
  -Scenario switching -DurationSeconds 45
```

In game: switch Cloud -> Tifa -> Barret -> Cloud repeatedly with about **2
seconds of settling time between switches** (allow the camera transition to
finish before the next switch).

### 3. Ordinary controlled-character movement (no switching)

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\tools\run_native_capture.ps1 `
  -Scenario movement -DurationSeconds 30
```

In game: walk/run/strafe/dodge with the currently controlled character. Do not
switch characters.

If a manual start/stop is preferred (explicit controls), the underlying commands
are:

```powershell
$pid = (Get-Process ff7rebirth_).Id
py -3 .\tools\native_trace.py validate
py -3 .\tools\native_trace.py start --pid $pid --out .\captures\native_switching_$pid.jsonl
# perform scenario, then:
py -3 .\tools\native_trace.py stop --pid $pid
py -3 .\tools\native_trace.py status --pid $pid
```

`stop` verifies every probe's original bytes are restored. `unload` is optional
after `stop`; leaving the inert DLL mapped is harmless.

## Analysis

Match each native trace with its UnrealProbe capture:

```powershell
py -3 .\tools\analyze_native_trace.py `
  --trace baseline=.\captures\native_baseline_<pid>_<stamp>.jsonl --capture baseline=.\captures\capture_<...>.jsonl `
  --trace switching=.\captures\native_switching_<pid>_<stamp>.jsonl --capture switching=.\captures\capture_<...>.jsonl `
  --trace movement=.\captures\native_movement_<pid>_<stamp>.jsonl --capture movement=.\captures\capture_<...>.jsonl `
  --out .\captures\native_trace_report.json
```

The report provides per-probe execution counts/rates, per-thread counts,
distinct values and change counts for `rcx/rdx/r8/r9/rax/xmm0..3/stack_top`,
events inside pawn-change marker windows, and a cross-scenario
`switch_sensitive_fields` comparison. Interpret results as follows:

- If `scale_calc` executes at a similar rate in all three and its arguments
  (`rcx` config pointer, `xmm0/xmm1` values) do not change with switching, the
  CameraLeapTime scale path is not accountable for the combat transition and
  should be deprioritized for the combat-switch modification.
- If a continuously executing function shows changed inputs/outputs only in the
  switching trace, treat that change (not raw count) as the signal.
- If `leader_update_entry` or `interp_entry` execution or their arguments track
  pawn-change markers, Phase A identifies the candidate native transition path.

## Execution counts from this environment

None. No interactive combat session was run and no counts are fabricated. The
capture commands above are required to fill the execution-count table and to
confirm or reject the static call-chain hypothesis.

## Next implementation target (Phase B, pending Phase A traces)

If the CameraLeapTime path is not accountable, the next target is the actual
combat camera transform producer:

1. Resolve live `EndPlayerCameraManager -> MainCameraActor -> RootComponent`
   using runtime reflection/verified offsets, not serialized export offsets.
2. Resolve the live `RelativeLocation`/transform storage address.
3. Trace writes to that storage during switching and classify writer return
   addresses (final copy, collision correction, shake, follow, leader-change
   interpolation, POV update).
4. Walk back from the confirmed writer to the intermediate-position calculator
   and extend the probe configuration for that function/callsite. The tracer
   itself already accepts arbitrary verified probe specs; only the new probe
   table and validation signatures need to be added once the target is known.

This is intentionally not guessed here; Phase A evidence decides whether it is
needed.

"""Shared schemas, clock helpers and run-directory constants for RebirthStartupProbe.

Design rule: observations are never promoted to milestones.  Every timestamped
record carries where it came from, how it was produced and how confident we are.
"""
from __future__ import annotations

import ctypes
import datetime as _dt
import json
import os
import tempfile
import time
from pathlib import Path

SCHEMA_VERSION = 1
PROBE_VERSION = "startup-probe-1"
OWNER_MARKER = "spiritsoftheuniverse/ff7r:RebirthStartupProbe:v1"
WPR_PROFILE_NAME = "RebirthStartup"

# ---------------------------------------------------------------------------
# Run directory layout
# ---------------------------------------------------------------------------
RUN_FILES = {
    "manifest": "manifest.json",
    "etl": "startup.etl",
    "milestones": "milestones.jsonl",
    "native_hotspots": "native_hotspots.json",
    "thread_waits": "thread_waits.json",
    "file_activity": "file_activity.json",
    "asset_activity": "asset_activity.json",
    "mod_startup": "mod_startup.json",
    "frame_timeline": "frame_timeline.json",
    "critical_path": "critical_path.json",
    "summary": "summary.json",
    "report": "STARTUP_REPORT.md",
    "probe_events": "probe_events.jsonl",
    "probe_status": "probe_status.json",
    "probe_samples": "probe_samples.jsonl",
    "probe_mod_inventory": "probe_mod_inventory.json",
    "process_samples": "process_samples.jsonl",
    "thread_samples": "thread_samples.jsonl",
    "window_timeline": "window_timeline.jsonl",
    "window_transitions": "window_transitions.json",
    "etw_events": "etw_events.jsonl",
    "etw_meta": "etw_meta.json",
    "launcher_log": "launcher.log",
    "ue4ss_log": "ue4ss_log.txt",
    "timestamp": "launcher_timestamps.jsonl",
    "progress": "analysis_progress.json",
    "analysis_bundle": "analysis_bundle",
}

BUNDLE_FILES = {
    "summary": "summary.json",
    "startup_timeline": "startup_timeline.json",
    "hotspot_functions": "hotspot_functions.json",
    "hotspot_stacks": "hotspot_stacks.json",
    "blocking_functions": "blocking_functions.json",
    "thread_dependencies": "thread_dependencies.json",
    "repeated_io": "repeated_io.json",
    "resident_data_candidates": "resident_data_candidates.json",
    "milestone_evidence": "milestone_evidence.json",
    "reverse_engineering_targets": "reverse_engineering_targets.json",
    "report": "STARTUP_REPORT.md",
}

# ---------------------------------------------------------------------------
# Milestone catalogue.  "semantics" describes what the logical milestone means;
# none of these are assumed to map to a native function name.
# ---------------------------------------------------------------------------
MILESTONES = [
    ("S00", "process_creation", "OS created the Rebirth process"),
    ("S01", "executable_execution", "Initial executable code began running in the process"),
    ("S02", "windows_loader_init", "Windows loader initialization completed/enabled main image"),
    ("S03", "ue_pre_initialization", "Unreal Engine pre-initialization (before UE4SS init)"),
    ("S04", "ue4ss_init_begin", "UE4SS initialization began"),
    ("S05", "ue4ss_init_complete", "UE4SS initialization completed"),
    ("S06", "game_subsystem_init", "Game-specific subsystem initialization"),
    ("S07", "asset_registry_init", "Asset registry / asset manager initialization"),
    ("S08", "initial_game_data_loading", "Initial game-data loading began"),
    ("S09", "first_gpu_present", "First GPU presentation (SwapChain::Present)"),
    ("S10", "first_meaningful_frame", "First meaningful non-black frame"),
    ("S11", "loaded_data_check_begin", "Loaded-data check / loading UI began"),
    ("S12", "loaded_data_check_complete", "Loaded-data check / loading UI completed"),
    ("S13", "main_menu_construction", "Main-menu construction began"),
    ("S14", "main_menu_visibility", "Main menu became visible"),
    ("S15", "main_menu_input_ready", "Main menu accepted input"),
]
MILESTONE_IDS = [m[0] for m in MILESTONES]
MILESTONE_NAMES = {m[0]: m[1] for m in MILESTONES}

# Confidence vocabulary used throughout derived reports.
CONFIDENCE_MEASURED = "measured"        # direct event with known clock/time
CONFIDENCE_INFERRED = "inferred"        # derived from indirect observation
CONFIDENCE_USER = "user_observed"       # external manual marker
CONFIDENCE_UNRESOLVED = "unresolved"    # no evidence (never fabricate timestamp)

# ---------------------------------------------------------------------------
# Windows clock helpers (QPC is system-wide on Windows 8+; all processes and
# ETW use the same timebase).
# ---------------------------------------------------------------------------
class _FILETIME(ctypes.Structure):
    _fields_ = [("lo", ctypes.c_uint32), ("hi", ctypes.c_uint32)]


def _win_dll(name: str, fallback: str | None = None):
    try:
        return ctypes.WinDLL(name, use_last_error=True)
    except OSError:
        if fallback:
            return ctypes.WinDLL(fallback, use_last_error=True)
        raise


_k32 = _win_dll("kernel32.dll")
_k32.QueryPerformanceCounter.argtypes = [ctypes.POINTER(ctypes.c_int64)]
_k32.QueryPerformanceCounter.restype = ctypes.c_int
_k32.QueryPerformanceFrequency.argtypes = [ctypes.POINTER(ctypes.c_int64)]
_k32.QueryPerformanceFrequency.restype = ctypes.c_int
_freq = ctypes.c_int64(0)
_k32.QueryPerformanceFrequency(ctypes.byref(_freq))
QPC_FREQ = int(_freq.value)

_try_precise = getattr(_k32, "GetSystemTimePreciseAsFileTime", None)
if _try_precise is not None:
    _try_precise.argtypes = [ctypes.POINTER(_FILETIME)]
    _try_precise.restype = None

_FILETIME_EPOCH_DELTA_100NS = 116444736000000000


def qpc_now() -> int:
    v = ctypes.c_int64(0)
    _k32.QueryPerformanceCounter(ctypes.byref(v))
    return int(v.value)


def utc_now_ns() -> int:
    """UTC nanoseconds since 1970-01-01 using the precise Windows API."""
    ft = _FILETIME()
    if _try_precise is not None:
        _try_precise(ctypes.byref(ft))
    else:
        _k32.GetSystemTimeAsFileTime(ctypes.byref(ft))
    ticks = (int(ft.hi) << 32) | int(ft.lo)
    return int((ticks - _FILETIME_EPOCH_DELTA_100NS) * 100)


class QpcToUtc:
    """Affine map between QPC ticks and UTC nanoseconds.

    Windows QPC is synchronized machine-wide.  We calibrate the offset using
    several (qpc, utc) pairs taken back-to-back to smooth scheduling noise.
    ETW timestamps are UTC-based; QPC ticks can always be converted back.
    """

    def __init__(self, samples: int = 9):
        self.qpc_freq = QPC_FREQ
        diffs = []
        # Each pair: read qpc immediately before and after the precise UTC call.
        for _ in range(max(1, samples)):
            q1 = qpc_now()
            u = utc_now_ns()
            q2 = qpc_now()
            qm = (q1 + q2) // 2
            # utc = offset + qpc * 1e9 / freq
            diffs.append(u - (qm * 1_000_000_000) // self.qpc_freq)
        diffs.sort()
        self.offset_ns = diffs[len(diffs) // 2]

    def to_utc_ns(self, qpc_ticks: int) -> int:
        return int(self.offset_ns + (int(qpc_ticks) * 1_000_000_000) // self.qpc_freq)

    def from_utc_ns(self, utc_ns: int) -> int:
        return int(((int(utc_ns) - self.offset_ns) * self.qpc_freq) // 1_000_000_000)


def utc_ns_to_iso(utc_ns: int | None) -> str | None:
    if utc_ns is None:
        return None
    return _dt.datetime.fromtimestamp(utc_ns / 1e9, tz=_dt.timezone.utc).isoformat(timespec="microseconds")


def utc_ns_to_local_iso(utc_ns: int | None) -> str | None:
    if utc_ns is None:
        return None
    return _dt.datetime.fromtimestamp(utc_ns / 1e9).astimezone().isoformat(timespec="microseconds")


def now_event(clock: QpcToUtc) -> dict:
    """Timestamp record with both QPC and UTC."""
    q = qpc_now()
    return {"qpc": q, "qpc_freq": QPC_FREQ, "utc_ns": clock.to_utc_ns(q), "utc": utc_ns_to_iso(clock.to_utc_ns(q))}


# ---------------------------------------------------------------------------
# File helpers
# ---------------------------------------------------------------------------
def atomic_write_json(path: str | os.PathLike, obj) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
            json.dump(obj, f, indent=2, ensure_ascii=False)
            f.write("\n")
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            try:
                os.unlink(tmp)
            except OSError:
                pass


def read_json(path: str | os.PathLike, default=None):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def append_jsonl(path: str | os.PathLike, obj) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(obj, ensure_ascii=False, separators=(",", ":")) + "\n")


def read_jsonl(path: str | os.PathLike, limit: int | None = None):
    out = []
    try:
        with open(path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    out.append(json.loads(line))
                except ValueError:
                    continue
                if limit and len(out) >= limit:
                    break
    except OSError:
        pass
    return out


def new_run_id() -> str:
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y%m%d-%H%M%S") + "-" + os.urandom(3).hex()


# ---------------------------------------------------------------------------
# Run manifest skeleton
# ---------------------------------------------------------------------------
def empty_manifest(run_id: str) -> dict:
    return {
        "schema_version": SCHEMA_VERSION,
        "probe_version": PROBE_VERSION,
        "run_id": run_id,
        "created_utc": _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds"),
        "status": "created",
        "scenario": {
            "requested": {"mod_configuration": None, "cache_condition": None, "probe_configuration": None},
            "actual": {},
            "note": "scenario labels are never trusted over recorded installation state",
        },
        "launch": {},
        "executable": {},
        "process": {},
        "environment": {},
        "installed_configuration": {},
        "capture": {},
        "evidence": {},
        "unresolved": [],
        "limitations": [],
        "files": {},
        "analysis": {},
    }


def timeit_ms(fn, *args, **kwargs):
    t0 = time.perf_counter()
    value = fn(*args, **kwargs)
    return value, (time.perf_counter() - t0) * 1000.0

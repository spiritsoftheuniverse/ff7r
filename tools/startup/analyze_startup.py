"""Offline analyzer for RebirthStartupProbe runs.

Inputs are the files in captures/startup/<run_id>/ (manifest, JSONL observers,
probe output, optional ETL and extracted ETW events).  Outputs the per-run
reports, the compact analysis_bundle/ evidence bundle, and startup milestones.

Usage:  py -3 -m tools.startup.analyze_startup --run <run_dir> [--disassemble N]
"""
from __future__ import annotations

import argparse
import bisect
import json
import os
import re
import struct
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

from .schema import (BUNDLE_FILES, CONFIDENCE_INFERRED, CONFIDENCE_MEASURED, CONFIDENCE_UNRESOLVED,
                     CONFIDENCE_USER, MILESTONE_NAMES, RUN_FILES, QPC_FREQ, read_json, read_jsonl, utc_ns_to_iso)
from . import etw_analysis
from .etw_analysis import ModuleRegistry, analyze_files, analyze_gpu, analyze_samples, analyze_threads
from .etw_stream import EtwDataset, ingest_jsonl
from .progress import Progress

FILE_UTC = 116444736000000000  # FILETIME epoch difference in 100 ns


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------
def ns_to_ms(ns):
    return None if ns is None else ns / 1e6


def fmt_s(ms):
    if ms is None:
        return "unresolved"
    if abs(ms) >= 1000:
        return f"{ms / 1000.0:.2f} s"
    return f"{ms:.1f} ms"


def iso(ns):
    return utc_ns_to_iso(int(ns)) if ns is not None else None


def probe_event_utc_ns(ev: dict) -> tuple[int | None, str]:
    """Extract UTC ns from a probe event clock block. Returns (utc_ns, basis)."""
    c = ev.get("clock") or {}
    src = c.get("src")
    if src == "clock" and ("utc_ft" in c or "qpc" in c):
        utc_ft = c.get("utc_ft")
        try:
            if utc_ft is not None:
                return int((float(utc_ft) - FILE_UTC) * 100), "probe_shared_clock_qpc_utc"
        except (TypeError, ValueError):
            pass
    if "unix_s" in c:
        try:
            ms = c.get("lua_clock_s")
            return int(float(c["unix_s"]) * 1e9), "probe_fallback_os_time_seconds_resolution"
        except (TypeError, ValueError):
            pass
    return None, "probe_no_clock"


def parse_ue4ss_log_text(text: str, tz, assume_utc: bool = False) -> dict:
    """Parse UE4SS log lines.

    UE4SS log timestamps are naive (no offset).  Depending on the UE4SS build they
    may be UTC or local wall time, so the analyzer parses both interpretations and
    picks the one consistent with the capture window (see analyze_ue4ss_and_probe).
    """
    pat = re.compile(r"^\[(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d+)\]\s?(.*)$")
    events = []
    for line in text.splitlines():
        m = pat.match(line)
        if not m:
            continue
        ts, msg = m.group(1), m.group(2).strip()
        try:
            naive = datetime.strptime(ts[:26], "%Y-%m-%d %H:%M:%S.%f")
        except ValueError:
            try:
                naive = datetime.strptime(ts, "%Y-%m-%d %H:%M:%S.%f")
            except ValueError:
                continue
        if ts[19:] in ("",) or ts.endswith(".0000000"):
            pass
        aware = naive.replace(tzinfo=timezone.utc) if assume_utc else naive.replace(tzinfo=tz).astimezone(timezone.utc)
        # Preserve sub-microsecond digits present in the raw timestamp (100 ns ticks).
        frac = ts.split(".")[1] if "." in ts else ""
        extra_ns = 0
        if len(frac) > 6:
            extra_ns = int(frac[6:9].ljust(3, "0")[:3])
        utc_ns = int(aware.timestamp()) * 1_000_000_000 + aware.microsecond * 1000 + extra_ns
        events.append({"utc_ns": utc_ns, "utc": aware.isoformat(), "local_raw": ts, "msg": msg})
    return {"events": events, "line_count": len(text.splitlines())}


def identify_mod_markers(events: list[dict]) -> dict:
    """Extract per-mod startup markers and UE4SS lifecycle markers from the log."""
    markers = {"first_line": None, "setting_up_mods": None, "starting_mods_first": None,
               "aob_scan_complete_last": None, "mod_starts": [], "disabled_mods": [],
               "prefix_messages": defaultdict(list)}
    lua_start_re = re.compile(r"^Starting Lua mod '([^']+)'")
    enabled_start_re = re.compile(r"^Mod '([^']+)' has enabled\.txt, starting mod\.")
    disabled_re = re.compile(r"^Mod '([^']+)' disabled in mods\.txt\.")
    prefix_re = re.compile(r"^\[([A-Za-z0-9_\.\-]+)\]")
    for ev in events:
        m = ev["msg"]
        if markers["first_line"] is None:
            markers["first_line"] = ev
        if m.startswith("Setting up mods"):
            markers["setting_up_mods"] = markers["setting_up_mods"] or ev
        if m.startswith("Starting mods"):
            markers["starting_mods_first"] = markers["starting_mods_first"] or ev
        if "AOB scans could not be completed" in m:
            markers["aob_scan_complete_last"] = ev
        for rx in (lua_start_re, enabled_start_re):
            mm = rx.match(m)
            if mm:
                markers["mod_starts"].append({"mod": mm.group(1), "utc_ns": ev["utc_ns"], "utc": ev["utc"],
                                              "line": m[:200], "kind": "lua_mod" if rx is lua_start_re else "enabled_mod"})
        mm = disabled_re.match(m)
        if mm:
            markers["disabled_mods"].append({"mod": mm.group(1), "utc_ns": ev["utc_ns"]})
        mm = prefix_re.match(m)
        if mm:
            markers["prefix_messages"][mm.group(1)].append({"utc_ns": ev["utc_ns"], "utc": ev["utc"], "msg": m[:240]})
    # Per-mod log-gap attribution (upper bound duration until the next mod start line).
    starts = markers["mod_starts"]
    per_mod = {}
    for i, st in enumerate(starts):
        # keep first start per mod
        if st["mod"] in per_mod:
            continue
        nxt = None
        for j in range(i + 1, len(starts)):
            if starts[j]["mod"] != st["mod"] or starts[j]["utc_ns"] > st["utc_ns"]:
                nxt = starts[j]
                break
        dur = (nxt["utc_ns"] - st["utc_ns"]) / 1e6 if nxt else None
        per_mod[st["mod"]] = {"mod": st["mod"], "start_utc_ns": st["utc_ns"], "start_utc": st["utc"],
                              "start_kind": st["kind"], "next_mod_start_ms": round(dur, 3) if dur is not None else None,
                              "next_start_utc_ns": nxt["utc_ns"] if nxt else None,
                              "attribution": "gap_to_next_mod_start_upper_bound",
                              "prefix_messages": markers["prefix_messages"].get(st["mod"], [])[:20]}
    # Messages with prefixes not matching a started mod (native mods may still map).
    for pref, msgs in markers["prefix_messages"].items():
        if pref not in per_mod:
            for m in per_mod.values():
                if m["mod"].lower() == pref.lower():
                    m["prefix_messages"] = msgs[:20]
                    break
    return {"markers": markers, "per_mod_from_log": per_mod}


# ---------------------------------------------------------------------------
# Window analysis
# ---------------------------------------------------------------------------
def analyze_window(timeline: list[dict], summary: dict | None, extra_manifest: dict | None) -> dict:
    frames = [r for r in timeline if r.get("cls") == "frame"]
    wins = [r for r in timeline if r.get("cls") == "window"]
    window_found = next((r for r in wins if r.get("window")), None)
    first_window_ns = window_found["utc_ns"] if window_found else None
    ok_frames = [f for f in frames if f.get("capture_ok")]
    failures = [f for f in frames if not f.get("capture_ok")]
    intervals = []
    for a, b in zip(ok_frames, ok_frames[1:]):
        dt = (b["utc_ns"] - a["utc_ns"]) / 1e6
        if dt > 0:
            intervals.append(dt)
    intervals.sort()
    median_interval = intervals[len(intervals) // 2] if intervals else None
    max_gap = intervals[-1] if intervals else None
    uncertainty = median_interval if median_interval else None

    def is_nonblack(f):
        # A dark loading screen in the live capture measured mean luma ~5.3 with
        # 88% near-black pixels; pure black frames measured 0.0 / 100%.
        return (f.get("capture_ok") and float(f.get("mean_luma") or 0) > 2.0
                and float(f.get("near_black_pct", 100)) < 98.0)

    first_nonblack = next((f for f in ok_frames if is_nonblack(f)), None)
    sustained = None
    for i in range(len(ok_frames) - 2):
        if is_nonblack(ok_frames[i]) and is_nonblack(ok_frames[i + 1]) and is_nonblack(ok_frames[i + 2]):
            sustained = ok_frames[i]
            break
    # State classification and transitions
    def cls(f):
        if not f.get("capture_ok"):
            return "capture_failed"
        mean = float(f.get("mean_luma") or 0)
        near = float(f.get("near_black_pct", 100))
        if mean <= 3.0 or near >= 99.0:
            return "black"
        if mean <= 2.0 or near >= 98.0:
            return "near_black"
        return "non_black"

    states = [cls(f) for f in ok_frames]
    transitions = []
    for i in range(1, len(ok_frames)):
        if states[i] != states[i - 1]:
            # require persistence of 2 samples (or end of capture)
            if i + 1 >= len(ok_frames) or states[i + 1] == states[i]:
                transitions.append({
                    "t_ns": ok_frames[i]["utc_ns"], "from": states[i - 1], "to": states[i],
                    "mean_luma": ok_frames[i].get("mean_luma"), "near_black_pct": ok_frames[i].get("near_black_pct"),
                    "frame_diff": ok_frames[i].get("frame_diff"), "uncertainty_ms": uncertainty,
                    "confidence": "measured_by_pixel_sampling",
                })
    big_changes = []
    for a, b in zip(ok_frames, ok_frames[1:]):
        d = float(b.get("frame_diff") or 0)
        if d >= 2.0:
            big_changes.append({"t_ns": b["utc_ns"], "frame_diff": d, "mean_luma": b.get("mean_luma"),
                                "from_luma": a.get("mean_luma"), "uncertainty_ms": uncertainty})
    # Stable non-black runs (start of each run of >= 1.5 s: nonblack and frame_diff < 0.35)
    stable_runs = []
    target_ms = 750.0
    i = 0
    while i < len(ok_frames):
        f = ok_frames[i]
        if is_nonblack(f) and float(f.get("frame_diff") or 0) < 0.35:
            j = i + 1
            while j < len(ok_frames) and is_nonblack(ok_frames[j]) and float(ok_frames[j].get("frame_diff") or 0) < 0.35:
                j += 1
            dur_ms = (ok_frames[j - 1]["utc_ns"] - ok_frames[i]["utc_ns"]) / 1e6
            if dur_ms >= target_ms:
                stable_runs.append({"start_ns": ok_frames[i]["utc_ns"], "end_ns": ok_frames[j - 1]["utc_ns"],
                                    "duration_ms": round(dur_ms, 1), "frames": j - i})
            i = j
        else:
            i += 1
    last_stable = stable_runs[-1] if stable_runs else None
    foreground_frames = sum(1 for f in ok_frames if f.get("foreground") is True)
    foreground_fraction = (foreground_frames / len(ok_frames)) if ok_frames else 0.0
    occlusion_risk = bool(ok_frames) and foreground_fraction == 0.0
    black_start = first_window_ns if first_window_ns is not None else (ok_frames[0]["utc_ns"] if ok_frames else None)
    black_end = sustained["utc_ns"] if sustained else None
    black_ms = None
    black_conf = CONFIDENCE_UNRESOLVED
    black_note = None
    if black_start is not None and black_end is not None:
        if ok_frames and is_nonblack(ok_frames[0]) and black_end == ok_frames[0]["utc_ns"]:
            black_ms = 0.0
            black_note = "first sampled frame was already non-black; black period shorter than sampling interval or absent"
        else:
            black_ms = max(0.0, (black_end - black_start) / 1e6)
        black_conf = CONFIDENCE_INFERRED if occlusion_risk else CONFIDENCE_MEASURED
        if occlusion_risk:
            black_note = (black_note or "") + ("; WARNING: game window was never recorded as foreground, so screen pixels may "
                                               "come from an overlapping window (occlusion risk)")
    elif black_start is not None:
        black_note = "no sustained non-black frame observed; black-screen duration unresolved"
    else:
        black_note = "window/frame observation unavailable"
    return {
        "available": bool(frames),
        "capture_mechanism": (summary or {}).get("capture_mechanism"),
        "observer_summary": summary or {},
        "window_created_observed_ns": first_window_ns,
        "window_created_observed_utc": iso(first_window_ns),
        "window_creation_poll_uncertainty_ms": 50.0,
        "window_info": window_found.get("window") if window_found else None,
        "window_owner_tid_candidate": (window_found.get("window") or {}).get("owner_tid") if window_found else None,
        "window_events_count": len(wins),
        "frames_total": len(frames),
        "frames_captured_ok": len(ok_frames),
        "frames_failed": len(failures),
        "foreground_frames": foreground_frames,
        "foreground_fraction": round(foreground_fraction, 4),
        "occlusion_risk": occlusion_risk,
        "capture_failures_reasons": Counter(str(f.get("error")) for f in failures).most_common(10),
        "target_interval_ms": (summary or {}).get("target_interval_ms"),
        "median_observed_interval_ms": round(median_interval, 2) if median_interval else None,
        "max_observed_gap_ms": round(max_gap, 2) if max_gap else None,
        "first_frame_ns": ok_frames[0]["utc_ns"] if ok_frames else None,
        "last_frame_ns": ok_frames[-1]["utc_ns"] if ok_frames else None,
        "first_nonblack_frame_ns": first_nonblack["utc_ns"] if first_nonblack else None,
        "first_sustained_nonblack_frame_ns": sustained["utc_ns"] if sustained else None,
        "first_sustained_nonblack_uncertainty_ms": uncertainty,
        "first_sustained_nonblack_basis": "3 consecutive 64x36 sampled frames with mean_luma>2 and near_black<98%",
        "transitions": transitions,
        "large_visual_changes": big_changes[:80],
        "stable_nonblack_runs": stable_runs,
        "last_stable_nonblack_run": last_stable,
        "stable_menu_appearance_candidate_ns": last_stable["start_ns"] if last_stable else None,
        "black_screen": {
            "start_ns": black_start, "end_ns": black_end, "observed_black_ms": black_ms,
            "confidence": black_conf, "note": black_note, "uncertainty_ms": uncertainty,
            "basis": "window_created_or_first_frame -> first_sustained_nonblack_frame (pixel sampling)",
        },
        "limitations": [
            "Frame sampling occurs at ~4 Hz; events are bounded by the sampling interval and capture gaps",
            "GDI screen capture of the window region may include an occluding window when the game is not foreground; "
            "foreground_fraction==0 sets occlusion_risk=true and downgrades pixel milestone confidence to inferred",
            "Capture is screen-region based; exclusive fullscreen or protected surfaces may return black; failures are recorded",
            "Pixel luminance cannot prove which UI or scene is visible; the observer never hooks Present",
        ],
    }


# ---------------------------------------------------------------------------
# Analyzer
# ---------------------------------------------------------------------------
class StartupAnalyzer:
    def __init__(self, run_dir: Path, disassemble: int = 0):
        self.run_dir = Path(run_dir)
        self.disassemble = disassemble
        self.manifest = read_json(self.run_dir / RUN_FILES["manifest"], {}) or {}
        self.timestamps = read_jsonl(self.run_dir / RUN_FILES["timestamp"])
        self.probe_events_raw = read_jsonl(self.run_dir / RUN_FILES["probe_events"])
        self.probe_samples = read_jsonl(self.run_dir / RUN_FILES["probe_samples"])
        self.probe_status = read_json(self.run_dir / RUN_FILES["probe_status"], {}) or {}
        self.process_samples = read_jsonl(self.run_dir / RUN_FILES["process_samples"])
        self.thread_samples = read_jsonl(self.run_dir / RUN_FILES["thread_samples"])
        self.window_timeline = read_jsonl(self.run_dir / RUN_FILES["window_timeline"])
        self.window_summary = read_json(self.run_dir / "window_observer_summary.json", {}) or {}
        self.etw_meta = read_json(self.run_dir / RUN_FILES["etw_meta"], {}) or {}
        self.etw_path = self.run_dir / RUN_FILES["etw_events"]
        self.etw_dataset: EtwDataset = EtwDataset()
        self.registry: ModuleRegistry | None = None
        self.ue4ss_text = None
        p = self.run_dir / RUN_FILES["ue4ss_log"]
        if p.exists():
            self.ue4ss_text = p.read_text(encoding="utf-8", errors="replace")
        self.pid = int((self.manifest.get("process") or {}).get("pid") or -1)
        self.exe_path = (self.manifest.get("executable") or {}).get("path")
        self.exe_verified = bool((self.manifest.get("executable") or {}).get("matches_pinned"))
        self.probe_events = []
        for ev in self.probe_events_raw:
            utc_ns, basis = probe_event_utc_ns(ev)
            e2 = dict(ev)
            e2["utc_ns"] = utc_ns
            e2["clock_basis"] = basis
            self.probe_events.append(e2)
        self.probe_events.sort(key=lambda e: (e.get("utc_ns") is None, e.get("utc_ns") or 0, e.get("seq") or 0))
        self.phase_list: list[tuple[str, int, int]] = []
        self.anchor_ns: int | None = None
        self.stop_ns: int | None = None
        self.start_ns: int | None = None
        self.notes: list[str] = []
        self.unresolved: list[str] = []

    # -- ETW streaming ingestion / module registry ------------------------
    def load_etw(self, progress: Progress | None = None):
        """Stream etw_events.jsonl into compact columnar structures (one pass)."""
        if not self.etw_path.exists():
            self.etw_dataset = EtwDataset()
            return self.etw_dataset
        if progress is not None:
            try:
                total_bytes = self.etw_path.stat().st_size
            except OSError:
                total_bytes = None
            progress.begin("event_ingestion", total=total_bytes, unit="bytes")
            self.etw_dataset = ingest_jsonl(self.etw_path, self.pid, progress=progress)
            progress.end("event_ingestion", events=self.etw_dataset.total_events,
                         extra={"lines": self.etw_dataset.total_events,
                                "invalid": self.etw_dataset.invalid_lines,
                                "large_file_mb": round(self.etw_dataset.source_bytes / 1048576.0, 1)})
        else:
            self.etw_dataset = ingest_jsonl(self.etw_path, self.pid)
        return self.etw_dataset

    def get_registry(self) -> ModuleRegistry:
        if self.registry is None:
            self.registry = ModuleRegistry(
                self.etw_dataset.images, self.pid, self.exe_path, self.exe_verified,
                extra_module_dirs=[str(Path(self.exe_path).parent / "ue4ss")] if self.exe_path else None)
        return self.registry

    @property
    def has_etw_events(self) -> bool:
        return bool(self.etw_dataset and self.etw_dataset.total_events > 0)

    # -- anchors ---------------------------------------------------------
    def compute_anchors(self):
        stop_qpc = (self.manifest.get("capture") or {}).get("stop_qpc")
        # Convert stop QPC to UTC using calibration from launcher timestamps (qpc/utc pairs)
        self.stop_ns = None
        tstamps = {t.get("name"): t for t in self.timestamps}
        if isinstance(stop_qpc, int):
            cal = [(t["qpc"], t["utc_ns"]) for t in self.timestamps if "qpc" in t and "utc_ns" in t]
            if cal:
                # use last calibration pair
                q0, u0 = cal[-1]
                self.stop_ns = int(u0 + (stop_qpc - q0) * 1_000_000_000 / int((self.manifest.get("capture") or {}).get("qpc_freq") or QPC_FREQ))
                # fallback: the stop timestamp record
                ts_stop = next((t for t in self.timestamps if t.get("name") == "stop_triggered"), None)
                if ts_stop:
                    self.stop_ns = ts_stop.get("utc_ns")
        self.launch_dispatch_ns = None
        for t in self.timestamps:
            if t.get("name") == "launch_dispatch_begin":
                self.launch_dispatch_ns = t.get("utc_ns")
        self.process_creation_ns = (self.manifest.get("process") or {}).get("creation_time_utc_ns")
        self.etw_process_start = None
        if self.etw_dataset is not None:
            self.etw_process_start = self.etw_dataset.process_start_by_pid.get(self.pid)
        self.anchor_ns = self.etw_process_start or self.process_creation_ns
        self.start_ns = self.anchor_ns
        if self.stop_ns is None:
            cands = [x for x in (self.etw_dataset.first_event_ns, self.etw_dataset.last_event_ns) if x]
            cands += [e.get("utc_ns") for e in self.window_timeline if e.get("utc_ns")]
            cands += [e.get("utc_ns") for e in self.probe_events if e.get("utc_ns")]
            cands += [e.get("utc_ns") for e in self.process_samples if e.get("utc_ns")]
            if cands:
                self.stop_ns = max(cands)
        if self.anchor_ns is None:
            self.unresolved.append("S00 process creation time unavailable (no ETW process start, no GetProcessTimes creation time)")

    def rel_ms(self, ns):
        if ns is None or self.anchor_ns is None:
            return None
        return round((ns - self.anchor_ns) / 1e6, 3)

    # -- process samples / thread cpu ------------------------------------
    def analyze_process_samples(self):
        samples = sorted(self.process_samples, key=lambda s: s.get("utc_ns") or 0)
        valid = [s for s in samples if s.get("cpu_user_s") is not None]
        out = {"samples": len(samples), "valid": len(valid), "available": bool(valid),
               "first_utc_ns": valid[0]["utc_ns"] if valid else None,
               "last_utc_ns": valid[-1]["utc_ns"] if valid else None}
        if not valid:
            out["note"] = "no valid process counter samples"
            self.proc_analysis = out
            return
        first, last = valid[0], valid[-1]
        out["process_cpu_total_s"] = round((last.get("cpu_user_s", 0) + last.get("cpu_kernel_s", 0)), 3)
        out["process_cpu_at_first_s"] = round((first.get("cpu_user_s", 0) + first.get("cpu_kernel_s", 0)), 3)
        out["cpu_delta_observed_s"] = round(out["process_cpu_total_s"] - out["process_cpu_at_first_s"], 3)
        out["peak_working_set_mb"] = round(max((s.get("working_set_bytes") or 0) for s in valid) / 1048576, 1)
        out["peak_private_mb"] = round(max((s.get("private_bytes") or 0) for s in valid) / 1048576, 1)
        out["io_read_bytes_delta"] = int(last.get("io_read_bytes", 0) - first.get("io_read_bytes", 0))
        out["io_read_ops_delta"] = int(last.get("io_read_ops", 0) - first.get("io_read_ops", 0))
        out["io_write_bytes_delta"] = int(last.get("io_write_bytes", 0) - first.get("io_write_bytes", 0))
        out["page_faults_delta"] = int(last.get("page_faults", 0) - first.get("page_faults", 0))
        out["sample_interval_median_ms"] = self._median_interval([s["utc_ns"] for s in valid])
        # per-phase CPU
        phase_cpu = {}
        for pname, a, b in self.phase_list:
            cpu_s = 0.0
            for prev, cur in zip(valid, valid[1:]):
                t0, t1 = prev["utc_ns"], cur["utc_ns"]
                lo, hi = max(t0, a), min(t1, b)
                if hi <= lo or t1 <= t0:
                    continue
                d = ((cur.get("cpu_user_s", 0) + cur.get("cpu_kernel_s", 0)) -
                     (prev.get("cpu_user_s", 0) + prev.get("cpu_kernel_s", 0)))
                cpu_s += max(0.0, d) * (hi - lo) / (t1 - t0)
            wall_ms = (min(b, self.stop_ns or b) - max(a, self.anchor_ns or a)) / 1e6
            if wall_ms <= 0:
                continue
            logical = int((self.manifest.get("environment") or {}).get("logical_cpus") or os.cpu_count() or 1)
            phase_cpu[pname] = {
                "start_ms": self.rel_ms(max(a, self.anchor_ns or a)),
                "end_ms": self.rel_ms(min(b, self.stop_ns or b)),
                "wall_ms": round(wall_ms, 1),
                "process_cpu_s_estimated": round(cpu_s, 3),
                "avg_cores_used": round(cpu_s / (wall_ms / 1000.0), 3),
                "avg_pct_of_logical_cpus": round(100.0 * cpu_s / (wall_ms / 1000.0) / max(1, logical), 2),
                "basis": "process CPU time deltas allocated proportionally into phase windows",
            }
        out["phases"] = phase_cpu
        # memory timeline (sparse)
        out["memory_timeline"] = [{
            "t_ms": self.rel_ms(s["utc_ns"]), "working_set_mb": round((s.get("working_set_bytes") or 0) / 1048576, 1),
            "private_mb": round((s.get("private_bytes") or 0) / 1048576, 1),
            "cpu_s": round(s.get("cpu_user_s", 0) + s.get("cpu_kernel_s", 0), 2),
            "io_read_mb": round((s.get("io_read_bytes") or 0) / 1048576, 1),
        } for s in valid[::max(1, len(valid) // 120)]]
        self.proc_analysis = out

    @staticmethod
    def _median_interval(ns_list):
        ds = sorted((b - a) / 1e6 for a, b in zip(ns_list, ns_list[1:]) if b > a)
        return round(ds[len(ds) // 2], 2) if ds else None

    def analyze_thread_cpu_samples(self, window_info):
        ts = sorted(self.thread_samples, key=lambda s: s.get("utc_ns") or 0)
        out = {"available": bool(ts), "samples": len(ts), "per_thread": [], "top_by_cpu": []}
        if not ts:
            self.thread_cpu_analysis = out
            return
        cputime = defaultdict(float)
        appears = defaultdict(list)
        prev = None
        for s in ts:
            cur = {t["tid"]: (t.get("cpu_user_s", 0) + t.get("cpu_kernel_s", 0), t.get("creation_utc_ns")) for t in s.get("threads", [])}
            for tid, (cpu, _c) in cur.items():
                appears[tid].append(s["utc_ns"])
            if prev is not None:
                for tid, (cpu, _c) in cur.items():
                    if tid in prev:
                        d = cpu - prev[tid][0]
                        if d > 0:
                            cputime[tid] += d
            prev = cur
        total_delta = sum(cputime.values())
        ranked = sorted(cputime.items(), key=lambda kv: -kv[1])
        out["thread_count_seen"] = len(appears)
        out["total_thread_cpu_delta_s"] = round(total_delta, 3)
        out["per_thread"] = [{"tid": tid, "cpu_delta_s": round(c, 3), "first_seen_ns": appears[tid][0],
                              "last_seen_ns": appears[tid][-1]} for tid, c in ranked[:80]]
        out["top_by_cpu"] = out["per_thread"][:12]
        out["sampling_interval_median_ms"] = self._median_interval([s["utc_ns"] for s in ts])
        out["basis"] = "per-thread GetThreadTimes deltas sampled at the thread sampler interval"
        self.thread_cpu_analysis = out

    # -- main thread identification --------------------------------------
    def identify_main_thread(self, window_info, etw_samples_preview=None):
        evidence = []
        candidates = Counter()
        window_tid = window_info.get("window_owner_tid_candidate")
        if window_tid:
            candidates[int(window_tid)] += 3
            evidence.append({"type": "window_owner_thread", "tid": int(window_tid),
                             "basis": "GetWindowThreadProcessId on the game's main window (GUI thread)",
                             "weight": 3})
        top_cpu = (self.thread_cpu_analysis.get("per_thread") or [])[:5]
        for i, t in enumerate(top_cpu):
            w = 3 if i == 0 else (2 if i < 3 else 1)
            candidates[int(t["tid"])] += w
            evidence.append({"type": "thread_cpu_rank", "tid": int(t["tid"]), "rank": i + 1,
                             "cpu_delta_s": t["cpu_delta_s"], "weight": w,
                             "basis": "per-thread CPU time delta from sampler"})
        if etw_samples_preview is not None:
            top = (etw_samples_preview.get("per_thread_frames_resolved") or [])[:5]
            for i, t in enumerate(top):
                w = 3 if i == 0 else (2 if i < 3 else 1)
                candidates[int(t["tid"])] += w
                evidence.append({"type": "etw_sample_rank", "tid": int(t["tid"]), "rank": i + 1,
                                 "samples_in_modules": t["samples"], "weight": w,
                                 "basis": "ETW SampledProfile stacks resolved to loaded modules"})
        if not candidates:
            self.main_thread = None
            self.main_thread_evidence = evidence
            return None
        ranked = candidates.most_common()
        main_tid, score = ranked[0]
        tied = [tid for tid, s in ranked if s == score]
        confidence = CONFIDENCE_INFERRED
        if len(tied) == 1 and window_tid == main_tid and etw_samples_preview is not None:
            confidence = "corroborated_inferred"
        self.main_thread = main_tid
        etw_top = ((etw_samples_preview or {}).get("per_thread_frames_resolved") or [None])[0]
        self.main_thread_evidence = {
            "selected_tid": main_tid, "score": score, "confidence": confidence,
            "agreement": {"window_owner_tid": window_tid,
                          "top_thread_cpu_tid": int(top_cpu[0]["tid"]) if top_cpu else None,
                          "top_etw_sample_tid": int(etw_top.get("tid")) if etw_top else None},
            "candidates": [{"tid": t, "score": s} for t, s in ranked[:10]],
            "evidence": evidence,
            "notes": ["Main/game thread is identified by corroborating evidence, not assumed to be the first thread",
                      "In UE titles the game thread usually owns the window and has the most main-module samples; ties are reported"],
        }
        return main_tid

    # -- UE4SS log / probe ----------------------------------------------
    def analyze_ue4ss_and_probe(self):
        tz = datetime.now().astimezone().tzinfo
        u = {"log_available": False, "log_stale": (self.manifest.get("capture", {}).get("ue4ss_log_copy") or {}).get("stale")}
        if self.ue4ss_text:
            kept = [ln for ln in self.ue4ss_text.splitlines() if ln.strip()]
            text_kept = "\n".join(kept)
            parsed_local = parse_ue4ss_log_text(text_kept, tz, assume_utc=False)
            parsed_utc = parse_ue4ss_log_text(text_kept, tz, assume_utc=True)

            def _score(evs):
                if not evs:
                    return (2, 1e30)
                first = evs[0]["utc_ns"]
                if self.anchor_ns is None:
                    return (1, 0)
                end = self.stop_ns or (self.anchor_ns + 600e9)
                inside = (self.anchor_ns - 5e9) <= first <= (end + 2e9)
                return (0 if inside else 1, abs(first - self.anchor_ns))

            sl, su = _score(parsed_local["events"]), _score(parsed_utc["events"])
            if su < sl:
                parsed, interp = parsed_utc, "interpreted_as_UTC"
            else:
                parsed, interp = parsed_local, "interpreted_as_local_time_converted_to_UTC"
            evs = parsed["events"]
            u.update({"log_available": bool(evs), "line_count": parsed["line_count"], "timestamp_count": len(evs),
                      "clock_basis": interp,
                      "clock_note": "UE4SS log timestamps are naive; the analyzer chooses UTC or local interpretation by capture-window consistency",
                      "log_copy_info": self.manifest.get("capture", {}).get("ue4ss_log_copy")})
            if evs:
                u["log_first_utc_ns"] = evs[0]["utc_ns"]
                u["log_last_utc_ns"] = evs[-1]["utc_ns"]
                # fresh check against capture window
                if self.anchor_ns and self.stop_ns:
                    u["within_capture_window"] = (evs[0]["utc_ns"] >= self.anchor_ns - 10e9 and evs[0]["utc_ns"] <= self.stop_ns + 2e9)
                mk = identify_mod_markers(evs)
                u["markers"] = {
                    "first_line": mk["markers"]["first_line"],
                    "setting_up_mods": mk["markers"]["setting_up_mods"],
                    "starting_mods_first": mk["markers"]["starting_mods_first"],
                    "aob_scan_complete_last": mk["markers"]["aob_scan_complete_last"],
                    "mod_starts": mk["markers"]["mod_starts"],
                    "disabled_mods": mk["markers"]["disabled_mods"],
                    "prefix_message_counts": {k: len(v) for k, v in mk["markers"]["prefix_messages"].items()},
                }
                lua_starts = [m for m in mk["markers"]["mod_starts"] if m["kind"] == "lua_mod"]
                starts_all = mk["markers"]["mod_starts"]
                # Classify abnormally long gaps that span no Lua mod start as host
                # (UE4SS signature scanning / UObject / Lua setup) rather than mod time.
                for pm in mk["per_mod_from_log"].values():
                    g = pm.get("next_mod_start_ms")
                    nxt = pm.get("next_start_utc_ns")
                    if g and g > 1000 and nxt:
                        between_lua = [m for m in lua_starts if pm["start_utc_ns"] < m["utc_ns"] < nxt]
                        if not between_lua:
                            pm["gap_interpretation"] = "host_setup_or_signature_scan_gap_not_attributable_to_mod"
                        else:
                            pm["gap_interpretation"] = "gap_contains_lua_mod_start_upper_bound"
                    elif g:
                        pm["gap_interpretation"] = "mod_start_gap_upper_bound"
                u["per_mod_from_log"] = mk["per_mod_from_log"]
                # Signature/setup window: first UE4SS line to first Lua mod start
                # (the first "Starting mods" line can be only ~10 ms after the log
                # opens, before the long signature-scan phase observed in live runs).
                f = mk["markers"]["first_line"]
                sm = mk["markers"]["starting_mods_first"]
                u["starting_mods_first_lines_count"] = sum(1 for ev in evs if ev["msg"].startswith("Starting mods"))
                u["first_lua_mod_start_utc_ns"] = lua_starts[0]["utc_ns"] if lua_starts else None
                if f and lua_starts and lua_starts[0]["utc_ns"] >= f["utc_ns"]:
                    u["signature_and_setup_window_ms"] = round((lua_starts[0]["utc_ns"] - f["utc_ns"]) / 1e6, 2)
                    u["signature_and_setup_basis"] = "first UE4SS log line to first Lua mod start (captures signature/UObject/Lua setup)"
                elif f and sm and sm["utc_ns"] >= f["utc_ns"]:
                    u["signature_and_setup_window_ms"] = round((sm["utc_ns"] - f["utc_ns"]) / 1e6, 2)
                    u["signature_and_setup_basis"] = "first UE4SS log line to first 'Starting mods' line"
                # mod startup span
                starts = mk["markers"]["mod_starts"]
                if starts:
                    u["mod_start_span"] = {"first_utc_ns": starts[0]["utc_ns"], "last_utc_ns": starts[-1]["utc_ns"],
                                           "span_ms": round((starts[-1]["utc_ns"] - starts[0]["utc_ns"]) / 1e6, 2),
                                           "count": len(starts)}
            # stale determination
            info = self.manifest.get("capture", {}).get("ue4ss_log_copy") or {}
            if info.get("stale"):
                u["log_available"] = False
                u["note"] = "UE4SS.log unchanged since before launch; treated as stale"
            elif u.get("within_capture_window") is False:
                u["note"] = "UE4SS.log timestamps fall outside the capture window; timestamps flagged low confidence"
        # Probe events summary
        pe = {"events": len(self.probe_events), "kinds": dict(Counter(e.get("kind") for e in self.probe_events)),
              "status": self.probe_status, "clock_basis": sorted(set(e.get("clock_basis") for e in self.probe_events if e.get("clock_basis")))}
        pe["probe_loaded"] = next((e for e in self.probe_events if e.get("kind") == "probe_loaded"), None)
        pe["probe_initialized"] = next((e for e in self.probe_events if e.get("kind") == "probe_initialized"), None)
        pe["game_thread_dispatch"] = next((e for e in self.probe_events if e.get("kind") == "game_thread_dispatch"), None)
        pe["milestone_candidates"] = [e for e in self.probe_events if e.get("kind") == "milestone_candidate"]
        pe["object_first_seen"] = [e for e in self.probe_events if e.get("kind") == "object_first_seen"]
        pe["menu_object_stable"] = next((e for e in self.probe_events if e.get("kind") == "menu_object_stable"), None)
        pe["probe_timeout"] = next((e for e in self.probe_events if e.get("kind") == "probe_timeout"), None)
        pe["overhead"] = {
            "polls": self.probe_status.get("polls"), "pending_skips": self.probe_status.get("pending_skips"),
            "max_queue_delay_ms": self.probe_status.get("max_queue_delay_ms"),
            "max_observe_ms": self.probe_status.get("max_observe_ms"),
            "avg_observe_ms": self.probe_status.get("avg_observe_ms"),
        } if self.probe_status else {}
        # UE4SS init bounds from probe
        if u.get("log_first_utc_ns") and pe["game_thread_dispatch"] and pe["game_thread_dispatch"].get("utc_ns"):
            u["ue4ss_first_log_to_game_thread_dispatch_ms"] = round(
                (pe["game_thread_dispatch"]["utc_ns"] - u["log_first_utc_ns"]) / 1e6, 2)
            u["ue4ss_first_log_to_game_thread_dispatch_note"] = (
                "includes the engine's own game-thread busy period before the first UE4SS-dispatched callback; "
                "not UE4SS overhead alone")
        # More attributable UE4SS/mod-loading window: log first line -> last observed mod
        # start / probe_loaded (upper bound for our probe's own load; includes all mods
        # that logged a start before it).
        mod_starts = ((u.get("markers") or {}).get("mod_starts") or [])
        cand_end = []
        if mod_starts:
            cand_end.append(mod_starts[-1]["utc_ns"])
        pl = pe.get("probe_loaded")
        if pl and pl.get("utc_ns"):
            cand_end.append(pl["utc_ns"])
        if u.get("log_first_utc_ns") and cand_end:
            last_end = max(cand_end)
            u["ue4ss_last_mod_start_or_probe_load_utc_ns"] = last_end
            u["ue4ss_first_log_to_mods_loaded_ms"] = round((last_end - u["log_first_utc_ns"]) / 1e6, 2)
            u["ue4ss_first_log_to_mods_loaded_note"] = (
                "first UE4SS log line to latest observed mod start line / probe_loaded event; "
                "upper bound for mods that logged before that point, lower bound for async mods after it")
        # UE4SS / native DLL image loads from ETW
        dlls = []
        for e in self.etw_dataset.images:
            if e.get("pid") == self.pid:
                name = str(e.get("name") or "")
                base = name.replace("/", "\\").rsplit("\\", 1)[-1]
                low = base.lower()
                if low in ("ue4ss.dll", "dwmapi.dll", "xinput1_3.dll", "xinput1_4.dll") or "mods\\" in name.lower().replace("/", "\\") \
                        or low in ("fastcombatswitching.dll", "startupclock.dll", "unrealprobenativetracer.dll"):
                    dlls.append({"name": base, "path": name, "t_ns": e["t_ns"], "t_ms": self.rel_ms(e["t_ns"]),
                                 "base": hex(int(e.get("addr") or 0)), "size": e.get("size")})
        u["ue4ss_and_mod_dll_image_loads"] = sorted(dlls, key=lambda x: x["t_ns"])
        # signature scanning markers actually observed
        u["signature_scan_observations"] = {
            "log_first_line_to_first_mod_start_ms": u.get("signature_and_setup_window_ms"),
            "aob_scan_complete_last_utc": (u.get("markers", {}).get("aob_scan_complete_last") or {}).get("utc"),
            "note": "UE4SS signature scanner internals are not instrumented; log-line timing is an upper-bound phase window",
        }
        self.ue4ss = u
        self.probe = pe

    # -- milestone resolution --------------------------------------------
    def resolve_milestones(self, window_info, gpu_info):
        anchor = self.anchor_ns
        probe_by_ms = {}
        for e in self.probe_events:
            if e.get("kind") == "milestone_candidate":
                mid = (e.get("data") or {}).get("milestone")
                if mid and e.get("utc_ns"):
                    probe_by_ms.setdefault(mid, []).append(e)

        def cand(t_ns, confidence, source, basis, extra=None):
            d = {"t_ns": int(t_ns) if t_ns is not None else None, "utc": iso(t_ns),
                 "t_ms_from_s00": self.rel_ms(t_ns), "confidence": confidence, "source": source, "basis": basis}
            if extra:
                d.update(extra)
            return d

        ms = {}

        def set_ms(mid, candidates, semantic, note=None, force_unresolved=False):
            candidates = [c for c in candidates if c and c.get("t_ns") is not None]
            candidates.sort(key=lambda c: c["t_ns"])
            if force_unresolved or not candidates:
                ms[mid] = {"id": mid, "name": MILESTONE_NAMES[mid], "semantic": semantic, "status": "unresolved",
                           "confidence": CONFIDENCE_UNRESOLVED, "source": None, "time_utc_ns": None,
                           "time_utc": None, "t_ms_from_s00": None, "basis": None,
                           "candidates": candidates, "note": note or "no sufficient evidence"}
            else:
                chosen = candidates[0]
                ms[mid] = {"id": mid, "name": MILESTONE_NAMES[mid], "semantic": semantic, "status": "resolved",
                           "confidence": chosen["confidence"], "source": chosen["source"],
                           "time_utc_ns": chosen["t_ns"], "time_utc": chosen["utc"],
                           "t_ms_from_s00": chosen["t_ms_from_s00"], "basis": chosen.get("basis"),
                           "candidates": candidates, "note": note}

        sem = {m[0]: m[2] for m in [
            ("S00", "", "OS created the Rebirth process"), ("S01", "", "Initial executable code began running"),
            ("S02", "", "Windows loader initialization"), ("S03", "", "Unreal Engine pre-initialization"),
            ("S04", "", "UE4SS initialization began"), ("S05", "", "UE4SS initialization completed"),
            ("S06", "", "Game-specific subsystem initialization"), ("S07", "", "Asset registry initialization"),
            ("S08", "", "Initial game-data loading"), ("S09", "", "First GPU presentation"),
            ("S10", "", "First meaningful non-black frame"), ("S11", "", "Loaded-data check begins"),
            ("S12", "", "Loaded-data check completes"), ("S13", "", "Main-menu construction"),
            ("S14", "", "Main-menu visibility"), ("S15", "", "Main-menu input acceptance"),
        ]}

        # S00
        s00c = []
        if self.etw_process_start:
            s00c.append(cand(self.etw_process_start, CONFIDENCE_MEASURED, "etw_process_start",
                             "ETW kernel ProcessStart event for target PID"))
        if self.process_creation_ns:
            s00c.append(cand(self.process_creation_ns, CONFIDENCE_INFERRED, "GetProcessTimes",
                             "process creation FILETIME (Windows ticks ~15.6 ms)"))
        set_ms("S00", s00c, sem["S00"])
        # Prefer the measured ETW ProcessStart event over the ~15.6 ms GetProcessTimes
        # creation timestamp even when the latter is a fraction of a millisecond earlier.
        if self.etw_process_start and ms["S00"]["status"] == "resolved":
            for c in ms["S00"]["candidates"]:
                if c["source"] == "etw_process_start":
                    ms["S00"].update({"confidence": c["confidence"], "source": c["source"],
                                      "time_utc_ns": c["t_ns"], "time_utc": c["utc"],
                                      "t_ms_from_s00": c["t_ms_from_s00"], "basis": c["basis"]})
                    break
        if ms["S00"]["status"] == "resolved" and anchor is None:
            self.anchor_ns = ms["S00"]["time_utc_ns"]

        # S01 candidates only (unresolved: no authoritative executable-entry instrumentation)
        s01c = []
        reg_probe = self.get_registry()
        main_first_sample = None
        exe_base = os.path.basename(self.exe_path).lower() if self.exe_path else None
        ds = self.etw_dataset
        if self.main_thread is not None and ds is not None and ds.sample_t:
            n_s = len(ds.sample_t)
            order_s = range(n_s) if ds.sample_sorted else sorted(range(n_s), key=ds.sample_t.__getitem__)
            exe_base = exe_base
            for si in order_s:
                if int(ds.sample_tid[si]) != self.main_thread:
                    continue
                ip = int(ds.sample_ip[si])
                if not ip:
                    slen = int(ds.sample_len[si])
                    if slen:
                        ip = int(ds.sample_pool[int(ds.sample_off[si])])
                if not ip:
                    continue
                t_ns = int(ds.sample_t[si])
                fr = reg_probe.resolve(ip, t_ns)
                if fr.get("module") and exe_base and fr["module"] == exe_base:
                    main_first_sample = t_ns
                    break
        if main_first_sample:
            s01c.append(cand(main_first_sample, CONFIDENCE_INFERRED, "etw_sampled_profile",
                             "first observed CPU sample in main executable (late upper bound, not entry)", {"not_milestone": True}))
        set_ms("S01", [], sem["S01"], note="executable entry is not directly observed; first main-image sample recorded as a candidate only")
        ms["S01"]["candidates"] = s01c

        # S02/S03 candidates (images are already a tiny sorted-by-time list)
        s02c = []
        target_images = sorted((e for e in ds.images if e.get("pid") == self.pid), key=lambda e: e["t_ns"])
        for e in target_images:
            base = str(e.get("name") or "").replace("/", "\\").rsplit("\\", 1)[-1].lower()
            if base == "ntdll.dll":
                s02c.append(cand(e["t_ns"], CONFIDENCE_INFERRED, "etw_image_load", "ntdll.dll image load in target process (loader active)"))
                break
        set_ms("S02", [], sem["S02"], note="loader initialization is a phase, not a single observed instant; image-load activity recorded as evidence")
        ms["S02"]["candidates"] = s02c
        s03c = []
        for e in target_images:
            base = str(e.get("name") or "").replace("/", "\\").rsplit("\\", 1)[-1].lower()
            if base == os.path.basename(self.exe_path or "").lower():
                s03c.append(cand(e["t_ns"], CONFIDENCE_INFERRED, "etw_image_load", "main executable mapped (pre-initialization candidate)"))
                break
        set_ms("S03", [], sem["S03"], note="UE pre-initialization boundary requires native instrumentation; see reverse_engineering_targets")
        ms["S03"]["candidates"] = s03c

        # S04 UE4SS init begins
        s04c = []
        log_first = self.ue4ss.get("log_first_utc_ns") if self.ue4ss.get("log_available") else None
        if log_first:
            s04c.append(cand(log_first, CONFIDENCE_INFERRED, "ue4ss_log_first_line",
                             "UE4SS.log first line (UE4SS console created); log starts after UE4SS code began",
                             {"window_check": self.ue4ss.get("within_capture_window")}))
        for load in self.ue4ss.get("ue4ss_and_mod_dll_image_loads", []):
            if load["name"].lower() in ("ue4ss.dll", "dwmapi.dll", "xinput1_3.dll", "xinput1_4.dll"):
                s04c.append(cand(load["t_ns"], CONFIDENCE_INFERRED, "etw_image_load",
                                 f"{load['name']} loaded into target process (UE4SS proxy/engine initialization begins)"))
        set_ms("S04", s04c, sem["S04"],
               note="probe_loaded is a separate observation and is NOT used as S04")
        # Prefer UE4SS's own log first line over proxy/module image load as the
        # S04 candidate when the log is fresh; image load remains a listed candidate.
        if log_first and ms["S04"]["status"] == "resolved":
            for c in ms["S04"]["candidates"]:
                if c["source"] == "ue4ss_log_first_line":
                    ms["S04"].update({"confidence": c["confidence"], "source": c["source"],
                                      "time_utc_ns": c["t_ns"], "time_utc": c["utc"],
                                      "t_ms_from_s00": c["t_ms_from_s00"], "basis": c["basis"]})
                    break

        # S05 UE4SS init complete
        s05c = []
        if self.probe.get("game_thread_dispatch") and self.probe["game_thread_dispatch"].get("utc_ns"):
            s05c.append(cand(self.probe["game_thread_dispatch"]["utc_ns"], CONFIDENCE_INFERRED,
                             "probe_game_thread_dispatch",
                             "first probe callback running on game thread; UE4SS mod startup and engine bring-up had completed enough to dispatch"))
        set_ms("S05", s05c, sem["S05"],
               note="no direct UE4SS initialization-complete marker exists; probe game-thread dispatch is an inferred upper bound")
        if not s05c:
            ms["S05"]["candidates"] = [cand(c.get("utc_ns"), CONFIDENCE_INFERRED, "ue4ss_log", "last UE4SS mod start line (not completion)")
                                       for c in [self.ue4ss.get("markers", {}).get("mod_start_span") or {}] if c.get("last_utc_ns")]

        # S06/S07/S08 from probe; S08 fallback: first IoStore/Pak IO
        for mid in ("S06", "S07"):
            cs = []
            for e in probe_by_ms.get(mid, []):
                d = e.get("data") or {}
                cs.append(cand(e["utc_ns"], d.get("confidence") or CONFIDENCE_INFERRED, "ue4ss_probe_object_presence",
                               f"probe object_first_seen class={d.get('cls')}: {d.get('note')}", {"probe_event_seq": e.get("seq")}))
            set_ms(mid, cs, sem[mid], note="object existence does not prove subsystem initialization completed")
        s08c = []
        for e in probe_by_ms.get("S08", []):
            d = e.get("data") or {}
            s08c.append(cand(e["utc_ns"], d.get("confidence") or CONFIDENCE_INFERRED, "ue4ss_probe_object_presence",
                             f"probe object_first_seen class={d.get('cls')}: {d.get('note')}", {"probe_event_seq": e.get("seq")}))
        first_container = ds.first_container_io
        if first_container:
            s08c.append(cand(first_container["t_ns"], CONFIDENCE_INFERRED, "etw_file_io",
                             f"first IoStore/Pak open/read ({first_container.get('path')}); evidence of asset IO, not proof of data-init start"))
        set_ms("S08", s08c, sem["S08"], note="first data-object sighting or first container IO is an inferred boundary")
        # Prefer a probe data-object sighting over the ETW container-IO fallback as
        # the chosen S08 candidate when both exist (both remain listed).
        if ms["S08"]["status"] == "resolved":
            for c in ms["S08"]["candidates"]:
                if c["source"] == "ue4ss_probe_object_presence":
                    ms["S08"].update({"confidence": c["confidence"], "source": c["source"],
                                      "time_utc_ns": c["t_ns"], "time_utc": c["utc"],
                                      "t_ms_from_s00": c["t_ms_from_s00"], "basis": c["basis"]})
                    break

        # S09 first presented frame
        s09c = []
        if gpu_info.get("first_present_start_ns"):
            fp_ev = gpu_info.get("first_present_event") or {}
            s09c.append(cand(gpu_info["first_present_start_ns"], CONFIDENCE_MEASURED, "etw_dxgi_event",
                             f"{fp_ev.get('provider')}: {fp_ev.get('event')} (first Present start event for target PID)"))
        set_ms("S09", s09c, sem["S09"],
               note="GPU presentation events require ETW graphics providers; window creation/pixels are not used as substitutes")
        if not s09c:
            ms["S09"]["candidates"] = []
            if window_info.get("window_created_observed_ns"):
                ms["S09"]["candidates"].append(cand(window_info["window_created_observed_ns"], CONFIDENCE_INFERRED,
                                                    "window_observer", "window creation observed (NOT proof of presentation)", {"not_milestone": True}))

        # S10 first meaningful non-black frame
        s10c = []
        if window_info.get("first_sustained_nonblack_frame_ns"):
            occ = bool(window_info.get("occlusion_risk"))
            s10c.append(cand(window_info["first_sustained_nonblack_frame_ns"],
                             CONFIDENCE_INFERRED if occ else CONFIDENCE_MEASURED, "window_observer_pixels",
                             window_info.get("first_sustained_nonblack_basis") +
                             ("; occlusion risk: game window never recorded as foreground" if occ else ""),
                             {"sampling_uncertainty_ms": window_info.get("first_sustained_nonblack_uncertainty_ms"),
                              "foreground_fraction": window_info.get("foreground_fraction"),
                              "occlusion_risk": occ,
                              "thresholds": (self.window_summary or {}).get("thresholds")}))
        if window_info.get("first_nonblack_frame_ns") and not window_info.get("first_sustained_nonblack_frame_ns"):
            ms_note = "single non-black frame only (not sustained)"
        else:
            ms_note = "first of 3 consecutive sampled non-black frames; not proof of main menu"
        set_ms("S10", s10c, sem["S10"], note=ms_note)

        # S11/S12/S13 from probe
        for mid in ("S11", "S12", "S13"):
            cs = []
            for e in probe_by_ms.get(mid, []):
                d = e.get("data") or {}
                cs.append(cand(e["utc_ns"], d.get("confidence") or CONFIDENCE_INFERRED, "ue4ss_probe_object_presence",
                               f"{d.get('basis')} class={d.get('cls')}: {d.get('note')}", {"probe_event_seq": e.get("seq")}))
            note = {
                "S11": "loading-widget object presence is not proof the loaded-data check began",
                "S12": "loading-widget absence for two polls is not proof the check completed",
                "S13": "menu-object presence is not proof construction began",
            }[mid]
            set_ms(mid, cs, sem[mid], note=note)

        # S14 main-menu visibility
        s14c = []
        if window_info.get("stable_menu_appearance_candidate_ns"):
            s14c.append(cand(window_info["stable_menu_appearance_candidate_ns"], CONFIDENCE_INFERRED,
                             "window_observer_pixels",
                             "start of last stable non-black pixel run (>=0.75 s, low frame difference); menu identity not proven",
                             {"uncertainty_ms": window_info.get("first_sustained_nonblack_uncertainty_ms")}))
        set_ms("S14", s14c, sem["S14"],
               note="visibility inferred from sampled pixels; not proof of which UI is visible")
        if not s14c and window_info.get("first_sustained_nonblack_frame_ns"):
            ms["S14"]["candidates"] = [cand(window_info["first_sustained_nonblack_frame_ns"], CONFIDENCE_INFERRED,
                                            "window_observer_pixels", "first sustained non-black frame only (no stable run)", {"not_milestone": True})]

        # S15 input acceptance: only manual user-observed marker
        s15c = []
        user_marker = next((t for t in self.timestamps if t.get("name") == "user_observed_menu_ready"), None)
        if user_marker and user_marker.get("utc_ns"):
            s15c.append(cand(user_marker["utc_ns"], CONFIDENCE_USER, "launcher_manual_marker",
                             "user-observed menu readiness marker; NOT an exact native event",
                             {"trigger": user_marker.get("trigger")}))
        set_ms("S15", s15c, sem["S15"],
               note="no native input-acceptance observation exists; only a user-observed marker can resolve this milestone")
        if not s15c and self.probe.get("menu_object_stable") and self.probe["menu_object_stable"].get("utc_ns"):
            ms["S15"]["candidates"] = [cand(self.probe["menu_object_stable"]["utc_ns"], CONFIDENCE_INFERRED,
                                            "probe_menu_object_stable", "menu object present+stable (does NOT prove input acceptance)",
                                            {"not_milestone": True})]

        for mid in ("S01", "S02", "S03", "S04", "S05", "S06", "S07", "S08", "S09", "S10", "S11", "S12", "S13", "S14", "S15"):
            if ms[mid]["status"] == "unresolved":
                self.unresolved.append(f"{mid} {MILESTONE_NAMES[mid]} unresolved: {ms[mid].get('note')}")
        self.milestones = ms
        # Build startup phases from resolved milestones in chronological order.
        resolved = [(m["time_utc_ns"], m["id"]) for m in ms.values() if m["status"] == "resolved" and m["time_utc_ns"]]
        resolved.sort()
        a0 = anchor if anchor is not None else (resolved[0][0] if resolved else None)
        if a0 is not None:
            pts = [(a0, "S00_start")] + [(t, mid) for t, mid in resolved if t > a0]
            end = self.stop_ns or (pts[-1][0] if pts else a0)
            if end > pts[-1][0]:
                pts.append((end, "capture_stop"))
            phases = []
            for (t0, n0), (t1, n1) in zip(pts, pts[1:]):
                if t1 > t0:
                    phases.append((f"{n0}->{n1}", t0, t1))
            self.phase_list = phases
        else:
            self.phase_list = []

    # -- assemble metrics and outputs -----------------------------------
    def build_metrics(self):
        ms = self.milestones
        anchor = self.anchor_ns
        stop = self.stop_ns
        total_ms = round((stop - anchor) / 1e6, 3) if (stop is not None and anchor is not None) else None
        # menu readiness metric
        user_marker = next((t for t in self.timestamps if t.get("name") == "user_observed_menu_ready"), None)
        probe_ready_ev = self.probe.get("menu_object_stable")
        readiness = None
        if ms["S15"]["status"] == "resolved":
            readiness = {"time_utc_ns": ms["S15"]["time_utc_ns"], "time_from_process_creation_ms": ms["S15"]["t_ms_from_s00"],
                         "kind": "user_observed_menu_readiness", "confidence": CONFIDENCE_USER,
                         "note": "manual marker while the user observed the main menu; not a native event"}
        elif ms["S14"]["status"] == "resolved":
            readiness = {"time_utc_ns": ms["S14"]["time_utc_ns"], "time_from_process_creation_ms": ms["S14"]["t_ms_from_s00"],
                         "kind": "inferred_menu_visibility", "confidence": CONFIDENCE_INFERRED,
                         "note": "stable non-black pixel run combined with capture configuration; menu identity not proven"}
        elif probe_ready_ev and probe_ready_ev.get("utc_ns"):
            readiness = {"time_utc_ns": probe_ready_ev["utc_ns"],
                         "time_from_process_creation_ms": self.rel_ms(probe_ready_ev["utc_ns"]),
                         "kind": "menu_object_present_stable_unverified", "confidence": CONFIDENCE_INFERRED,
                         "note": "menu object present and no loading object for several polls; visibility/input not proven"}
        elif self.manifest.get("capture", {}).get("stop_reason") == "user_observed":
            tm = next((t for t in self.timestamps if t.get("name") == "user_observed_menu_ready"), None)
            if tm:
                readiness = {"time_utc_ns": tm["utc_ns"], "time_from_process_creation_ms": self.rel_ms(tm["utc_ns"]),
                             "kind": "user_observed_menu_readiness", "confidence": CONFIDENCE_USER}
        self.metrics = {
            "total_observed_startup_ms": total_ms,
            "total_observed_basis": "capture stop - S00 anchor (if S00 resolved; includes post-ready capture shutdown latency)",
            "time_from_launch_dispatch_to_stop_ms": round((stop - self.launch_dispatch_ns) / 1e6, 3)
            if (stop is not None and self.launch_dispatch_ns is not None) else None,
            "black_screen": self.window_analysis["black_screen"],
            "menu_readiness": readiness or {"time_from_process_creation_ms": None, "kind": "unresolved",
                                            "confidence": CONFIDENCE_UNRESOLVED},
            "phase_durations_ms": {},
            "process_cpu": {
                "process_cpu_total_s": self.proc_analysis.get("process_cpu_total_s"),
                "peak_working_set_mb": self.proc_analysis.get("peak_working_set_mb"),
                "peak_private_mb": self.proc_analysis.get("peak_private_mb"),
                "io_read_bytes_delta": self.proc_analysis.get("io_read_bytes_delta"),
                "page_faults_delta": self.proc_analysis.get("page_faults_delta"),
                "phases": self.proc_analysis.get("phases", {}),
                "basis": "external GetProcessTimes/GetProcessMemoryInfo/GetProcessIoCounters sampling",
            },
        }
        for name, a, b in self.phase_list:
            self.metrics["phase_durations_ms"][name] = {
                "duration_ms": round((b - a) / 1e6, 3), "start_ms": self.rel_ms(a), "end_ms": self.rel_ms(b)}

    def reselect_main_thread_accounting(self, new_tid: int | None):
        """State-machine accounting is computed for all threads in one pass; if the
        final ETW-sample-refined main-thread candidate differs from the preliminary
        one, select its totals/phases without re-running the state machine."""
        tr = self.etw_threads
        if not tr.get("available") or new_tid is None:
            return
        if tr.get("main_thread_candidate") == new_tid:
            return
        found = None
        for t in tr.get("threads", []):
            if t.get("tid") == new_tid:
                found = t
                break
        for t in tr.get("threads", []):
            t["is_main_candidate"] = (t.get("tid") == new_tid)
        if found is not None:
            tr["main_thread_totals_ms"] = {k: found[k] for k in ("running_ms", "ready_ms", "blocked_ms", "unknown_ms") if found.get(k) is not None}
            tr["main_thread_phases_ms"] = found.get("phases", {})
        tr["main_thread_candidate"] = new_tid

    def analyze_etw_native(self, progress: Progress | None = None):
        ds = self.etw_dataset
        registry = self.get_registry()
        self.registry = registry
        proc_cpu_ms = None
        if self.proc_analysis.get("process_cpu_total_s") is not None:
            proc_cpu_ms = self.proc_analysis.get("cpu_delta_observed_s", 0) * 1000.0
        interval = self.etw_meta.get("sample_profile_interval_ms")
        if progress is not None:
            progress.begin("native_stack_aggregation", total=len(ds.sample_t), unit="samples")
        self.etw_samples = analyze_samples(ds, registry, self.pid, self.main_thread, self.phase_list,
                                           interval, proc_cpu_ms, progress=progress)
        if progress is not None:
            progress.end("native_stack_aggregation", events=len(ds.sample_t),
                         extra={"unique_stacks": self.etw_samples.get("unique_stack_signatures"),
                                "functions": len(self.etw_samples.get("functions", [])),
                                "resolve_hits": registry.stats.get("resolve_cache_hits", 0),
                                "resolve_misses": registry.stats.get("resolve_misses", 0)})
        # Refine the main-thread identification using ETW sampled stacks before
        # thread accounting; state-machine accounting itself covers all threads.
        self.identify_main_thread(self.window_analysis, self.etw_samples)
        # Write completed native hotspots atomically now so partial results survive.
        try:
            self._wj(self.run_dir / RUN_FILES["native_hotspots"], self.build_native_hotspots_payload())
        except Exception:
            pass
        if progress is not None:
            progress.begin("thread_accounting", total=len(ds.cs_t) + len(ds.rd_t), unit="events")
        self.etw_threads = analyze_threads(ds, self.pid, self.main_thread, self.phase_list,
                                           self.start_ns, self.stop_ns, registry, progress=progress)
        self.etw_threads["main_thread_candidate"] = self.main_thread
        if progress is not None and progress.current and progress.current.get("stage") == "thread_accounting":
            progress.end("thread_accounting", events=0, extra={"available": False})
        try:
            self._wj(self.run_dir / RUN_FILES["thread_waits"], self.build_thread_waits_payload())
        except Exception:
            pass
        if progress is not None:
            progress.begin("file_and_disk_analysis",
                           total=len(ds.file_creates) + len(ds.file_rws) + len(ds.disks), unit="events")
        self.etw_files = analyze_files(ds, self.pid, self.phase_list, progress=progress)
        if progress is not None:
            progress.end("file_and_disk_analysis",
                         events=len(ds.file_creates) + len(ds.file_rws) + len(ds.disks),
                         extra={"files": len(self.etw_files.get("top_files_by_bytes", []))})
        try:
            self._wj(self.run_dir / RUN_FILES["file_activity"], self.build_file_activity_payload())
            self._wj(self.run_dir / RUN_FILES["asset_activity"], self.build_asset_activity_payload())
        except Exception:
            pass

    # -- report payload builders (also used for partial atomic writes) ----
    def build_native_hotspots_payload(self) -> dict:
        s = self.etw_samples
        hotspots = {
            "source": "etw_sampled_profile_with_stackwalk" if s["sample_count"] else "unavailable",
            "symbolication": "pe_exception_directory_function_boundaries_no_pdb",
            "example_note": "inclusive/exclusive sample counts are statistical estimates from CPU sampling",
            "sample_count": s["sample_count"], "sample_weight": s["sample_weight"],
            "sample_interval_ms": s["sample_interval_ms"], "estimated_cpu_ms_used": s["estimated_cpu_ms_used"],
            "estimated_cpu_ms_source": "process_cpu_time_normalized_by_sample_share" if self.proc_analysis.get("process_cpu_total_s") else "samples_x_interval",
            "stack_coverage": {
                "samples_total": s["sample_count"],
                "samples_with_stack": s["samples_with_stack"],
                "stack_coverage_fraction": s["stack_coverage_fraction"],
                "captured_stack_samples": s.get("captured_stack_samples", s["samples_with_stack"]),
                "ip_only_fallback_samples": s.get("ip_only_fallback_samples", 0),
                "ip_only_fallback_fraction": s.get("ip_only_fallback_fraction"),
                "no_stack_no_ip_samples": s.get("no_stack_no_ip_samples", 0),
                "cswitch_total": (self.etw_meta.get("stack_coverage") or {}).get("cswitch_total"),
                "cswitch_with_stack": (self.etw_meta.get("stack_coverage") or {}).get("cswitch_with_stack"),
                "cswitch_stack_fraction": (self.etw_meta.get("stack_coverage") or {}).get("cswitch_stack_fraction"),
                "frames_total": s["frames_total"], "frames_unresolved": s["frames_unresolved"],
                "frame_resolution_fraction": s["frame_resolution_fraction"],
                "leaf_unresolved_samples": s["leaf_unresolved_samples"],
                "interpreter_note": "stack_coverage counts only captured stacks; samples with only an instruction pointer are counted separately as ip_only_fallback_samples. Frame resolution uses image mappings valid at each event timestamp; unresolved frames are retained",
            },
            "unique_stack_signatures": s.get("unique_stack_signatures"),
            "unresolved_frames_retained": True,
            "functions": s["functions"][:300],
            "limitations": [
                "Function ranges come from PE exception directories (.pdata) of local images; no PDB symbol names are used",
                "Non-main modules without an accessible local PE are aggregated at module level",
                "Inclusive percentages can overlap across functions; exclusive samples are disjoint per sample leaf",
                "Sampled-stack counts are statistical CPU-sampling estimates, not measured invocation durations",
            ],
            "etw_meta": {k: v for k, v in self.etw_meta.items() if k not in ("counts",)},
        }
        if not self.has_etw_events:
            hotspots["reason"] = (self.manifest.get("capture", {}).get("wpr", {}).get("skipped_reason")
                                  or self.manifest.get("capture", {}).get("etw_extract", {}).get("error")
                                  or "no extracted ETW events")
        return hotspots

    def build_thread_waits_payload(self) -> dict:
        main_tid = self.main_thread

        def annotate(w):
            w2 = dict(w)
            w2["t_ms_from_s00"] = self.rel_ms(w2.get("start_ns"))
            w2["end_ms_from_s00"] = self.rel_ms(w2.get("end_ns"))
            w2["is_main_candidate_thread"] = (w2.get("tid") == main_tid)
            return w2

        waits = [annotate(w) for w in self.etw_threads.get("waits", [])]
        main_waits = [annotate(w) for w in self.etw_threads.get("main_thread_waits", [])]
        # Main-thread waits first (critical path visibility), then by duration.
        waits_sorted = sorted(waits, key=lambda w: (0 if w.get("is_main_candidate_thread") else 1,
                                                    -float(w.get("duration_ms") or 0)))
        sc = ((self.etw_meta or {}).get("stack_coverage") or {})
        return {
            "available": self.etw_threads.get("available", False),
            "source": "etw_cswitch_and_readythread" if self.etw_threads.get("available") else "unavailable",
            "reason": self.etw_threads.get("reason") if not self.etw_threads.get("available") else None,
            "main_thread_candidate": main_tid,
            "main_thread_identification": self.main_thread_evidence,
            "phase_accounting_main_thread": self.etw_threads.get("main_thread_phases_ms", {}),
            "main_thread_totals_ms": self.etw_threads.get("main_thread_totals_ms", {}),
            "thread_identity_model": self.etw_threads.get("thread_identity_model"),
            "thread_lifetimes_considered": self.etw_threads.get("thread_lifetimes_considered"),
            "tid_reuse_detected": self.etw_threads.get("tid_reuse_detected", []),
            "phase_threads": [t for t in self.etw_threads.get("threads", []) if t.get("is_main_candidate") or t.get("running_ms", 0) > 100],
            "top_waits": [{**w, "stack_functions": (w.get("stack_functions") or [])[:16]} for w in waits_sorted[:200]],
            "main_thread_waits": main_waits[:250],
            "main_thread_wait_ranking_note": "independent top main-thread waits by duration; not crowded out by global wait rankings",
            "main_thread_wait_reason_ranking": self.etw_threads.get("main_thread_wait_reason_ranking", []),
            "main_thread_blocking_functions": self.etw_threads.get("main_thread_blocking_functions", [])[:80],
            "wait_phase_reconciliation": self.etw_threads.get("wait_phase_reconciliation", {}),
            "wait_count": self.etw_threads.get("wait_count", len(waits)),
            "blocked_ms_total": self.etw_threads.get("blocked_ms_total"),
            "distinct_wait_stack_signatures": self.etw_threads.get("distinct_wait_stack_signatures"),
            "resolved_wait_stack_signatures": self.etw_threads.get("resolved_wait_stack_signatures"),
            "resolved_signature_blocked_ms_coverage": self.etw_threads.get("resolved_signature_blocked_ms_coverage"),
            "no_stack_wait_count": self.etw_threads.get("no_stack_wait_count"),
            "no_stack_wait_ms": self.etw_threads.get("no_stack_wait_ms"),
            "cswitch_stack_coverage": {
                "cswitch_total": sc.get("cswitch_total"),
                "cswitch_with_stack": sc.get("cswitch_with_stack"),
                "cswitch_stack_fraction": sc.get("cswitch_stack_fraction"),
            },
            "blocking_functions": self.etw_threads.get("blocking_functions", [])[:80],
            "thread_cpu_sampler": self.thread_cpu_analysis,
            "limitations": self.etw_threads.get("limitations", []) + [
                "If ETW CSwitch/ReadyThread events are unavailable, only per-thread CPU deltas are reported; ready/blocked time is unknown, not inferred from process-wide CPU"
            ],
        }

    def build_file_activity_payload(self) -> dict:
        fa = self.etw_files
        fa["etw_meta"] = {k: self.etw_meta.get(k) for k in ("events_lost", "event_count", "has_call_stacks", "sample_profile_interval_ms", "counts", "truncated_classes")}
        if not fa.get("available"):
            fa["reason"] = (self.manifest.get("capture", {}).get("wpr", {}).get("skipped_reason")
                            or self.manifest.get("capture", {}).get("etw_extract", {}).get("error")
                            or "no file/disk ETW events extracted")
        return fa

    def build_asset_activity_payload(self) -> dict:
        fa = self.etw_files
        classes = fa.get("classes", {})
        return {
            "available": fa.get("available", False),
            "note": "IoStore container offsets are not mapped to package identities; package names are not inferred",
            "classes": {k: v for k, v in classes.items() if k in ("iostore_ucas", "iostore_utoc", "pak", "shader_or_pso_cache",
                                                                   "texture_model_or_asset", "localization", "audio", "save_data", "configuration")},
            "top_container_and_asset_files": [f for f in fa.get("top_files_by_bytes", []) if f["class"] in (
                "iostore_ucas", "iostore_utoc", "pak", "shader_or_pso_cache", "texture_model_or_asset", "localization", "audio")][:60],
            "repeated_ranges_top": fa.get("repeated_ranges_top", [])[:40],
            "large_reads_before_menu": self._large_reads_before_menu(fa),
            "package_identity_resolution": "not_available_without_additional_metadata",
        }

    # -- reports ---------------------------------------------------------
    def write_outputs(self):
        rd = self.run_dir
        bundle_dir = rd / BUNDLE_FILES["summary"].replace(BUNDLE_FILES["summary"], "analysis_bundle")
        bundle_dir.mkdir(parents=True, exist_ok=True)
        ms = self.milestones
        anchor = self.anchor_ns
        stop = self.stop_ns
        # ---- milestones.jsonl (milestones + separate observation events, atomic) ----
        lines = []
        for mid in [f"S{i:02d}" for i in range(16)]:
            lines.append(json.dumps({"record_type": "milestone", **ms[mid]}, ensure_ascii=False))
        observations = self.collect_observations()
        for o in observations:
            lines.append(json.dumps({"record_type": "observation", **o}, ensure_ascii=False))
        atomic_write_text(rd / RUN_FILES["milestones"], "\n".join(lines) + ("\n" if lines else ""))
        # ---- native_hotspots.json ----
        self._wj(rd / RUN_FILES["native_hotspots"], self.build_native_hotspots_payload())
        # ---- thread_waits.json ----
        self._wj(rd / RUN_FILES["thread_waits"], self.build_thread_waits_payload())
        # ---- file_activity.json / asset_activity.json ----
        self._wj(rd / RUN_FILES["file_activity"], self.build_file_activity_payload())
        self._wj(rd / RUN_FILES["asset_activity"], self.build_asset_activity_payload())
        # ---- frame_timeline.json ----
        ft = {
            "available": self.window_analysis.get("available", False),
            "capture_mechanism": self.window_analysis.get("capture_mechanism"),
            "observer_summary": self.window_analysis.get("observer_summary"),
            "window_created_observed_ns": self.window_analysis.get("window_created_observed_ns"),
            "window_created_observed_ms": self.rel_ms(self.window_analysis.get("window_created_observed_ns")),
            "window_info": self.window_analysis.get("window_info"),
            "frames_total": self.window_analysis.get("frames_total"),
            "frames_captured_ok": self.window_analysis.get("frames_captured_ok"),
            "frames_failed": self.window_analysis.get("frames_failed"),
            "foreground_frames": self.window_analysis.get("foreground_frames"),
            "foreground_fraction": self.window_analysis.get("foreground_fraction"),
            "occlusion_risk": self.window_analysis.get("occlusion_risk"),
            "capture_failures_reasons": self.window_analysis.get("capture_failures_reasons"),
            "median_observed_interval_ms": self.window_analysis.get("median_observed_interval_ms"),
            "max_observed_gap_ms": self.window_analysis.get("max_observed_gap_ms"),
            "sampling_uncertainty_ms": self.window_analysis.get("first_sustained_nonblack_uncertainty_ms"),
            "first_frame_ms": self.rel_ms(self.window_analysis.get("first_frame_ns")),
            "first_nonblack_frame_ms": self.rel_ms(self.window_analysis.get("first_nonblack_frame_ns")),
            "first_sustained_nonblack_frame_ms": self.rel_ms(self.window_analysis.get("first_sustained_nonblack_frame_ns")),
            "stable_menu_appearance_candidate_ms": self.rel_ms(self.window_analysis.get("stable_menu_appearance_candidate_ns")),
            "black_screen": self.window_analysis.get("black_screen"),
            "transitions": [{**t, "t_ms_from_s00": self.rel_ms(t["t_ns"])} for t in self.window_analysis.get("transitions", [])],
            "large_visual_changes": [{**t, "t_ms_from_s00": self.rel_ms(t["t_ns"])} for t in self.window_analysis.get("large_visual_changes", [])],
            "stable_nonblack_runs": [{**r, "start_ms": self.rel_ms(r["start_ns"]), "end_ms": self.rel_ms(r["end_ns"])}
                                     for r in self.window_analysis.get("stable_nonblack_runs", [])],
            "limitations": self.window_analysis.get("limitations", []),
        }
        self._wj(rd / RUN_FILES["frame_timeline"], ft)
        # ---- mod_startup.json ----
        mod_startup = self.build_mod_startup()
        self._wj(rd / RUN_FILES["mod_startup"], mod_startup)

    def _large_reads_before_menu(self, fa):
        ready_ns = None
        if self.milestones.get("S14", {}).get("time_utc_ns"):
            ready_ns = self.milestones["S14"]["time_utc_ns"]
        elif self.probe.get("menu_object_stable", {}) and self.probe["menu_object_stable"].get("utc_ns"):
            ready_ns = self.probe["menu_object_stable"]["utc_ns"]
        out = []
        for f in fa.get("top_files_by_bytes", [])[:60]:
            if not f.get("first_ns"):
                continue
            if ready_ns is not None and f["first_ns"] > ready_ns:
                continue
            out.append({"path": f["path"], "class": f["class"], "read_bytes": f["read_bytes"],
                        "first_ms": self.rel_ms(f["first_ns"]),
                        "before_menu_ready_ms": (ready_ns - f["first_ns"]) / 1e6 if ready_ns else None})
        out.sort(key=lambda x: -x["read_bytes"])
        return out[:30]

    def build_mod_startup(self):
        u = self.ue4ss
        inv = self.manifest.get("installed_configuration", {})
        per_mod = []
        log_mods = u.get("per_mod_from_log", {}) if u.get("log_available") else {}
        for name, d in log_mods.items():
            per_mod.append({
                "mod": name, "start_utc_ns": d["start_utc_ns"], "start_ms": self.rel_ms(d["start_utc_ns"]),
                "start_utc": d.get("start_utc"), "start_kind": d.get("start_kind"),
                "log_gap_ms_upper_bound": d.get("next_mod_start_ms"),
                "gap_interpretation": d.get("gap_interpretation"),
                "attribution": "ue4ss_log_gap_between_mod_start_lines (upper bound; includes next mod setup time)",
                "mod_prefixed_messages": d.get("prefix_messages", []),
                "confidence": CONFIDENCE_INFERRED,
            })
        # Probe's own start from its events.
        pl = self.probe.get("probe_loaded")
        if pl and pl.get("utc_ns"):
            per_mod.append({"mod": "RebirthStartupProbe", "start_utc_ns": pl["utc_ns"], "start_ms": self.rel_ms(pl["utc_ns"]),
                            "start_utc": iso(pl["utc_ns"]), "start_kind": "probe_loaded_event",
                            "log_gap_ms_upper_bound": None, "attribution": "probe self-timestamped load event",
                            "confidence": CONFIDENCE_MEASURED,
                            "note": "probe_loaded is NOT UE4SS initialization beginning"})
        # Native DLL image loads
        return {
            "schema_version": 1,
            "installed_configuration": inv.get("actual", {}),
            "mod_inventory": inv.get("mods", {}),
            "ue4ss": {
                "log_available": u.get("log_available", False),
                "log_stale": u.get("log_stale"),
                "log_note": u.get("note"),
                "clock_basis": u.get("clock_basis"),
                "first_log_utc": iso(u.get("log_first_utc_ns")),
                "first_log_ms": self.rel_ms(u.get("log_first_utc_ns")),
                "starting_mods_first_utc": (u.get("markers", {}).get("starting_mods_first") or {}).get("utc"),
                "signature_and_setup_window_ms": u.get("signature_and_setup_window_ms"),
                "mod_start_span": u.get("mod_start_span"),
                "mod_starts_in_log": len((u.get("markers") or {}).get("mod_starts") or []),
                "disabled_mods": (u.get("markers") or {}).get("disabled_mods", []),
                "probe_game_thread_dispatch_ms": self.rel_ms((self.probe.get("game_thread_dispatch") or {}).get("utc_ns")),
                "ue4ss_first_log_to_game_thread_dispatch_ms": u.get("ue4ss_first_log_to_game_thread_dispatch_ms"),
                "ue4ss_first_log_to_game_thread_dispatch_note": u.get("ue4ss_first_log_to_game_thread_dispatch_note"),
                "ue4ss_first_log_to_mods_loaded_ms": u.get("ue4ss_first_log_to_mods_loaded_ms"),
                "ue4ss_first_log_to_mods_loaded_note": u.get("ue4ss_first_log_to_mods_loaded_note"),
                "ue4ss_and_mod_dll_image_loads": u.get("ue4ss_and_mod_dll_image_loads", []),
                "signature_scan_observations": u.get("signature_scan_observations", {}),
                "overhead_summary": {
                    "signature_and_setup_window_ms": u.get("signature_and_setup_window_ms"),
                    "first_log_to_mods_loaded_ms": u.get("ue4ss_first_log_to_mods_loaded_ms"),
                    "first_log_to_game_thread_dispatch_ms": u.get("ue4ss_first_log_to_game_thread_dispatch_ms"),
                    "confidence": CONFIDENCE_INFERRED,
                    "note": ("signature/setup window = first UE4SS log line to first 'Starting mods'; "
                             "mods-loaded = to latest mod start/probe_loaded; "
                             "game-thread-dispatch includes the engine's own busy period and is an upper bound, not UE4SS overhead alone"),
                },
            },
            "per_mod": per_mod,
            "probe": {
                "active": (self.manifest.get("capture", {}).get("probe") or {}).get("active", False),
                "overhead": self.probe.get("overhead", {}),
                "probe_loaded_ms": self.rel_ms((pl or {}).get("utc_ns")),
                "probe_initialized_ms": self.rel_ms((self.probe.get("probe_initialized") or {}).get("utc_ns")),
                "game_thread_dispatch_ms": self.rel_ms((self.probe.get("game_thread_dispatch") or {}).get("utc_ns")),
                "clock_basis": self.probe.get("clock_basis", []),
                "observed_object_classes": [
                    {"class": (e.get("data") or {}).get("class"), "group": (e.get("data") or {}).get("group"),
                     "t_ms": self.rel_ms(e.get("utc_ns"))} for e in self.probe.get("object_first_seen", [])],
            },
            "limitations": [
                "Per-mod timing is derived from UE4SS log start-line gaps; it is an upper bound and includes waiting for the next mod's start line",
                "Native mod DLL initialization is not individually instrumented; DLL image-load times come from ETW when available",
                "UE4SS internals (signature scan start/end, UObject init, Lua init) are not directly instrumented by this probe",
                "Installed mod inventory was captured before launch; scenario labels are not trusted over actual configuration",
            ],
        }

    def collect_observations(self):
        obs = []
        for t in self.timestamps:
            obs.append({"kind": "launcher_event", "name": t.get("name"), "t_utc_ns": t.get("utc_ns"),
                        "t_ms_from_s00": self.rel_ms(t.get("utc_ns")), **{k: v for k, v in t.items()
                                                                           if k not in ("name", "qpc", "qpc_freq", "utc_ns", "utc")}})
        for e in self.probe_events:
            obs.append({"kind": "probe_event", "name": e.get("kind"), "t_utc_ns": e.get("utc_ns"),
                        "t_ms_from_s00": self.rel_ms(e.get("utc_ns")), "clock_basis": e.get("clock_basis"),
                        "data": e.get("data")})
        # UE4SS markers
        u = self.ue4ss
        if u.get("log_available"):
            for ev in (u.get("markers", {}).get("mod_starts") or []):
                obs.append({"kind": "ue4ss_mod_start_line", "name": "mod_start", "t_utc_ns": ev["utc_ns"],
                            "t_ms_from_s00": self.rel_ms(ev["utc_ns"]), "mod": ev["mod"], "line": ev["line"]})
        for w in self.window_timeline:
            if w.get("cls") == "window":
                obs.append({"kind": "window_event", "name": w.get("event"), "t_utc_ns": w.get("utc_ns"),
                            "t_ms_from_s00": self.rel_ms(w.get("utc_ns")), "window": w.get("window"),
                            "uncertainty_ms": w.get("uncertainty_ms")})
        wa = self.window_analysis
        for key, label in (("window_created_observed_ns", "window_created_observed"),
                           ("first_nonblack_frame_ns", "first_sampled_nonblack_frame"),
                           ("first_sustained_nonblack_frame_ns", "first_sustained_nonblack_frame")):
            if wa.get(key):
                obs.append({"kind": "window_observation", "name": label, "t_utc_ns": wa[key],
                            "t_ms_from_s00": self.rel_ms(wa[key]),
                            "uncertainty_ms": wa.get("first_sustained_nonblack_uncertainty_ms")})
        # GPU present events
        for s in self.gpu.get("samples", []):
            obs.append({"kind": "etw_gpu_event", "name": s.get("event"), "provider": s.get("provider"),
                        "t_utc_ns": s.get("t_ns"), "t_ms_from_s00": self.rel_ms(s.get("t_ns"))})
        # ETW ETW image loads of ue4ss/mod dlls
        for d in u.get("ue4ss_and_mod_dll_image_loads", []):
            obs.append({"kind": "etw_image_load", "name": d["name"], "t_utc_ns": d["t_ns"],
                        "t_ms_from_s00": d["t_ms"], "base": d["base"], "size": d["size"]})
        obs.sort(key=lambda o: (o.get("t_utc_ns") is None, o.get("t_utc_ns") or 0))
        return obs

    # -- candidates and report -------------------------------------------
    def build_critical_path_and_candidates(self):
        ms = self.milestones
        nodes = []
        edges = []
        for mid in [f"S{i:02d}" for i in range(16)]:
            m = ms[mid]
            if m["status"] != "resolved":
                continue
            nodes.append({"id": mid, "label": f"{mid} {m['name']}", "type": "milestone",
                          "time_ms": m["t_ms_from_s00"], "confidence": m["confidence"],
                          "source": m["source"], "basis": m.get("basis")})
        # ordered chain edges
        ordered = sorted(nodes, key=lambda n: n["time_ms"] if n["time_ms"] is not None else 1e18)
        for a, b in zip(ordered, ordered[1:]):
            edges.append({"from": a["id"], "to": b["id"], "relation": "next_observed_milestone",
                          "note": "chronological adjacency; not proof of causal dependency"})
        # main-thread wait nodes
        waits = self.etw_threads.get("waits", [])
        main_waits = sorted([w for w in waits if w.get("tid") == self.main_thread and (w.get("duration_ms") or 0) >= 5.0],
                            key=lambda w: -w["duration_ms"])[:30]
        for i, w in enumerate(main_waits):
            nodes.append({"id": f"wait_{i}", "label": f"main-thread wait {(w.get('duration_ms') or 0):.1f} ms "
                          f"({w.get('wait_reason') or w.get('state') or 'unknown'})",
                          "type": "thread_wait", "start_ms": self.rel_ms(w.get("start_ns")),
                          "end_ms": self.rel_ms(w.get("end_ns")), "duration_ms": w.get("duration_ms"),
                          "leaf_function": w.get("leaf_function"), "wait_reason": w.get("wait_reason"),
                          "confidence": "statistical_inference_from_etw_cswitch_ready"})
        deps = self.etw_threads.get("dependencies", [])
        for i, d in enumerate(deps[:40]):
            edges.append({"from": f"tid_{d['waker_tid']}", "to": f"tid_{d['waiter_tid']}",
                          "relation": "observed_wake_dependency", "count": d["count"],
                          "total_wait_ms": d["total_wait_ms"],
                          "confidence": "inferred_from_readythread_cpu_running_thread"})
        gap_list = [{"from": a["id"], "to": b["id"], "duration_ms": round(b["time_ms"] - a["time_ms"], 3)}
                    for a, b in zip(ordered, ordered[1:])]
        cp = {
            "available": True,
            "basis": "chronological milestone timeline plus observed ETW wake/blocking dependencies; NOT a proven causal graph",
            "nodes": nodes,
            "edges": edges,
            "observed_milestone_chain": [n["id"] for n in ordered],
            "critical_path_ms_observed": (ordered[-1]["time_ms"] - ordered[0]["time_ms"]) if len(ordered) >= 2 else None,
            "largest_resolved_gap": max(gap_list, key=lambda x: x["duration_ms"]) if gap_list else None,
            "wake_dependencies": deps[:80],
            "blocking_functions_top": self.etw_threads.get("blocking_functions", [])[:40],
            "caveats": [
                "Milestone adjacency is chronological only; true dependency requires causal evidence",
                "Thread wake dependencies are observed thread interactions, not necessarily the only reason the waiter was blocked",
            ],
        }
        self.critical_path = cp
        # ---- candidate ranking (evidence-only) ----
        cands = []
        conf_w = {CONFIDENCE_MEASURED: 1.0, "corroborated_inferred": 0.75, CONFIDENCE_INFERRED: 0.6,
                  CONFIDENCE_USER: 0.5, "statistical_inference_from_etw_cswitch_ready": 0.5,
                  "statistical_etw_sampling": 0.5}
        # native CPU exclusive candidates (top)
        for f in self.etw_samples.get("functions", [])[:20]:
            if not f.get("exclusive_samples"):
                continue
            cpu = f.get("estimated_cpu_ms_exclusive")
            if not cpu:
                continue
            cands.append({
                "id": f"cpu_excl_{f['key']}", "category": "native_cpu",
                "title": f"Exclusive CPU in {f['label']} ({f.get('function_rva_hex')})",
                "measured_contribution_ms": cpu, "confidence": "statistical_etw_sampling",
                "potential_savings_ms": {"low": 0.0, "high": round(cpu, 2),
                                          "basis": "upper bound if all exclusive samples in this function could be removed"},
                "deferrable": "unknown_until_static_analysis", "dependencies": "unknown",
                "implementation_risk": "unknown_high", "overlap_group": "cpu_exclusive_main_functions",
                "evidence_refs": ["native_hotspots.json", "hotspot_functions.json"],
                "evidence": f"exclusive_pct={f.get('exclusive_pct')}%, inclusive_pct={f.get('inclusive_pct')}%, "
                            f"main_thread_samples={f.get('main_thread_samples')}",
            })
        # blocked waits (main thread) grouped by leaf function
        blk = [w for w in self.etw_threads.get("blocking_functions", [])]
        total_blocked = 0.0
        for b in blk[:15]:
            ms_total = b["blocked_ms"]
            main_ms = float(b.get("main_thread_blocked_ms") or 0.0)
            max_ms = float(b.get("max_thread_blocked_ms") or ms_total)
            # Wall-time attribution must not sum concurrent threads: use the main
            # thread's blocked time when present, else the single most-blocked thread.
            measure = main_ms if main_ms > 0 else max_ms
            total_blocked += ms_total
            cands.append({
                "id": f"blocked_{b['function']}", "category": "thread_blocking",
                "title": (("Main-thread" if main_ms > 0 else "Worker-thread (max single thread)")
                          + f" blocked in {b['function']} (n={b['blocked_count']}, total across threads {ms_total} ms)"),
                "measured_contribution_ms": round(measure, 3), "confidence": "inferred_from_etw_waits",
                "potential_savings_ms": {"low": 0.0, "high": round(measure, 3),
                                          "basis": "main-thread blocked ms (or max single-thread blocked ms when no main-thread wait); "
                                                   "upper bound if that wait were eliminated, not a sum across concurrent threads"},
                "deferrable": "unknown", "dependencies": b.get("wait_reasons"),
                "implementation_risk": "unknown_high", "overlap_group": "thread_blocked_time",
                "evidence_refs": ["thread_waits.json", "thread_dependencies.json"],
                "evidence": (f"wait_reasons={b.get('wait_reasons')}, main_thread_blocked_ms={main_ms}, "
                             f"max_thread_blocked_ms={max_ms}, total_across_threads_ms={ms_total}, "
                             f"top_threads={b.get('threads_by_blocked_ms') or b.get('threads')[:3]}"),
            })
        # UE4SS startup window + per-mod gaps
        u = self.ue4ss
        win_ms = u.get("ue4ss_first_log_to_mods_loaded_ms") or u.get("ue4ss_first_log_to_game_thread_dispatch_ms")
        if win_ms:
            cands.append({
                "id": "ue4ss_startup_window", "category": "ue4ss_overhead",
                "title": "UE4SS initialization + mod startup window (first UE4SS log line to latest mod start/probe_loaded)",
                "measured_contribution_ms": round(win_ms, 3), "confidence": CONFIDENCE_INFERRED,
                "potential_savings_ms": {"low": 0.0, "high": round(win_ms, 3),
                                          "basis": "upper bound if UE4SS overhead were eliminated/reduced; not all removable"},
                "deferrable": "no_for_engine_hooks_partially_for_mods", "dependencies": "UE4SS required for mods",
                "implementation_risk": "high", "overlap_group": "ue4ss_startup_window",
                "evidence_refs": ["mod_startup.json"],
                "evidence": "UE4SS log first line to latest observed mod start / probe_loaded event",
            })
        dispatch_ms = u.get("ue4ss_first_log_to_game_thread_dispatch_ms")
        if dispatch_ms:
            cands.append({
                "id": "ue4ss_first_log_to_game_thread_dispatch", "category": "ue4ss_overhead",
                "title": "First UE4SS log line to first UE4SS-dispatched game-thread callback (includes engine busy period)",
                "measured_contribution_ms": round(dispatch_ms, 3), "confidence": CONFIDENCE_INFERRED,
                "potential_savings_ms": {"low": 0.0, "high": None,
                                          "basis": "window contains engine initialization; cannot attribute to UE4SS without further evidence"},
                "deferrable": "unknown", "dependencies": "engine game-thread availability",
                "implementation_risk": "high", "overlap_group": "ue4ss_startup_window",
                "evidence_refs": ["mod_startup.json"],
                "evidence": "first UE4SS log line to probe game_thread_dispatch; includes time game thread was busy",
                "priority_weight": 0.25,
            })
        if u.get("log_available") and u.get("signature_and_setup_window_ms"):
            cands.append({
                "id": "ue4ss_signature_setup", "category": "ue4ss_overhead",
                "title": "UE4SS startup/signature-scan window (" + str(u.get("signature_and_setup_basis") or "first log line -> first 'Starting mods'") + ")",
                "measured_contribution_ms": round(u["signature_and_setup_window_ms"], 3),
                "confidence": CONFIDENCE_INFERRED,
                "potential_savings_ms": {"low": 0.0, "high": round(u["signature_and_setup_window_ms"], 3),
                                          "basis": "upper bound; signature scanning cannot simply be removed"},
                "deferrable": "no", "dependencies": "signature scan needed for UE4SS hooks",
                "implementation_risk": "high", "overlap_group": "ue4ss_startup_window",
                "evidence_refs": ["mod_startup.json"],
                "evidence": "UE4SS log gap: " + str(u.get("signature_and_setup_basis") or "first log line to first Starting mods"),
            })
        for m in (self.mod_startup or {}).get("per_mod", []):
            gap = m.get("log_gap_ms_upper_bound")
            interp = m.get("gap_interpretation") or ""
            if interp.startswith("host_setup"):
                # Long gap containing no Lua mod start is UE4SS host setup / signature
                # scanning (already a candidate above), not attributable to that mod.
                continue
            if gap and gap >= 1.0:
                cands.append({
                    "id": f"mod_{m['mod']}", "category": "mod_startup",
                    "title": f"Mod startup gap: {m['mod']} -> next mod line",
                    "measured_contribution_ms": gap, "confidence": CONFIDENCE_INFERRED,
                    "potential_savings_ms": {"low": 0.0, "high": gap,
                                              "basis": "log gap upper bound; may include next mod setup and game waiting"},
                    "deferrable": "possible_for_nonessential_mods", "dependencies": "mod functionality",
                    "implementation_risk": "medium", "overlap_group": "ue4ss_startup_window",
                    "evidence_refs": ["mod_startup.json"],
                    "evidence": f"start kind={m.get('start_kind')}, attribution={m.get('attribution')}",
                })
        # file classes
        for cls, c in (self.etw_files.get("classes") or {}).items():
            if c.get("read_bytes", 0) < 16 * 1024 * 1024:
                continue
            cands.append({
                "id": f"file_class_{cls}", "category": "file_io",
                "title": f"Large read volume: {cls} ({c['read_bytes'] / 1048576:.1f} MiB, {c['read_ops']} reads)",
                "measured_contribution_ms": None, "confidence": CONFIDENCE_MEASURED if self.etw_files.get("available") else CONFIDENCE_UNRESOLVED,
                "potential_savings_ms": {"low": 0.0, "high": None,
                                          "basis": "read duration/blocking contribution not directly attributable from FileIO sizes alone"},
                "deferrable": "unknown", "dependencies": "resource usage timing",
                "implementation_risk": "high", "overlap_group": "file_io_volume",
                "evidence_refs": ["file_activity.json", "asset_activity.json"],
                "evidence": f"first_ms={self.rel_ms(c.get('first_ns'))}, small_read_ops={c.get('small_read_ops')}",
            })
        # slow disk operations top
        for i, op in enumerate((self.etw_files.get("slow_disk_operations") or [])[:8]):
            if not op.get("elapsed_ms") or op["elapsed_ms"] < 5.0:
                continue
            cands.append({
                "id": f"slow_disk_{i}", "category": "file_io",
                "title": f"Slow disk {op.get('op')}: {op.get('path') or op.get('file_key') or '<unknown>'}", 
                "measured_contribution_ms": round(float(op["elapsed_ms"]), 3),
                "confidence": "measured_by_etw_diskio_elapsed",
                "potential_savings_ms": {"low": 0.0, "high": round(float(op["elapsed_ms"]), 3),
                                          "basis": "upper bound if this disk operation were eliminated/cached"},
                "deferrable": "unknown", "dependencies": "unknown",
                "implementation_risk": "unknown_high", "overlap_group": "disk_elapsed_time",
                "evidence_refs": ["file_activity.json"], "evidence": f"size={op.get('size')}, service_ms={op.get('service_ms')}",
            })
        # resident data observation candidate
        data_seen = [e for e in self.probe.get("object_first_seen", []) if (e.get("data") or {}).get("group") == "data"]
        if data_seen and ms["S14"]["status"] == "resolved" and data_seen[0].get("utc_ns"):
            early = [e for e in data_seen if e["utc_ns"] < ms["S14"]["time_utc_ns"]]
            if early:
                first_t = early[0]["utc_ns"]
                cands.append({
                    "id": "early_resident_data_objects", "category": "data_initialization",
                    "title": f"Investigation lead: data-object class observed before menu: {(early[0].get('data') or {}).get('class')}",
                    "measured_contribution_ms": None,
                    "observation_span_ms": round((ms["S14"]["time_utc_ns"] - first_t) / 1e6, 3),
                    "confidence": CONFIDENCE_INFERRED,
                    "potential_savings_ms": {"low": 0.0, "high": None,
                                              "basis": "observation span is not cost; initialization cost requires native/static analysis"},
                    "deferrable": "candidate_to_investigate", "dependencies": "unknown",
                    "implementation_risk": "high", "overlap_group": "data_initialization",
                    "evidence_refs": ["resident_data_candidates.json", "milestone_evidence.json"],
                    "evidence": f"first seen {self.rel_ms(first_t)} ms; menu visibility {ms['S14']['t_ms_from_s00']} ms; "
                                "object existence is not initialization duration",
                })
        for c in cands:
            w = 1.0
            for key, val in conf_w.items():
                if c["confidence"] == key:
                    w = val
                    break
            contribution = c.get("measured_contribution_ms") or 0.0
            mult = float(c.pop("priority_weight", 1.0))
            c["priority_score"] = round(contribution * w * mult, 3)
        cands.sort(key=lambda c: -c["priority_score"])
        self.candidates = cands
        self._wj(self.run_dir / RUN_FILES["critical_path"], cp)

    def _wj(self, path: Path, obj):
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(path.name + ".tmp")
        with open(tmp, "w", encoding="utf-8", newline="\n") as f:
            json.dump(obj, f, indent=2, ensure_ascii=False)
            f.write("\n")
        os.replace(tmp, path)

    # -- static helpers for report ---------------------------------------
    def s00_resolved(self):
        return self.milestones["S00"]["status"] == "resolved"

    def build_summary(self):
        ms = self.milestones
        etw_loss = {
            "events_lost": self.etw_meta.get("events_lost"),
            "event_count": self.etw_meta.get("event_count"),
            "truncated": self.etw_meta.get("truncated"),
            "truncated_classes": self.etw_meta.get("truncated_classes"),
            "sample_stack_coverage": self.etw_meta.get("stack_coverage"),
            "extract_status": self.manifest.get("capture", {}).get("etw_extract", {}),
            "wpr": {k: v for k, v in (self.manifest.get("capture", {}).get("wpr") or {}).items()
                    if k in ("requested", "started", "owned_session", "skipped_reason", "etl_bytes", "stop_returncode")},
            "note": "events_lost is reported by the ETL reader; None means the ETL was not available",
        }
        hotspots = [{"function_label": f["label"], "module": f["module"], "function_rva": f.get("function_rva_hex"),
                     "function_range": f.get("function_range"), "inclusive_pct": f["inclusive_pct"],
                     "exclusive_pct": f["exclusive_pct"], "inclusive_samples": f["inclusive_samples"],
                     "exclusive_samples": f["exclusive_samples"], "estimated_cpu_ms": f.get("estimated_cpu_ms_exclusive"),
                     "sample_count": f["sample_count"], "main_thread_samples": f.get("main_thread_samples")}
                    for f in self.etw_samples.get("functions", [])[:25]]
        blockers = []
        for b in (self.etw_threads.get("blocking_functions") or [])[:10]:
            blockers.append({"label": b["function"], "kind": "etw_cswitch_stack_wait", "duration_ms": b["blocked_ms"],
                             "count": b["blocked_count"], "confidence": b["confidence"],
                             "wait_reasons": b.get("wait_reasons")})
        for op in (self.etw_files.get("slow_disk_operations") or [])[:5]:
            if (op.get("elapsed_ms") or 0) >= 5:
                blockers.append({"label": f"disk {op.get('op')} {op.get('path') or '<unknown>'}", "kind": "etw_diskio",
                                 "duration_ms": round(float(op["elapsed_ms"]), 2), "confidence": "measured_by_etw_diskio_elapsed"})
        if not blockers and self.ue4ss.get("log_first_utc_ns"):
            blockers.append({"label": "UE4SS startup/mod-loading window (first UE4SS log line to latest mod start/probe_loaded)",
                             "kind": "ue4ss_log_window",
                             "duration_ms": self.ue4ss.get("ue4ss_first_log_to_mods_loaded_ms")
                             or self.ue4ss.get("ue4ss_first_log_to_game_thread_dispatch_ms"),
                             "confidence": CONFIDENCE_INFERRED})
        file_contrib = []
        base = self.rel_ms(self.anchor_ns) if self.anchor_ns else None
        for f in (self.etw_files.get("top_files_by_bytes") or [])[:10]:
            file_contrib.append({"path": f["path"], "class": f["class"], "bytes_read": f["read_bytes"],
                                 "read_ops": f["read_ops"], "read_seconds": None,
                                 "first_ms": self.rel_ms(f.get("first_ns")),
                                 "note": "read duration not directly observable from FileIO events"})
        gaps = []
        if not self.has_etw_events:
            gaps.append("ETW events unavailable: " + str((self.manifest.get("capture", {}).get("wpr") or {}).get("skipped_reason")
                                                           or (self.manifest.get("capture", {}).get("etw_extract") or {}).get("error")
                                                           or "no extracted events"))
            gaps.append("native hotspot sampling, CSwitch/ReadyThread thread accounting, file/disk IO and GPU present milestones unavailable")
        if not self.window_analysis.get("available"):
            gaps.append("window observer unavailable: first non-black frame and menu visibility cannot be inferred from pixels")
        if not self.ue4ss.get("log_available"):
            gaps.append("UE4SS.log timing unavailable/stale: per-mod timing attribution unavailable")
        if not (self.manifest.get("capture", {}).get("probe") or {}).get("active"):
            gaps.append("UE4SS milestone probe not active: object-based milestones (S06-S08, S11-S13) unresolved")
        for mid in ms:
            if ms[mid]["status"] == "unresolved":
                gaps.append(f"{mid} {ms[mid]['name']} unresolved: {ms[mid].get('note')}")
        summary = {
            "schema_version": 1,
            "run_id": self.manifest.get("run_id"),
            "status": self.manifest.get("status"),
            "run_dir": str(self.run_dir),
            "exe": self.manifest.get("executable"),
            "installed_configuration_actual": self.manifest.get("installed_configuration", {}).get("actual"),
            "scenario_requested": self.manifest.get("scenario", {}).get("requested"),
            "anchor_s00": {
                "time_utc_ns": self.anchor_ns, "time_utc": iso(self.anchor_ns),
                "basis": ms["S00"]["basis"] if ms["S00"]["status"] == "resolved" else None,
                "confidence": ms["S00"]["confidence"], "source": ms["S00"]["source"],
                "etw_process_start_ns": self.etw_process_start,
                "process_creation_filetime_ns": self.process_creation_ns,
                "launch_dispatch_ns": self.launch_dispatch_ns,
                "note": "S00 is process creation; launcher invocation is a separate observation",
            },
            "stop_utc_ns": self.stop_ns,
            "stop_reason": (self.manifest.get("capture") or {}).get("stop_reason"),
            "metrics": self.metrics,
            "milestones": {k: {kk: v[kk] for kk in ("id", "name", "status", "confidence", "source", "time_utc",
                                                    "time_utc_ns", "t_ms_from_s00", "basis", "note")}
                           for k, v in ms.items()},
            "top_cpu_hotspots": hotspots,
            "top_blockers": blockers,
            "largest_file_contributors": file_contrib,
            "etw_event_loss": etw_loss,
            "thread_accounting": {
                "available": self.etw_threads.get("available"),
                "main_thread_candidate": self.main_thread,
                "identification": self.main_thread_evidence,
                "main_thread_totals_ms": self.etw_threads.get("main_thread_totals_ms"),
                "phase_accounting": self.etw_threads.get("main_thread_phases_ms"),
                "wake_dependency_count": len(self.etw_threads.get("dependencies", [])),
                "etw_cswitch_events": self.etw_threads.get("events_cswitch"),
                "etw_ready_events": self.etw_threads.get("events_ready"),
                "thread_identity_model": self.etw_threads.get("thread_identity_model"),
                "thread_lifetimes_considered": self.etw_threads.get("thread_lifetimes_considered"),
                "tid_reuse_detected": self.etw_threads.get("tid_reuse_detected", []),
                "wait_phase_reconciliation": self.etw_threads.get("wait_phase_reconciliation", {}),
                "main_thread_wait_reason_ranking": self.etw_threads.get("main_thread_wait_reason_ranking", []),
            },
            "stack_coverage": {
                "sample_count": self.etw_samples.get("sample_count"),
                "captured_stack_samples": self.etw_samples.get("samples_with_stack"),
                "sample_stack_fraction": self.etw_samples.get("stack_coverage_fraction"),
                "ip_only_fallback_samples": self.etw_samples.get("ip_only_fallback_samples"),
                "ip_only_fallback_fraction": self.etw_samples.get("ip_only_fallback_fraction"),
                "extractor_stack_coverage": self.etw_meta.get("stack_coverage"),
            },
            "file_io_summary": self.etw_files.get("summary") if self.etw_files.get("available") else None,
            "frame_summary": {
                "black_screen": self.window_analysis.get("black_screen"),
                "frames_captured_ok": self.window_analysis.get("frames_captured_ok"),
                "frames_failed": self.window_analysis.get("frames_failed"),
                "foreground_fraction": self.window_analysis.get("foreground_fraction"),
                "occlusion_risk": self.window_analysis.get("occlusion_risk"),
                "median_interval_ms": self.window_analysis.get("median_observed_interval_ms"),
                "max_gap_ms": self.window_analysis.get("max_observed_gap_ms"),
                "capture_mechanism": self.window_analysis.get("capture_mechanism"),
                "stable_menu_appearance_candidate_ms": self.metrics.get("menu_readiness", {}).get("time_from_process_creation_ms"),
            },
            "mod_overhead": {
                "ue4ss_first_log_ms": self.rel_ms(self.ue4ss.get("log_first_utc_ns")),
                "ue4ss_log_clock_basis": self.ue4ss.get("clock_basis"),
                "ue4ss_first_log_to_game_thread_dispatch_ms": self.ue4ss.get("ue4ss_first_log_to_game_thread_dispatch_ms"),
                "ue4ss_first_log_to_game_thread_dispatch_note": self.ue4ss.get("ue4ss_first_log_to_game_thread_dispatch_note"),
                "ue4ss_first_log_to_mods_loaded_ms": self.ue4ss.get("ue4ss_first_log_to_mods_loaded_ms"),
                "ue4ss_signature_and_setup_window_ms": self.ue4ss.get("signature_and_setup_window_ms"),
                "mod_start_span": self.ue4ss.get("mod_start_span"),
                "per_mod": [{"mod": m["mod"], "start_ms": m.get("start_ms"),
                             "log_gap_ms_upper_bound": m.get("log_gap_ms_upper_bound"),
                             "gap_interpretation": m.get("gap_interpretation"),
                             "start_kind": m.get("start_kind")} for m in (self.mod_startup or {}).get("per_mod", [])],
                "probe_overhead": self.probe.get("overhead"),
            },
            "ranked_candidates": self.candidates[:25],
            "estimated_total_candidate_savings_note": (
                "Do not sum candidates: groups overlap (ue4ss_startup_window, thread_blocked_time, cpu_exclusive_main_functions, "
                "disk_elapsed_time, file_io_volume). Use per-group maximum and verify with targeted experiments."),
            "probability_estimates_note": "candidates ranked by measured/estimated contribution * confidence weight; none is a confirmed bottleneck without a live comparison",
            "unresolved": self.unresolved,
            "evidence_gaps": gaps,
            "artifacts": {
                "etl": str(self.run_dir / RUN_FILES["etl"]) if (self.run_dir / RUN_FILES["etl"]).exists() else None,
                "etw_events": str(self.run_dir / RUN_FILES["etw_events"]) if (self.run_dir / RUN_FILES["etw_events"]).exists() else None,
                "raw_run_dir": str(self.run_dir),
                "analysis_bundle": str(self.run_dir / "analysis_bundle"),
            },
        }
        self.summary = summary
        return summary

    def generate_report(self, summary: dict) -> str:
        ms = self.milestones
        m = summary["metrics"]
        L = []
        A = L.append
        A(f"# RebirthStartupProbe — Startup Report `{summary['run_id']}`")
        A("")
        A(f"- Status: **{summary['status']}**")
        A(f"- Executable: `{(summary.get('exe') or {}).get('path')}`")
        A(f"- SHA256: `{(summary.get('exe') or {}).get('sha256')}` matches pinned: `{(summary.get('exe') or {}).get('matches_pinned')}`")
        A(f"- Installed configuration (detected): `{json.dumps(summary.get('installed_configuration_actual'), ensure_ascii=False)}`")
        A(f"- Scenario requested: `{json.dumps(summary.get('scenario_requested'), ensure_ascii=False)}`")
        A(f"- Stop reason: `{summary.get('stop_reason')}`")
        A("- Timestamps are QPC/UTC synchronized; relative times are milliseconds from S00 process creation unless noted.")
        A("")
        A("## Answers")
        A("")
        bs = m.get("black_screen") or {}
        A("### 1. What is Rebirth doing during the black screen?")
        if bs.get("observed_black_ms") is not None:
            A(f"- Observed black-screen interval: **{fmt_s(bs.get('observed_black_ms'))}** "
              f"(window-created/first-frame to first sustained non-black; confidence={bs.get('confidence')}, "
              f"sampling uncertainty ~{bs.get('uncertainty_ms')} ms).")
            A(f"- Window creation observed at {fmt_s(self.rel_ms(self.window_analysis.get('window_created_observed_ns')))}; "
              f"first sustained non-black frame at {fmt_s(self.rel_ms(self.window_analysis.get('first_sustained_nonblack_frame_ns')))}.")
        else:
            A(f"- Black-screen duration is unresolved: {bs.get('note') or 'pixel observation unavailable'}.")
        A("- Evidence overlapping the black-screen interval (only what this capture actually measured):")
        if ms["S09"]["status"] == "resolved":
            A(f"  - First GPU Present event at {fmt_s(ms['S09']['t_ms_from_s00'])} ({ms['S09']['confidence']}).")
        else:
            A("  - First GPU Present event: unresolved (no graphics ETW events).")
        if self.etw_samples.get("sample_count"):
            _cov = self.etw_samples['stack_coverage_fraction'] or 0.0
            _fb = self.etw_samples.get('ip_only_fallback_fraction') or 0.0
            _sc = (self.etw_meta or {}).get("stack_coverage") or {}
            A(f"  - Native CPU sampling: {self.etw_samples['sample_count']} samples "
              f"({self.etw_samples['samples_with_stack']} with captured stacks, stack coverage "
              f"{_cov * 100:.2f}%; {self.etw_samples.get('ip_only_fallback_samples', 0)} "
              f"instruction-pointer-only fallback samples, {_fb * 100:.2f}%; "
              f"CSwitch stack coverage {(_sc.get('cswitch_with_stack') or 0)}/{(_sc.get('cswitch_total') or 0)} "
              f"({(_sc.get('cswitch_stack_fraction') or 0.0) * 100:.2f}%); "
              f"frame resolution {self.etw_samples['frame_resolution_fraction']}).")
            black_win = None
            if self.window_analysis.get("first_sustained_nonblack_frame_ns") and self.window_analysis.get("window_created_observed_ns"):
                black_win = (self.window_analysis["window_created_observed_ns"], self.window_analysis["first_sustained_nonblack_frame_ns"])
            in_black = []
            for f in self.etw_samples["functions"][:30]:
                if black_win:
                    # approximate function activity during black window by samples? per-function time not stored;
                    # main-thread samples total is available but not time-sliced.  Report phases instead.
                    pass
            if black_win and self.proc_analysis.get("phases"):
                A("  - Process CPU by phase within/around the black-screen interval: " + "; ".join(
                    f"{k}: {v['avg_cores_used']} cores" for k, v in self.proc_analysis["phases"].items()))
        if ms["S04"]["status"] == "resolved" and ms["S05"]["status"] == "resolved":
            A(f"  - UE4SS lifecycle window: S04 {fmt_s(ms['S04']['t_ms_from_s00'])} -> S05 {fmt_s(ms['S05']['t_ms_from_s00'])} "
              f"({ms['S04']['confidence']}/{ms['S05']['confidence']}).")
        if self.window_analysis.get("available"):
            A(f"  - Pixel transitions during startup: " + (", ".join(
                f"{t['from']}->{t['to']} @ {fmt_s(self.rel_ms(t['t_ns']))}" for t in self.window_analysis.get("transitions", [])[:8]) or "none observed"))
        A("- Interpretation: see the ranked candidates and native hotspots below. Any statement about what is executing "
          "inside the black interval requires ETW sampled stacks or the thread/file evidence listed here; otherwise it remains unresolved.")
        A("")
        A("### 2. Which operations account for most of the delay?")
        if self.candidates:
            A("| Rank | Candidate | Category | Measured/estimated contribution | Confidence | Overlap group |")
            A("|---:|---|---|---:|---|---|")
            for i, c in enumerate(self.candidates[:12], 1):
                A(f"| {i} | {c['title']} | {c['category']} | {fmt_s(c.get('measured_contribution_ms'))} | {c['confidence']} | {c.get('overlap_group')} |")
        else:
            A("- No candidate could be quantified from this capture.")
        A("")
        A("### 3. Which dependencies prevent the main menu from appearing earlier?")
        cp = self.critical_path
        A(f"- Observed milestone chain: {' -> '.join(cp.get('observed_milestone_chain') or []) or 'unavailable'}")
        A(f"- Largest resolved milestone gap: `{cp.get('largest_resolved_gap')}`")
        if cp.get("wake_dependencies"):
            A("- Observed wake dependencies (ETW ReadyThread -> CPU-running waker thread inference):")
            for d in cp["wake_dependencies"][:10]:
                A(f"  - tid {d['waker_tid']} woke tid {d['waiter_tid']} ({d['count']} times, total wait {d['total_wait_ms']} ms)")
        else:
            A("- No ETW wake dependencies observed/available; threads may contain unresolved waits.")
        if cp.get("blocking_functions_top"):
            A("- Top blocking stack sites (CSwitch stack): " + "; ".join(
                f"{b['function']} ({b['blocked_ms']} ms, n={b['blocked_count']})" for b in cp["blocking_functions_top"][:5]))
        A("")
        A("### 4. How much overhead comes from UE4SS and individual mods?")
        mo = summary["mod_overhead"]
        A(f"- UE4SS first log line at {fmt_s(mo.get('ue4ss_first_log_ms'))} (clock: {mo.get('ue4ss_log_clock_basis')}).")
        A(f"- UE4SS startup/signature window (first log line -> first 'Starting mods'): "
          f"**{fmt_s(mo.get('ue4ss_signature_and_setup_window_ms'))}** (inferred from log gap).")
        A(f"- First log line -> latest observed mod start / probe_loaded: **{fmt_s(mo.get('ue4ss_first_log_to_mods_loaded_ms'))}** (upper bound).")
        A(f"- First log line -> first game-thread dispatch: {fmt_s(mo.get('ue4ss_first_log_to_game_thread_dispatch_ms'))} "
          f"(includes engine busy period; not UE4SS overhead alone).")
        A(f"- Probe overhead: `{json.dumps(mo.get('probe_overhead'))}`")
        logmods = [x for x in mo.get("per_mod", []) if x.get("start_kind") in ("lua_mod", "enabled_mod")]
        if logmods:
            A("")
            A("| Mod | Start (ms from S00) | Log gap to next mod start (upper bound, ms) | Kind |")
            A("|---|---:|---:|---|")
            for x in logmods:
                A(f"| {x['mod']} | {x.get('start_ms')} | {x.get('log_gap_ms_upper_bound')} | {x.get('start_kind')} |")
        else:
            A("- Per-mod timing unavailable (UE4SS log missing/stale or no mod start lines).")
        A("- Native/mod DLL image loads (ETW): " + (", ".join(
            f"{d['name']} @ {d['t_ms']} ms" for d in (self.ue4ss.get("ue4ss_and_mod_dll_image_loads") or [])[:12]) or "unavailable"))
        A("")
        A("### 5. Candidates for deferral, caching, parallelization or elimination")
        if self.candidates:
            for i, c in enumerate(self.candidates[:15], 1):
                A(f"{i}. **{c['title']}** — contribution {fmt_s(c.get('measured_contribution_ms'))}, confidence `{c['confidence']}`, "
                  f"potential savings {json.dumps(c.get('potential_savings_ms'))}, deferrable `{c.get('deferrable')}`, "
                  f"dependencies `{c.get('dependencies')}`, risk `{c.get('implementation_risk')}`.")
                A(f"   - Evidence: {c.get('evidence')}")
                if c.get("evidence_refs"):
                    A(f"   - Refs: {', '.join(c['evidence_refs'])}")
        else:
            A("- No evidence-backed candidates; collect an elevated capture with ETW.")
        A("- Candidates are NOT confirmed bottlenecks or approved optimizations. They require targeted experiments/static analysis.")
        A("")
        A("## Startup milestones")
        A("")
        A("| Milestone | Meaning | Status | Time from S00 | UTC | Confidence | Source / basis |")
        A("|---|---|---|---:|---|---|---|")
        for mid in [f"S{i:02d}" for i in range(16)]:
            x = ms[mid]
            A(f"| {mid} | {x['name']} | {x['status']} | {fmt_s(x.get('t_ms_from_s00'))} | {x.get('time_utc') or ''} | "
              f"{x['confidence']} | {x.get('source') or ''}: {x.get('basis') or x.get('note') or ''} |")
        A("")
        A("Milestone caveats: S01/S02/S03 are not directly instrumented and remain unresolved unless explicitly evidenced; "
          "S04/S05 are inferred from UE4SS log/probe dispatch; S06-S08 and S11-S14 are inferred from object presence or sampled pixels; "
          "S15 requires a user-observed marker because no native input-acceptance observation exists.")
        A("")
        A("## Native hotspots (statistical ETW CPU sampling)")
        A("")
        if self.etw_samples.get("sample_count"):
            _cov = self.etw_samples['stack_coverage_fraction'] or 0.0
            _fb = self.etw_samples.get('ip_only_fallback_fraction') or 0.0
            _sc = (self.etw_meta or {}).get("stack_coverage") or {}
            A(f"- Samples: {self.etw_samples['sample_count']} (weight {self.etw_samples['sample_weight']}), "
              f"captured-stack coverage {self.etw_samples['samples_with_stack']}/{self.etw_samples['sample_count']} "
              f"({_cov * 100:.2f}%), instruction-pointer-only fallback "
              f"{self.etw_samples.get('ip_only_fallback_samples', 0)} ({_fb * 100:.2f}%), "
              f"frame resolution {self.etw_samples['frame_resolution_fraction']}, estimated CPU base "
              f"{self.etw_samples['estimated_cpu_ms_used']} ms.")
            A(f"- CSwitch stack coverage: {_sc.get('cswitch_with_stack')}/{_sc.get('cswitch_total')} "
              f"({((_sc.get('cswitch_stack_fraction') or 0.0) * 100):.2f}%).")
            A("")
            A("| Function | RVA range | Inclusive % | Exclusive % | Est. excl. CPU ms | Main-thread samples | Module |")
            A("|---|---|---:|---:|---:|---:|---|")
            for f in self.etw_samples["functions"][:20]:
                A(f"| `{f['label']}` | {'-'.join(hex(v) for v in (f.get('function_range') or [])) or 'module-level'} | "
                  f"{f['inclusive_pct']} | {f['exclusive_pct']} | {f.get('estimated_cpu_ms_exclusive')} | "
                  f"{f.get('main_thread_samples')} | {f['module']} |")
            A("")
            A("Top callers/callees for the top 5 functions are in `analysis_bundle/hotspot_functions.json` and `hotspot_stacks.json`.")
        else:
            A(f"- Unavailable: {summary['etw_event_loss'].get('wpr')} / {summary['etw_event_loss'].get('extract_status')}")
        A("")
        A("## Thread accounting and waits")
        A("")
        ta = summary["thread_accounting"]
        A(f"- Main-thread candidate: `{ta.get('main_thread_candidate')}` (confidence `{(ta.get('identification') or {}).get('confidence')}`)")
        if ta.get("identification"):
            A(f"- Identification evidence: `{json.dumps((ta['identification']).get('evidence'), ensure_ascii=False)[:1500]}`")
        if ta.get("available"):
            A(f"- Main thread totals (ms): `{json.dumps(ta.get('main_thread_totals_ms'))}`")
            A(f"- CSwitch events: {ta.get('etw_cswitch_events')}, ReadyThread events: {ta.get('etw_ready_events')}, wake dependencies: {ta.get('wake_dependency_count')}")
            A(f"- Thread identity model: `{ta.get('thread_identity_model')}`; threads with reused TIDs: `{ta.get('tid_reuse_detected')}`")
            wpr = ta.get("wait_phase_reconciliation") or {}
            if wpr:
                A(f"- Wait/phase reconciliation: accounted blocked {wpr.get('main_blocked_accounted_ms')} ms vs direct clipped waits "
                  f"{wpr.get('main_direct_wait_clipped_ms')} ms (delta {wpr.get('delta_ms')} ms)")
            A("")
            A("| Phase | running ms | ready ms | blocked ms | unknown ms |")
            A("|---|---:|---:|---:|---:|")
            for ph, d in (ta.get("phase_accounting") or {}).items():
                A(f"| {ph} | {d.get('running', 0)} | {d.get('ready', 0)} | {d.get('blocked', 0)} | {d.get('unknown', 0)} |")
            A("")
            A("| Phase | main blocked accounted ms | main direct clipped waits ms | delta ms |")
            A("|---|---:|---:|---:|")
            for r in (wpr.get("phases") or []):
                A(f"| {r.get('phase')} | {r.get('main_blocked_accounted_ms')} | {r.get('main_direct_wait_clipped_ms')} | {r.get('delta_ms')} |")
        else:
            A(f"- ETW thread state accounting unavailable: {self.etw_threads.get('reason')}. Per-thread CPU sampling deltas are in `thread_waits.json`; "
              "ready/blocked time is unknown (not inferred from process-wide CPU).")
        A("- Process CPU / phase utilization:")
        for ph, d in (self.proc_analysis.get("phases") or {}).items():
            A(f"  - {ph}: {d['wall_ms']} ms wall, {d['process_cpu_s_estimated']} s CPU, {d['avg_cores_used']} cores avg ({d['avg_pct_of_logical_cpus']}% of logical CPUs)")
        A("")
        A("## File and asset activity")
        A("")
        if self.etw_files.get("available"):
            s = self.etw_files["summary"]
            A(f"- Opens {s['file_creates']}, reads {s['read_ops']} ({s['read_bytes'] / 1048576:.1f} MiB), "
              f"writes {s['write_ops']} ({s['write_bytes'] / 1048576:.1f} MiB), unique paths {s['unique_paths']}, "
              f"small(<=4KiB) reads {s['small_read_ops']}, repeated range entries {s['repeated_range_entries']}.")
            A(f"- Hard faults {s['hard_faults_count']} ({s['hard_faults_bytes'] / 1048576:.1f} MiB), minor page faults {s['minor_page_faults_count']}, "
              f"disk events matched {s['disk_events_relevant']} ({s['disk_bytes'] / 1048576:.1f} MiB, service sum {s['disk_service_ms_sum']} ms).")
            A("")
            A("| Class | Files | Opens | Read ops | Read MiB | Small reads |")
            A("|---|---:|---:|---:|---:|---:|")
            for k, c in self.etw_files["classes"].items():
                A(f"| {k} | {c['files']} | {c['open_count']} | {c['read_ops']} | {c['read_bytes'] / 1048576:.1f} | {c['small_read_ops']} |")
            A("")
            A("Largest files by bytes read: " + "; ".join(
                f"{Path(f['path']).name} ({f['read_bytes'] / 1048576:.1f} MiB)" for f in self.etw_files["top_files_by_bytes"][:8]))
        else:
            A(f"- Unavailable: {self.etw_files.get('reason')}")
        A("")
        A("## UE4SS / mod overhead")
        A("")
        A(f"- UE4SS log available: {self.ue4ss.get('log_available')} (stale={self.ue4ss.get('log_stale')}, note={self.ue4ss.get('note')})")
        A(f"- UE4SS first log line -> first game-thread dispatch: {fmt_s(self.ue4ss.get('ue4ss_first_log_to_game_thread_dispatch_ms'))} "
          f"(includes engine busy period)")
        A(f"- UE4SS first log line -> latest mod start / probe_loaded: {fmt_s(self.ue4ss.get('ue4ss_first_log_to_mods_loaded_ms'))}")
        A(f"- UE4SS startup/signature window: {fmt_s(self.ue4ss.get('signature_and_setup_window_ms'))}")
        A(f"- Mod start span: `{json.dumps(self.ue4ss.get('mod_start_span'))}`")
        A(f"- Probe overhead: `{json.dumps(self.probe.get('overhead'))}`")
        A("- Per-mod attribution, DLL image loads and limitations are in `mod_startup.json`.")
        A("")
        A("## Evidence quality, limitations and unresolved items")
        A("")
        for g in summary.get("evidence_gaps", []):
            A(f"- {g}")
        for lim in [
            "No native function hooks or gameplay/startup modifications were installed by this profiler.",
            "Hotspot durations are statistical CPU sampling estimates, not measured per-invocation durations.",
            "Function boundaries are PE exception-directory ranges; names are `module!sub_RVA`, never invented symbol names.",
            "WPR requires elevation; if the launcher was not elevated, ETW (CPU sampling, CSwitch, FileIO, GPU present) is unavailable.",
            "UE4SS log timestamps are local wall time converted using the analysis machine timezone.",
            "Pixel observation is ~4 Hz GDI capture; it measures luminance, not UI identity, and may fail on protected surfaces.",
            "A GPU present event does not prove a visible non-black frame; pixel and present evidence are kept separate.",
        ]:
            A(f"- {lim}")
        A("")
        A(f"Analysis bundle: `{self.run_dir / 'analysis_bundle'}`")
        A("")
        return "\n".join(L)

    def write_bundle_and_reports(self, summary: dict):
        rd = self.run_dir
        bdir = rd / "analysis_bundle"
        bdir.mkdir(parents=True, exist_ok=True)
        ms = self.milestones
        observations = self.collect_observations()
        report = self.generate_report(summary)
        atomic_write_text(rd / RUN_FILES["report"], report)
        atomic_write_text(bdir / BUNDLE_FILES["report"], report)
        self._wj(bdir / BUNDLE_FILES["summary"], summary)
        # startup_timeline.json
        timeline = {
            "schema_version": 1, "anchor_s00": summary["anchor_s00"], "stop_utc_ns": self.stop_ns,
            "milestones": [ms[f"S{i:02d}"] for i in range(16)],
            "observations": observations,
            "phases": [{"name": n, "start_ms": self.rel_ms(a), "end_ms": self.rel_ms(b), "duration_ms": round((b - a) / 1e6, 3)}
                       for n, a, b in self.phase_list],
        }
        self._wj(bdir / BUNDLE_FILES["startup_timeline"], timeline)
        # hotspot_functions.json + hotspot_stacks.json
        top_n = 80
        hf = {
            "source": "etw_sampled_profile_with_stackwalk",
            "sample_count": self.etw_samples["sample_count"],
            "sample_weight": self.etw_samples["sample_weight"],
            "stack_coverage": summary["etw_event_loss"].get("sample_stack_coverage"),
            "frame_resolution_fraction": self.etw_samples.get("frame_resolution_fraction"),
            "estimated_cpu_ms_used": self.etw_samples.get("estimated_cpu_ms_used"),
            "functions": self.etw_samples["functions"][:top_n],
        }
        self._wj(bdir / BUNDLE_FILES["hotspot_functions"], hf)
        hs = {
            "note": "Representative resolved stacks for top functions (leaf first) and bounded raw stack records (absolute addresses); "
                    "address-to-RVA resolution uses images valid at event time",
            "stack_coverage": self.etw_samples.get("stack_coverage_fraction"),
            "representative_stacks": {f["key"]: {"label": f["label"], "rva_range": f.get("function_range"),
                                                 "stacks": f.get("representative_stacks", [])}
                                      for f in self.etw_samples["functions"][:30]},
            "raw_stack_records_sample": self.etw_samples.get("stack_records", [])[:120],
            "unresolved_leaf_samples": self.etw_samples.get("leaf_unresolved_samples"),
        }
        self._wj(bdir / BUNDLE_FILES["hotspot_stacks"], hs)
        # blocking_functions.json
        bf = {
            "source": "etw_cswitch_and_readythread",
            "available": self.etw_threads.get("available", False),
            "reason": self.etw_threads.get("reason") if not self.etw_threads.get("available") else None,
            "main_thread_candidate": self.main_thread,
            "blocking_functions": self.etw_threads.get("blocking_functions", [])[:80],
            "top_waits": sorted(self.etw_threads.get("waits", []), key=lambda w: -float(w.get("duration_ms") or 0))[:120],
            "phase_accounting_main_thread": self.etw_threads.get("main_thread_phases_ms", {}),
            "limitations": self.etw_threads.get("limitations", []),
        }
        self._wj(bdir / BUNDLE_FILES["blocking_functions"], bf)
        # thread_dependencies.json
        td = {
            "main_thread_identification": self.main_thread_evidence,
            "main_thread_totals_ms": self.etw_threads.get("main_thread_totals_ms", {}),
            "main_thread_phases_ms": self.etw_threads.get("main_thread_phases_ms", {}),
            "threads": self.etw_threads.get("threads", [])[:120],
            "wake_dependencies": self.etw_threads.get("dependencies", [])[:120],
            "thread_cpu_sampler": self.thread_cpu_analysis,
            "limitations": self.etw_threads.get("limitations", []) + [
                "Waker attribution assumes the CPU's running thread at the ReadyThread timestamp is the waker"
            ],
        }
        self._wj(bdir / BUNDLE_FILES["thread_dependencies"], td)
        # repeated_io.json
        ri = {
            "summary": self.etw_files.get("summary"),
            "classes": self.etw_files.get("classes"),
            "repeated_ranges_top": self.etw_files.get("repeated_ranges_top", [])[:80],
            "repeated_opens_top": self.etw_files.get("repeated_opens_top", [])[:60],
            "top_small_read_files": self.etw_files.get("top_files_by_small_reads", [])[:30],
            "slow_disk_operations": self.etw_files.get("slow_disk_operations", [])[:40],
            "top_files_by_bytes": self.etw_files.get("top_files_by_bytes", [])[:60],
            "hard_faults": self.etw_files.get("hard_faults"),
            "limitations": self.etw_files.get("limitations", []),
        }
        self._wj(bdir / BUNDLE_FILES["repeated_io"], ri)
        # resident_data_candidates.json
        data_events = [e for e in self.probe.get("object_first_seen", []) if (e.get("data") or {}).get("group") == "data"]
        rdc = {
            "status": "observations_only",
            "observed_data_object_classes": [{
                "class": (e.get("data") or {}).get("class"), "first_seen_ms": self.rel_ms(e.get("utc_ns")),
                "first_seen_utc": iso(e.get("utc_ns")), "probe_event_seq": e.get("seq"),
                "note": (e.get("data") or {}).get("note", "")} for e in data_events],
            "static_context_from_local_sdk_dump": [
                {"class": "UEndDataObjectBase", "base": "UMemoryMappedAsset",
                 "source": "ue4ss/CXXHeaderDump/EndDataObject.hpp (offline inspection; local SDK dump not committed)",
                 "implication": "data objects derive from a memory-mapped asset base; eager initialization/deferral is a candidate to verify, not a finding"},
            ],
            "early_large_container_reads": self._large_reads_before_menu(self.etw_files)[:20],
            "candidate_questions": [
                "Are UEndDataObject* instances resident/initialized before the main menu?",
                "Does any EndDataObject* initialization block the game thread before S14?",
                "Can any data-object initialization be deferred until after main-menu visibility/input?",
            ],
            "limitations": [
                "Probe object visibility only proves an instance existed; it does not measure initialization duration or whether it was on the critical path",
                "No UObject enumeration or SDK parsing is performed during startup",
            ],
        }
        self._wj(bdir / BUNDLE_FILES["resident_data_candidates"], rdc)
        # milestone_evidence.json
        me = {
            "anchor": summary["anchor_s00"],
            "milestones": {mid: ms[mid] for mid in ms},
            "unresolved": self.unresolved,
            "separate_observations": observations,
            "semantics_reminders": [
                "launcher invocation is not process creation",
                "first thread creation is not executable entry",
                "StartupProbe loading is not UE4SS initialization beginning",
                "StartupProbe initialization is not UE4SS initialization completion",
                "UObject existence does not prove subsystem initialization completion",
                "widget existence does not prove visibility; visibility does not prove input acceptance",
                "GPU presentation does not prove a non-black frame",
            ],
        }
        self._wj(bdir / BUNDLE_FILES["milestone_evidence"], me)
        # reverse_engineering_targets.json
        ret = self.build_re_targets()
        self._wj(bdir / BUNDLE_FILES["reverse_engineering_targets"], ret)

    def build_re_targets(self):
        targets = []
        blocking_by_key = {}
        for b in self.etw_threads.get("blocking_functions", []):
            blocking_by_key[b["function"]] = b
        for f in self.etw_samples.get("functions", [])[:60]:
            if not f.get("function_rva") and "module_level" in f.get("label", ""):
                # module-wide fallback without PE bounds is not an actionable function target
                continue
            if f.get("inclusive_samples", 0) <= 0 and f.get("exclusive_samples", 0) <= 0:
                continue
            label = f["label"]
            blk = blocking_by_key.get(label)
            # file ops on threads that used the function (rough correlation, explicitly flagged)
            tids = [t["tid"] for t in f.get("threads", [])[:3]]
            file_total = 0
            for fo in self.etw_files.get("top_files_by_bytes", []):
                for t in fo.get("threads", []):
                    if t["tid"] in tids:
                        file_total += fo.get("read_bytes", 0)
                        break
            target = {
                "rank_basis": "inclusive samples, exclusive samples, blocking time",
                "label": label, "module": f["module"], "function_rva": f.get("function_rva"),
                "function_rva_hex": f.get("function_rva_hex"), "function_range": f.get("function_range"),
                "inclusive_samples": f["inclusive_samples"], "exclusive_samples": f["exclusive_samples"],
                "inclusive_pct": f["inclusive_pct"], "exclusive_pct": f["exclusive_pct"],
                "estimated_cpu_ms_exclusive": f.get("estimated_cpu_ms_exclusive"),
                "estimated_cpu_ms_inclusive": f.get("estimated_cpu_ms_inclusive"),
                "cpu_ms_source": f.get("cpu_ms_source"),
                "threads": f.get("threads"), "phases": f.get("phases"),
                "common_callers": f.get("common_callers"), "common_callees": f.get("common_callees"),
                "representative_stacks": f.get("representative_stacks", [])[:3],
                "blocking": ({"blocked_count": blk["blocked_count"], "blocked_ms": blk["blocked_ms"],
                              "main_thread_blocked_ms": blk.get("main_thread_blocked_ms"),
                              "max_thread_blocked_ms": blk.get("max_thread_blocked_ms"),
                              "wait_reasons": blk.get("wait_reasons")} if blk else None),
                "related_file_ops_note": {
                    "correlated_threads": tids,
                    "read_bytes_on_same_threads": file_total,
                    "basis": "rough thread-level correlation only; not proof that these file operations are inside this function",
                },
                "confidence": "statistical_sampling_and_pe_bounds_no_pdb",
                "evidence_refs": ["hotspot_functions.json", "hotspot_stacks.json", "blocking_functions.json", "thread_dependencies.json"],
                "suggested_static_analysis_steps": [
                    "Inspect function entry and prologue at function_rva in the pinned executable",
                    "Find xrefs/callers using common_callers RVAs and PE call sites",
                    "Check strings/imports referenced by the function for subsystem identity",
                    "Correlate function active phase with milestone evidence before forming a deferral hypothesis",
                ],
            }
            if self.disassemble and f.get("function_rva") is not None and f.get("module") == os.path.basename(self.exe_path or "").lower():
                target["bounded_disassembly"] = self._disassemble(f["function_rva"], f.get("function_end"))
            targets.append(target)
        return {
            "source": "ETW sampled stacks resolved with PE exception-directory function boundaries (no PDB symbols)",
            "address_semantics": "function_rva is an RVA in the module named in 'module' (ASLR-independent)",
            "function_count": len(targets),
            "targets": targets,
            "next_steps": [
                "Start with targets whose exclusive samples are high and whose phases overlap S00..S14",
                "Use blocking_functions.json for functions with observed CSwitch wait stacks",
                "Do not treat statistical sample counts as exact invocation durations",
            ],
        }

    def _disassemble(self, rva: int, end: int | None, max_bytes: int = 256):
        try:
            import capstone
            from .pe import PEFile
            pe = PEFile(self.exe_path)
            n = min(max_bytes, (end or (rva + max_bytes)) - rva)
            code = pe.read(rva, n)
            md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
            ins = []
            for insn in md.disasm(code, self.exe_preferred_base + rva if hasattr(self, "exe_preferred_base") else rva):
                ins.append(f"{insn.address:#x}: {insn.mnemonic} {insn.op_str}")
                if len(ins) >= 40:
                    break
            return {"note": "bounded offline disassembly of first instructions (address base may be RVA); not a full function dump",
                    "bytes": code[:min(len(code), 64)].hex(), "instructions": ins}
        except Exception as e:
            return {"error": f"{type(e).__name__}: {e}"}


# ---------------------------------------------------------------------------
# Entry points
# ---------------------------------------------------------------------------
def analyze_run(run_dir: str | os.PathLike, disassemble: int = 0, quiet: bool = False,
                progress: Progress | None = None) -> dict:
    run_dir = Path(run_dir).resolve()
    t0 = time.perf_counter()
    pg = progress or Progress(run_dir / RUN_FILES.get("progress", "analysis_progress.json"), quiet=quiet)
    try:
        a = StartupAnalyzer(run_dir, disassemble=disassemble)
        # 1) event ingestion: stream JSONL once into compact columns.
        if a.etw_path.exists():
            try:
                total_bytes = a.etw_path.stat().st_size
            except OSError:
                total_bytes = None
            pg.begin("event_ingestion", total=total_bytes, unit="bytes")
            a.etw_dataset = ingest_jsonl(a.etw_path, a.pid, progress=pg)
            pg.end("event_ingestion", events=a.etw_dataset.total_events,
                   extra={"invalid_lines": a.etw_dataset.invalid_lines,
                          "source_mb": round(a.etw_dataset.source_bytes / 1048576.0, 1)})
        else:
            a.etw_dataset = EtwDataset()
            pg.begin("event_ingestion", total=0, unit="bytes")
            pg.end("event_ingestion", events=0, extra={"note": "etw_events.jsonl not present"})

        # 2) process/image mapping: build indexed span registry (PE parsed lazily).
        pg.begin("process_and_image_mapping", total=len(a.etw_dataset.images), unit="images")
        registry = a.get_registry()
        pg.end("process_and_image_mapping", events=len(a.etw_dataset.images),
               extra={"spans": len(registry._spans), "image_times": len(registry._image_times),
                      "pe_cached": len(registry._pe_cache)})

        a.compute_anchors()
        a.window_analysis = analyze_window(a.window_timeline, a.window_summary, a.manifest)
        a.gpu = analyze_gpu(a.etw_dataset, a.pid)
        a.analyze_process_samples()
        a.analyze_thread_cpu_samples(a.window_analysis)
        a.analyze_ue4ss_and_probe()
        # Preliminary main thread from window owner + thread CPU samples.
        a.identify_main_thread(a.window_analysis, None)

        # 3) milestone correlation (probe + log + window + image/file evidence).
        pg.begin("milestone_correlation", total=len(a.etw_dataset.images) + len(a.probe_events), unit="items")
        a.resolve_milestones(a.window_analysis, a.gpu)
        resolved_milestones = sum(1 for m in a.milestones.values() if m.get("status") == "resolved")
        pg.end("milestone_correlation", events=len(a.etw_dataset.images) + len(a.probe_events),
               extra={"resolved_milestones": resolved_milestones, "phases": len(a.phase_list)})
        # Recompute process phase utilization now that final phases exist.
        a.analyze_process_samples()

        # 4-7) native stack aggregation, thread accounting, wait dependencies, files.
        a.analyze_etw_native(progress=pg)
        # Main-thread identification was refined inside analyze_etw_native using ETW
        # samples before thread accounting; state-machine output already covers all threads.
        a.reselect_main_thread_accounting(a.main_thread)

        pg.begin("critical_path_construction")
        a.build_metrics()
        a.mod_startup = a.build_mod_startup()
        a.write_outputs()
        a.build_critical_path_and_candidates()
        pg.end("critical_path_construction", extra={"candidates": len(a.candidates)})

        # 8) reports and bundle (all writes atomic).
        pg.begin("report_generation", extra={"bundle_files": len(BUNDLE_FILES)})
        summary = a.build_summary()
        perf = pg.performance()
        perf["target_seconds"] = 120
        summary["analysis_performance"] = perf
        summary["analysis_performance_stages_note"] = (
            "event_ingestion streams etw_events.jsonl once; no ETL re-extraction or game relaunch")
        a.write_bundle_and_reports(summary)
        atomic_write_json(run_dir / RUN_FILES["summary"], summary)
        a._wj(run_dir / RUN_FILES["critical_path"], a.critical_path)
        pg.end("report_generation", extra={"bundle_files": len(BUNDLE_FILES)})
        pg.finish()
        total_actual = round(time.perf_counter() - t0, 2)
        summary["analysis_seconds"] = total_actual
        summary["analysis_performance"].update(pg.performance())
        summary["analysis_performance"]["total_analysis_seconds"] = total_actual
        summary["analysis_performance"]["met_120s_target"] = bool(total_actual <= 120.0)
        atomic_write_json(run_dir / RUN_FILES["summary"], summary)
        a._wj(run_dir / "analysis_bundle" / BUNDLE_FILES["summary"], summary)
        summary["analysis_seconds"] = total_actual
        if not quiet:
            perf_s = summary["analysis_performance"]
            print(f"analyzed {run_dir.name}: status={summary['status']} unresolved={len(summary['unresolved'])} "
                  f"({total_actual}s, peak_rss={perf_s.get('peak_rss_mb')}MiB, met_120s={perf_s.get('met_120s_target')})")
        return summary
    except Exception as e:
        pg.fail(f"{type(e).__name__}: {e}")
        raise


def atomic_write_text(path: Path, text: str):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    with open(tmp, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
    os.replace(tmp, path)


def atomic_write_json(path: Path, obj):
    path = Path(path)
    atomic_write_text(path, json.dumps(obj, indent=2, ensure_ascii=False) + "\n")


def find_latest_run(root: Path) -> Path | None:
    if not root.is_dir():
        return None
    cands = []
    for d in root.iterdir():
        if not d.is_dir():
            continue
        marker = d / RUN_FILES["etw_events"]
        if not marker.exists():
            marker = d / RUN_FILES["manifest"]
        if marker.exists():
            cands.append((marker.stat().st_mtime, d))
    if not cands:
        return None
    cands.sort(key=lambda x: (x[0], x[1].name), reverse=True)
    return cands[0][1]


def main(argv=None):
    p = argparse.ArgumentParser(description="Analyze a RebirthStartupProbe capture run offline (no elevation required)")
    p.add_argument("--run", default=None, help="capture run directory")
    p.add_argument("--latest", action="store_true", help="analyze the newest capture run under captures/startup")
    p.add_argument("--captures-root", default=None, help="root used by --latest (default: <repo>/captures/startup)")
    p.add_argument("--disassemble", type=int, default=0, help="optional bounded disassembly count for top RE targets (default off)")
    p.add_argument("--quiet", action="store_true")
    a = p.parse_args(argv)
    if a.run:
        run_dir = Path(a.run).resolve()
    else:
        root = Path(a.captures_root).resolve() if a.captures_root else (Path(__file__).resolve().parents[2] / "captures" / "startup")
        run_dir = find_latest_run(root)
        if run_dir is None:
            print(f"No capture run with manifest/etw_events found under {root}")
            return 2
        if not a.quiet:
            print(f"[startup-analysis] latest run: {run_dir}", flush=True)
    if not run_dir.is_dir() or not (run_dir / RUN_FILES["manifest"]).exists():
        print(f"Not a capture run directory: {run_dir}")
        return 2
    s = analyze_run(run_dir, disassemble=a.disassemble, quiet=a.quiet)
    print(f"Run: {s['run_id']} status={s['status']}")
    print(f"Report: {run_dir / RUN_FILES['report']}")
    print(f"Bundle: {run_dir / 'analysis_bundle'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

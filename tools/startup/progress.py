"""Stage progress reporting and analysis performance accounting.

Prints at most once per second per stage, and atomically writes
`analysis_progress.json` so partial analysis state is visible even if a later
stage fails.  Also provides bounded-overhead RSS measurement (no psutil needed).
"""
from __future__ import annotations

import ctypes
import json
import os
import tempfile
import time
from pathlib import Path

try:
    _k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _psapi = ctypes.WinDLL("psapi", use_last_error=True)

    class _PMC(ctypes.Structure):
        _fields_ = [
            ("cb", ctypes.c_uint32), ("PageFaultCount", ctypes.c_uint32),
            ("PeakWorkingSetSize", ctypes.c_size_t), ("WorkingSetSize", ctypes.c_size_t),
            ("QuotaPeakPagedPoolUsage", ctypes.c_size_t), ("QuotaPagedPoolUsage", ctypes.c_size_t),
            ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t), ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
            ("PagefileUsage", ctypes.c_size_t), ("PeakPagefileUsage", ctypes.c_size_t),
        ]

    _k32.GetCurrentProcess.restype = ctypes.c_void_p
    _psapi.GetProcessMemoryInfo.argtypes = [ctypes.c_void_p, ctypes.POINTER(_PMC), ctypes.c_uint32]
    _psapi.GetProcessMemoryInfo.restype = ctypes.c_int
except Exception:  # pragma: no cover - non-Windows fallback
    _psapi = None

try:
    import resource as _resource
except Exception:
    _resource = None


def rss_mb() -> float:
    if _psapi is not None:
        try:
            pmc = _PMC()
            pmc.cb = ctypes.sizeof(pmc)
            if _psapi.GetProcessMemoryInfo(_k32.GetCurrentProcess(), ctypes.byref(pmc), pmc.cb):
                return round(pmc.WorkingSetSize / 1048576.0, 1)
        except Exception:
            pass
    if _resource is not None:
        try:
            return round(_resource.getrusage(_resource.RUSAGE_SELF).ru_maxrss / 1024.0, 1)
        except Exception:
            pass
    return 0.0


def _atomic_json(path: Path, obj) -> None:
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


class Progress:
    """Stage timer + throttled stdout progress + atomic JSON progress file."""

    def __init__(self, path: str | os.PathLike, quiet: bool = False):
        self.path = Path(path)
        self.quiet = quiet
        self.started_wall = time.time()
        self.started = time.perf_counter()
        self.stages: list[dict] = []
        self.current: dict | None = None
        self._last_print = 0.0
        self._last_flush = 0.0
        self._doc = {"schema_version": 1, "state": "running", "started_unix": self.started_wall,
                     "stages": [], "current_stage": None, "peak_rss_mb": rss_mb()}

    def _flush(self, force: bool = False):
        now = time.perf_counter()
        if not force and now - self._last_flush < 1.5:
            return
        self._last_flush = now
        rss = rss_mb()
        self._doc["peak_rss_mb"] = max(self._doc.get("peak_rss_mb", 0.0), rss)
        self._doc["elapsed_seconds"] = round(now - self.started, 3)
        self._doc["stages"] = self.stages
        if self.current:
            self._doc["current_stage"] = {k: v for k, v in self.current.items() if k != "_last_print"}
        _atomic_json(self.path, self._doc)

    def begin(self, stage: str, total: int | None = None, unit: str = "events", extra: dict | None = None):
        now = time.perf_counter()
        self.current = {"stage": stage, "status": "running", "started_seconds": round(now - self.started, 3),
                        "total": total, "processed": 0, "unit": unit}
        if extra:
            self.current.update(extra)
        self._last_print = 0.0
        if not self.quiet:
            print(f"[startup-analysis] {stage}: started", flush=True)
        self._flush(force=True)

    def tick(self, processed: int, total: int | None = None, extra: dict | None = None):
        if self.current is None:
            return
        self.current["processed"] = processed
        if total is not None:
            self.current["total"] = total
        now = time.perf_counter()
        if now - self._last_print >= 1.0:
            self._last_print = now
            overall = now - self.started
            stage_elapsed = now - self.started - self.current.get("started_seconds", 0.0)
            msg = self._format(processed, total, overall, extra, stage_elapsed=stage_elapsed)
            if not self.quiet:
                print(msg, flush=True)
            self._flush()

    @staticmethod
    def _format(processed, total, elapsed, extra=None, stage_elapsed=None):
        se = stage_elapsed if stage_elapsed is not None else elapsed
        if total and total > 0:
            pct = 100.0 * processed / total
            eta = ""
            if processed > 0 and se > 0:
                rate = processed / se
                if rate > 0:
                    remain = (total - processed) / rate
                    eta = f" stage_eta~{remain:.0f}s"
            s = f"  {processed:,}/{total:,} ({pct:.1f}%) elapsed={elapsed:.1f}s{eta}"
        else:
            s = f"  {processed:,} elapsed={elapsed:.1f}s"
        if extra:
            s += " " + " ".join(f"{k}={v}" for k, v in extra.items())
        return s

    def end(self, stage: str | None = None, events: int | None = None, extra: dict | None = None):
        now = time.perf_counter()
        cur = self.current or {"stage": stage or "unknown", "started_seconds": round(now - self.started, 3)}
        st = {k: v for k, v in cur.items() if k != "_last_print"}
        st["status"] = "done"
        st["finished_seconds"] = round(now - self.started, 3)
        st["seconds"] = round(now - self.started - cur.get("started_seconds", 0.0), 3)
        if events is not None:
            st["events_processed"] = events
        if extra:
            st.update(extra)
        st["peak_rss_mb"] = rss_mb()
        st.pop("_last_print", None)
        self.stages.append(st)
        if not self.quiet:
            extra_s = (" " + " ".join(f"{k}={v}" for k, v in extra.items())) if extra else ""
            print(f"[startup-analysis] {st['stage']}: done in {st['seconds']:.2f}s{extra_s} rss={st['peak_rss_mb']}MiB",
                  flush=True)
        self.current = None
        self._flush(force=True)

    def fail(self, error: str):
        self._doc["state"] = "failed"
        self._doc["error"] = error
        self._doc["elapsed_seconds"] = round(time.perf_counter() - self.started, 3)
        self._doc["stages"] = self.stages
        _atomic_json(self.path, self._doc)

    def finish(self):
        self._doc["state"] = "completed"
        self._doc["elapsed_seconds"] = round(time.perf_counter() - self.started, 3)
        self._doc["stages"] = self.stages
        self._doc["peak_rss_mb"] = max(self._doc.get("peak_rss_mb", 0.0), rss_mb())
        self._doc["current_stage"] = None
        _atomic_json(self.path, self._doc)

    def performance(self) -> dict:
        return {"total_seconds": round(time.perf_counter() - self.started, 3),
                "peak_rss_mb": self._doc.get("peak_rss_mb"),
                "stages": self.stages}

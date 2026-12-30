"""Streaming ingestion of extracted ETW JSONL into compact columnar structures.

One pass over the (potentially gigabyte) JSONL:
  * never retains all parsed event dicts,
  * keeps only classes needed for analysis in compact arrays/tuples,
  * filters GPU events to presentation candidates plus coarse counts,
  * stores stack addresses in flat `array('Q')` pools,
  * builds indexes: process start times, image loads, file-object paths.

The goal is O(N) ingestion with bounded memory so later stages can be O(N log N)
or better without holding millions of Python objects.
"""
from __future__ import annotations

import json
import os
import time
from array import array
from collections import Counter
from pathlib import Path

TARGET = 0

# ThreadState mapping observed in real TraceEvent output: "Wait", "Running",
# "Ready", "Unknown", "Standby", "Terminated" (plus numeric fallbacks).
STATE_CODES = {"unknown": 0, "blocked": 1, "ready": 2, "running": 3, "terminated": 4}
STATE_NAMES = ["unknown", "blocked", "ready", "running", "terminated"]

# KWAIT_REASON numeric fallbacks (TraceEvent sometimes emits enum numbers as strings).
KWAIT_NUMERIC = {
    0: "Executive", 1: "FreePage", 2: "PageIn", 3: "PoolAllocation", 4: "DelayExecution",
    5: "Suspended", 6: "UserRequest", 7: "WrExecutive", 8: "WrFreePage", 9: "WrPageIn",
    10: "WrPoolAllocation", 11: "WrDelayExecution", 12: "WrSuspended", 13: "WrUserRequest",
    14: "WrEventPair", 15: "WrQueue", 16: "WrLpcReceive", 17: "WrLpcReply", 18: "WrVirtualMemory",
    19: "WrPageOut", 20: "WrRendezvous", 21: "WrKeyedEvent", 22: "WrTerminated",
    23: "WrProcessInSwap", 24: "WrCpuRateControl", 25: "WrCalloutStack", 26: "WrKernel",
    27: "WrResource", 28: "WrPushLock", 29: "WrMutex", 30: "WrQuantumEnd", 31: "WrDispatchInt",
    32: "WrPreempted", 33: "WrYieldExecution", 34: "WrFastMutex", 35: "WrGuardedMutex",
    36: "WrRundown", 37: "WrAlertByThreadId", 38: "WrDeferredPreempt",
}


def _map_state(s) -> int:
    s = str(s or "").strip().lower()
    if s.startswith("wait"):
        return STATE_CODES["blocked"]
    if s in ("ready", "standby", "deferredready", "transition"):
        return STATE_CODES["ready"]
    if s == "running":
        return STATE_CODES["running"]
    if s == "terminated":
        return STATE_CODES["terminated"]
    return STATE_CODES["unknown"]


def _map_reason(s) -> str:
    s = str(s or "").strip()
    if s.isdigit():
        return KWAIT_NUMERIC.get(int(s), s)
    return s or "Unknown"


class EtwDataset:
    def __init__(self):
        self.counts = Counter()
        self.total_events = 0
        self.invalid_lines = 0
        self.source_bytes = 0
        self.first_event_ns = None
        self.last_event_ns = None
        self.target_pid = -1

        # Process / thread lifetimes (small).
        self.processes: list[dict] = []
        self.threads: list[dict] = []
        self.process_start_by_pid: dict[int, int] = {}
        self.process_stop_by_pid: dict[int, int] = {}
        self.thread_start_by_tid: dict[int, int] = {}
        self.thread_stop_by_tid: dict[int, int] = {}
        # Lifetime-aware thread identities for the target process.  A TID can be
        # reused after a ThreadStop, so each start/stop pair is its own lifetime.
        self.thread_lifetimes: list[dict] = []

        # Image loads (small; 852 in the real capture).
        self.images: list[dict] = []

        # Samples: columnar arrays + flat stack pool.
        self.sample_t = array("Q")
        self.sample_tid = array("i")
        self.sample_weight = array("d")
        self.sample_ip = array("Q")
        self.sample_off = array("I")
        self.sample_len = array("I")
        self.sample_pool = array("Q")
        self.sample_sorted = True
        self._last_sample_t = -1

        # CSwitch: columnar arrays + flat stack pool (only blocked target-thread
        # switch-outs retain stacks; other stacks are irrelevant to wait analysis).
        self.cs_t = array("Q")
        self.cs_cpu = array("h")
        self.cs_old_tid = array("i")
        self.cs_old_pid = array("i")
        self.cs_new_tid = array("i")
        self.cs_new_pid = array("i")
        self.cs_state = array("B")
        self.cs_reason = array("H")
        self.cs_off = array("I")
        self.cs_len = array("I")
        self.cs_pool = array("Q")
        self.reason_names: list[str] = ["Unknown"]
        self.reason_index: dict[str, int] = {"Unknown": 0}
        self.cs_sorted = True
        self._last_cs_t = -1
        self.cs_old_target_count = 0
        self.cs_blocked_target_count = 0
        self.cs_blocked_with_stack = 0

        # ReadyThread (only events awakened within target pid are extracted).
        self.rd_t = array("Q")
        self.rd_cpu = array("h")
        self.rd_tid = array("i")
        self.rd_pid = array("i")
        self.rd_sorted = True
        self._last_rd_t = -1

        # File / disk / fault events (tens of thousands; compact dicts).
        self.file_creates: list[dict] = []
        self.file_rws: list[dict] = []
        self.disks: list[dict] = []
        self.hardfaults: list[dict] = []
        self.pagefault_count = 0
        self.first_container_io: dict | None = None

        # GPU: only presentation candidates retained; aggregate counts preserved.
        self.gpu_event_count = 0
        self.gpu_provider_counts: Counter = Counter()
        self.gpu_present_raw: list[dict] = []

        # Ingest/index stats.
        self.stack_frames_samples = 0
        self.stack_frames_cswitch = 0
        self.duplicate_processing_notes: list[str] = []

    # -- read-only helpers ------------------------------------------------
    @property
    def has_events(self) -> bool:
        return self.total_events > 0

    def counts_dict(self) -> dict:
        return dict(self.counts)


def _quick_provider(line: str) -> str:
    k = line.find('"provider":"')
    if k < 0:
        return "unknown"
    k += len('"provider":"')
    e = line.find('"', k)
    return line[k:e] if e > k else "unknown"


def _check_order(ds: EtwDataset, field: str, t: int):
    if field == "sample":
        if t < ds._last_sample_t:
            ds.sample_sorted = False
        ds._last_sample_t = t
    elif field == "cs":
        if t < ds._last_cs_t:
            ds.cs_sorted = False
        ds._last_cs_t = t
    elif field == "rd":
        if t < ds._last_rd_t:
            ds.rd_sorted = False
        ds._last_rd_t = t


def ingest_jsonl(path: str | os.PathLike, target_pid: int, progress=None) -> EtwDataset:
    """Stream `etw_events.jsonl` once into an EtwDataset.

    `progress` (optional Progress) receives byte-based ticks with an event count
    in `extra`.  Total file size is known, making ETA meaningful for this stage.
    """
    ds = EtwDataset()
    ds.target_pid = target_pid
    p = Path(path)
    try:
        total_bytes = p.stat().st_size
    except OSError:
        total_bytes = 0
    ds.source_bytes = total_bytes
    last_tick = time.perf_counter()
    bytes_read = 0
    n_lines = 0
    # Local bindings for speed.
    sample_t, sample_tid, sample_weight, sample_ip = ds.sample_t, ds.sample_tid, ds.sample_weight, ds.sample_ip
    sample_off, sample_len, sample_pool = ds.sample_off, ds.sample_len, ds.sample_pool
    cs_t, cs_cpu, cs_old_tid, cs_old_pid, cs_new_tid, cs_new_pid = (
        ds.cs_t, ds.cs_cpu, ds.cs_old_tid, ds.cs_old_pid, ds.cs_new_tid, ds.cs_new_pid)
    cs_state, cs_reason, cs_off, cs_len, cs_pool = ds.cs_state, ds.cs_reason, ds.cs_off, ds.cs_len, ds.cs_pool
    rd_t, rd_cpu, rd_tid, rd_pid = ds.rd_t, ds.rd_cpu, ds.rd_tid, ds.rd_pid
    reason_index = ds.reason_index
    reason_names = ds.reason_names
    first_container_seen = False

    def add_reason(name: str) -> int:
        idx = reason_index.get(name)
        if idx is None:
            idx = len(reason_names)
            reason_index[name] = idx
            reason_names.append(name)
        return idx

    with open(p, "r", encoding="utf-8", buffering=1024 * 1024) as f:
        for line in f:
            n_lines += 1
            bytes_read += len(line)
            # Fast class extraction for the extractor's compact JSONL format.
            cls = None
            if line.startswith('{"cls":"'):
                e_cls = line.find('"', 8)
                if e_cls > 8:
                    cls = line[8:e_cls]
            if cls is None:
                s = line.strip()
                if not s:
                    continue
                try:
                    obj = json.loads(s)
                except ValueError:
                    ds.invalid_lines += 1
                    continue
                cls = obj.get("cls")
                if cls is None:
                    continue
                # Slow path: re-encode is unnecessary; process obj directly below.
                line_obj = obj
            else:
                line_obj = None

            # Cheap pre-filter for GPU: only presentation-named events parse fully.
            if cls == "gpu" and line_obj is None and "Present" not in line:
                ds.counts["gpu"] += 1
                ds.total_events += 1
                ds.gpu_event_count += 1
                ds.gpu_provider_counts[_quick_provider(line)] += 1
                if time.perf_counter() - last_tick >= 0.5 and progress:
                    progress.tick(bytes_read, total_bytes, extra={"events": n_lines})
                    last_tick = time.perf_counter()
                continue

            if line_obj is None:
                try:
                    ev = json.loads(line)
                except ValueError:
                    ds.invalid_lines += 1
                    continue
            else:
                ev = line_obj
            ds.total_events += 1
            ds.counts[cls] += 1
            t = ev.get("utc_ns")
            if t is not None:
                if ds.first_event_ns is None or t < ds.first_event_ns:
                    ds.first_event_ns = t
                if ds.last_event_ns is None or t > ds.last_event_ns:
                    ds.last_event_ns = t

            if cls == "sample":
                if t is None:
                    continue
                stack = ev.get("stack") or []
                off = len(sample_pool)
                if stack:
                    sample_pool.extend(int(a) for a in stack)
                sample_t.append(t)
                sample_tid.append(int(ev.get("tid") or 0))
                sample_weight.append(float(ev.get("count") or 1))
                sample_ip.append(int(ev.get("ip") or 0))
                sample_off.append(off)
                sample_len.append(len(stack))
                ds.stack_frames_samples += len(stack)
                _check_order(ds, "sample", t)
            elif cls == "cswitch":
                if t is None:
                    continue
                old_pid = int(ev.get("old_pid") or 0)
                new_pid = int(ev.get("new_pid") or 0)
                st_code = _map_state(ev.get("old_state"))
                reason = _map_reason(ev.get("old_wait_reason"))
                off = len(cs_pool)
                clen = 0
                if old_pid == target_pid:
                    ds.cs_old_target_count += 1
                    if st_code == STATE_CODES["blocked"]:
                        ds.cs_blocked_target_count += 1
                        stack = ev.get("stack") or []
                        if stack:
                            cs_pool.extend(int(a) for a in stack)
                            clen = len(stack)
                            ds.cs_blocked_with_stack += 1
                            ds.stack_frames_cswitch += clen
                cs_t.append(t)
                cs_cpu.append(int(ev.get("cpu") if ev.get("cpu") is not None else -1))
                cs_old_tid.append(int(ev.get("old_tid") or 0))
                cs_old_pid.append(old_pid)
                cs_new_tid.append(int(ev.get("new_tid") or 0))
                cs_new_pid.append(new_pid)
                cs_state.append(st_code)
                cs_reason.append(add_reason(reason))
                cs_off.append(off)
                cs_len.append(clen)
                _check_order(ds, "cs", t)
            elif cls == "ready":
                if t is None:
                    continue
                rd_t.append(t)
                rd_cpu.append(int(ev.get("cpu") if ev.get("cpu") is not None else -1))
                rd_tid.append(int(ev.get("wake_tid") or 0))
                rd_pid.append(int(ev.get("wake_pid") or 0))
                _check_order(ds, "rd", t)
            elif cls == "image":
                if t is not None:
                    ds.images.append({"t_ns": t, "pid": int(ev.get("pid") or 0),
                                      "name": str(ev.get("name") or ""), "addr": int(ev.get("addr") or 0),
                                      "size": int(ev.get("size") or 0)})
            elif cls == "process":
                if t is None:
                    continue
                pid = int(ev.get("pid") or 0)
                rec = {"t_ns": t, "pid": pid, "op": ev.get("op"), "ppid": int(ev.get("ppid") or 0),
                       "name": str(ev.get("name") or "")}
                if ev.get("cmd"):
                    rec["cmd"] = ev["cmd"]
                ds.processes.append(rec)
                if ev.get("op") == "start" and pid not in ds.process_start_by_pid:
                    ds.process_start_by_pid[pid] = t
                elif ev.get("op") == "stop":
                    ds.process_stop_by_pid[pid] = t
            elif cls == "thread":
                if t is None:
                    continue
                tid = int(ev.get("tid") or 0)
                pid = int(ev.get("pid") or 0)
                rec = {"t_ns": t, "pid": pid, "tid": tid, "op": ev.get("op"), "name": ev.get("name"),
                       "win32_start": ev.get("win32_start")}
                ds.threads.append(rec)
                if ev.get("op") == "start" and tid not in ds.thread_start_by_tid:
                    ds.thread_start_by_tid[tid] = t
                elif ev.get("op") == "stop":
                    ds.thread_stop_by_tid[tid] = t
            elif cls == "file_create":
                if t is None:
                    continue
                path_s = str(ev.get("path") or "")
                rec = {"t_ns": t, "tid": int(ev.get("tid") or 0), "path": path_s,
                       "file_object": int(ev.get("file_object") or 0),
                       "options": ev.get("options"), "disposition": ev.get("disposition")}
                ds.file_creates.append(rec)
                if not first_container_seen:
                    low = path_s.lower()
                    if low.endswith((".ucas", ".utoc", ".pak")):
                        first_container_seen = True
                        ds.first_container_io = {"t_ns": t, "path": path_s, "kind": "file_create"}
            elif cls == "file_rw":
                if t is None:
                    continue
                path_s = str(ev.get("path") or "")
                rec = {"t_ns": t, "tid": int(ev.get("tid") or 0), "op": ev.get("op"),
                       "path": path_s, "file_object": int(ev.get("file_object") or 0),
                       "file_key": int(ev.get("file_key") or 0), "offset": int(ev.get("offset") or 0),
                       "size": int(ev.get("size") or 0)}
                ds.file_rws.append(rec)
                if not first_container_seen and rec["op"] == "read":
                    low = path_s.lower()
                    if low.endswith((".ucas", ".utoc", ".pak")):
                        first_container_seen = True
                        ds.first_container_io = {"t_ns": t, "path": path_s, "kind": "file_read"}
            elif cls == "disk":
                if t is None:
                    continue
                ds.disks.append({"t_ns": t, "op": ev.get("op"), "disk": ev.get("disk"),
                                 "path": str(ev.get("path") or ""), "file_key": int(ev.get("file_key") or 0),
                                 "offset": int(ev.get("offset") or 0), "size": int(ev.get("size") or 0),
                                 "elapsed_ms": float(ev.get("elapsed_ms") or 0.0),
                                 "service_ms": float(ev.get("service_ms") or 0.0)})
            elif cls == "hardfault":
                if t is None:
                    continue
                ds.hardfaults.append({"t_ns": t, "path": str(ev.get("path") or ""),
                                      "offset": int(ev.get("offset") or 0), "bytes": int(ev.get("bytes") or 0),
                                      "elapsed_ms": float(ev.get("elapsed_ms") or 0.0),
                                      "file_key": int(ev.get("file_key") or 0)})
            elif cls == "pagefault":
                ds.pagefault_count += 1
            elif cls == "gpu":
                ds.gpu_event_count += 1
                prov = str(ev.get("provider") or "unknown")
                ds.gpu_provider_counts[prov] += 1
                event_name = str(ev.get("event") or "")
                if "present" in event_name.lower():
                    ds.gpu_present_raw.append({"t_ns": t, "provider": prov, "event": event_name,
                                               "fields": ev.get("fields")})
            # other classes (e.g. window) are counted but not retained

            if progress and (n_lines & 0x3FFF) == 0:  # every 16,384 lines
                now = time.perf_counter()
                if now - last_tick >= 0.5:
                    progress.tick(bytes_read, total_bytes, extra={"events": n_lines})
                    last_tick = now
    if progress:
        progress.tick(bytes_read, total_bytes, extra={"events": n_lines})
    # Ensure time ordering flags for file/disk lists where order matters.
    if ds.file_creates and any(b["t_ns"] < a["t_ns"] for a, b in zip(ds.file_creates, ds.file_creates[1:])):
        ds.file_creates.sort(key=lambda r: r["t_ns"])
    if ds.file_rws and any(b["t_ns"] < a["t_ns"] for a, b in zip(ds.file_rws, ds.file_rws[1:])):
        ds.file_rws.sort(key=lambda r: r["t_ns"])
    if ds.hardfaults and any(b["t_ns"] < a["t_ns"] for a, b in zip(ds.hardfaults, ds.hardfaults[1:])):
        ds.hardfaults.sort(key=lambda r: r["t_ns"])
    ds.thread_lifetimes = build_thread_lifetimes(ds.threads, target_pid)
    return ds


def build_thread_lifetimes(thread_events: list[dict], target_pid: int) -> list[dict]:
    """Pair ThreadStart/ThreadStop events into lifetime-aware thread identities.

    TIDs are only unique while a thread is alive: Windows can reuse a TID after
    the previous thread has exited.  We therefore keep one record per lifetime
    instead of a single first-start/last-stop pair per TID.  A Stop without a
    matching Start still produces a lifetime with start_ns=None so that callers
    can at least cap the lifetime at the observed stop.
    """
    events = [e for e in thread_events
              if e.get("pid") == target_pid and e.get("t_ns") is not None and e.get("tid")]
    events.sort(key=lambda e: e["t_ns"])  # stable: preserves file order on ties
    open_by_tid: dict[int, dict] = {}
    lifetimes: list[dict] = []
    for _order, e in enumerate(events):
        tid = int(e["tid"])
        t = int(e["t_ns"])
        op = e.get("op")
        if op == "start":
            prev = open_by_tid.pop(tid, None)
            if prev is not None:
                # Missing stop for the previous lifetime: close it at the new
                # start so time is never attributed across the reuse boundary.
                prev["stop_ns"] = t
                prev["stop_observed"] = False
                prev["closed_by_reuse"] = True
            life = {"lifetime_id": len(lifetimes), "tid": tid, "pid": target_pid,
                    "start_ns": t, "stop_ns": None, "start_observed": True,
                    "stop_observed": False, "win32_start": e.get("win32_start")}
            lifetimes.append(life)
            open_by_tid[tid] = life
        elif op == "stop":
            life = open_by_tid.pop(tid, None)
            if life is None:
                life = {"lifetime_id": len(lifetimes), "tid": tid, "pid": target_pid,
                        "start_ns": None, "stop_ns": t, "start_observed": False,
                        "stop_observed": True, "win32_start": e.get("win32_start")}
                lifetimes.append(life)
            else:
                life["stop_ns"] = t
                life["stop_observed"] = True
    lifetimes.sort(key=lambda x: ((x["start_ns"] if x["start_ns"] is not None else x["stop_ns"]), x["lifetime_id"]))
    for i, life in enumerate(lifetimes):
        life["lifetime_index"] = i
        life["terminated"] = bool(life.get("stop_observed"))
    return lifetimes

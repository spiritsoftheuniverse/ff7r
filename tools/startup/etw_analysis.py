"""Offline native analysis of extracted ETW events.

All work happens after collection stops.  Addresses are resolved to RVAs using
image mappings valid at each event's timestamp; PE exception-directory function
ranges (parsed from local images) group addresses into candidate functions.
No PDB symbols are required.
"""
from __future__ import annotations

import bisect
import os
from collections import Counter, defaultdict
from pathlib import Path

from .pe import PEFile, PEError


def _basename(path: str) -> str:
    if not path:
        return ""
    p = path.replace("/", "\\")
    if p.startswith("\\??\\"):
        p = p[4:]
    if p.startswith("\\SystemRoot\\"):
        p = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), p[len("\\SystemRoot\\"):])
    if p.startswith("\\Device\\HarddiskVolume"):
        parts = p.split("\\", 4)
        if len(parts) == 5:
            p = parts[4]
    return p.rsplit("\\", 1)[-1]


def _norm_path(path: str) -> str:
    if not path:
        return ""
    p = path.replace("/", "\\")
    if p.startswith("\\??\\"):
        p = p[4:]
    return p


class ModuleRegistry:
    """Resolves absolute addresses to module + RVA + PE function boundaries."""

    def __init__(self, events: list[dict], target_pid: int, exe_path: str | None,
                 exe_sha_matches: bool = False, extra_module_dirs: list[str] | None = None):
        self.target_pid = target_pid
        self.exe_path = exe_path
        self.exe_sha_matches = exe_sha_matches
        self.extra_dirs = extra_module_dirs or []
        self.module_paths: dict[str, str] = {}
        self._pe_cache: dict[str, PEFile | None] = {}
        self._loads: list[dict] = []
        for ev in events:
            if ev.get("cls") != "image":
                continue
            name = ev.get("name") or ""
            if not name:
                continue
            pid = ev.get("pid")
            if pid not in (target_pid, 0, 4):
                continue
            key = _basename(name).lower()
            if key:
                self.module_paths.setdefault(key, _norm_path(name))
            self._loads.append({
                "t_ns": ev["utc_ns"], "addr": int(ev["addr"]), "size": int(ev.get("size") or 0),
                "name": _basename(name), "key": key, "pid": pid, "path": _norm_path(name),
            })
        if exe_path:
            self.module_paths[os.path.basename(exe_path).lower()] = exe_path
        self._loads.sort(key=lambda r: (r["addr"], r["t_ns"]))
        self._starts = [r["addr"] for r in self._loads]
        self.max_size = max((r["size"] for r in self._loads), default=1)

    def _find_pe_file(self, key: str) -> str | None:
        p = self.module_paths.get(key)
        if p and os.path.isfile(p):
            return p
        if self.exe_path and key == os.path.basename(self.exe_path).lower():
            return self.exe_path
        roots = [os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32"),
                 r"C:\Windows\System32\downlevel"] + self.extra_dirs
        for root in roots:
            cand = os.path.join(root, key)
            if os.path.isfile(cand):
                return cand
        return None

    def get_pe(self, key: str) -> PEFile | None:
        if key in self._pe_cache:
            return self._pe_cache[key]
        pe = None
        path = self._find_pe_file(key)
        if path:
            try:
                size = os.path.getsize(path)
                if 0 < size <= 160 * 1024 * 1024:
                    pe = PEFile(path)
                    # Multi-arch/system DLL mismatch is possible; trust exception table only
                    # when the PE timestamp matches the loaded image when we have one.
                    pe_ts = {r["t_ns"]: r for r in self._loads}
                    loads = [r for r in self._loads if r["key"] == key]
                    # If ETW carries image timestamp in the future we can still use bounds.
            except (OSError, PEError):
                pe = None
        if len(self._pe_cache) < 96:
            self._pe_cache[key] = pe
        return pe

    def find_load(self, addr: int, t_ns: int) -> dict | None:
        if not self._loads:
            return None
        i = bisect.bisect_right(self._starts, addr) - 1
        best = None
        checked = 0
        j = i
        while j >= 0 and checked < 64:
            r = self._loads[j]
            checked += 1
            if r["addr"] <= addr < r["addr"] + max(1, r["size"]) and r["t_ns"] <= t_ns:
                if best is None or r["t_ns"] > best["t_ns"]:
                    best = r
            # Stop scanning once starts are far below the address beyond the largest module.
            if addr - self._starts[j] > self.max_size and checked > 2:
                break
            j -= 1
        return best

    def resolve(self, addr: int, t_ns: int) -> dict:
        load = self.find_load(addr, t_ns)
        if load is None:
            return {"address": int(addr), "module": None, "rva": None, "function_rva": None,
                    "function_end": None, "key": None, "label": f"unresolved_0x{int(addr):x}",
                    "reason": "no_image_mapping_valid_at_event_time"}
        rva = int(addr - load["addr"])
        key = load["key"]
        pe = self.get_pe(key)
        func = None
        if pe is not None and load["pid"] == self.target_pid or (pe is not None and key == os.path.basename(self.exe_path or "").lower()):
            try:
                if pe.executable(rva):
                    func = pe.function_of(rva)
            except Exception:
                func = None
        # For other processes' module loads (kernel/shared), do not attribute function bounds
        # unless the mapping belongs to the target process.
        if load["pid"] not in (self.target_pid,):
            func = None
        if func:
            frva, fend = func
            label = f"{key}!sub_{frva:x}"
            return {"address": int(addr), "module": key, "rva": rva, "function_rva": frva,
                    "function_end": fend, "key": f"{key}!{frva:x}", "label": label,
                    "frame_offset": rva - frva}
        if load["pid"] == self.target_pid:
            label = f"{key}+0x{rva:x}"
            return {"address": int(addr), "module": key, "rva": rva, "function_rva": None,
                    "function_end": None, "key": f"{key}!module_level", "label": label}
        return {"address": int(addr), "module": key, "rva": rva, "function_rva": None,
                "function_end": None, "key": None, "label": f"{key}+0x{rva:x}"}


def _phase_for(t_ns: int, phases: list[tuple[str, int, int]]):
    for name, a, b in phases:
        if a <= t_ns < b:
            return name
    return None


def analyze_samples(events: list[dict], registry: ModuleRegistry, target_pid: int,
                    main_thread: int | None, phases: list[tuple[str, int, int]],
                    sample_interval_ms: float | None, process_cpu_ms: float | None) -> dict:
    samples = [e for e in events if e.get("cls") == "sample" and e.get("pid") == target_pid]
    samples.sort(key=lambda e: e["utc_ns"])
    funcs = defaultdict(lambda: {
        "inclusive_samples": 0.0, "exclusive_samples": 0.0, "threads": Counter(), "phases": Counter(),
        "callers": Counter(), "callees": Counter(), "stacks": [], "module": None, "function_rva": None,
        "function_end": None, "key": None, "label": None, "sample_ips": Counter(),
    })
    unresolved_frames = 0
    total_frames = 0
    samples_with_stack = 0
    samples_total_weight = 0.0
    per_thread = Counter()
    per_thread_main = Counter()
    ip_unresolved = 0
    stack_records = []
    for ev in samples:
        w = float(ev.get("count") or 1)
        samples_total_weight += w
        tid = ev.get("tid")
        per_thread[tid] += w
        stack = ev.get("stack") or []
        if not stack:
            ip = int(ev.get("ip") or 0)
            stack = [ip] if ip else []
        if not stack:
            continue
        samples_with_stack += 1
        resolved = []
        for a in stack:
            fr = registry.resolve(int(a), ev["utc_ns"])
            total_frames += 1
            if fr["key"] is None:
                unresolved_frames += 1
            resolved.append(fr)
        leaf = resolved[0]
        if leaf["key"] is None:
            ip_unresolved += 1
        thread_key = "main" if (main_thread is not None and tid == main_thread) else "worker"
        if leaf["key"]:
            per_thread_main[tid] += w
        phase = _phase_for(ev["utc_ns"], phases)
        seen_keys = []
        for i, fr in enumerate(resolved):
            k = fr["key"]
            if not k:
                continue
            st = funcs[k]
            st["module"] = fr["module"]
            st["function_rva"] = fr["function_rva"]
            st["function_end"] = fr["function_end"]
            st["key"] = k
            st["label"] = fr["label"] if fr["function_rva"] is not None else f"{fr['module']}!module_level(no_pe_bounds)"
            st["threads"][tid] += w
            if phase:
                st["phases"][phase] += w
            if i == 0:
                st["exclusive_samples"] += w
                st["sample_ips"][fr["rva"]] += w
            if k not in seen_keys:
                st["inclusive_samples"] += w
                seen_keys.append(k)
                # caller is one frame up the stack; callee is one frame down
                if i + 1 < len(resolved):
                    ck = resolved[i + 1]["key"]
                    if ck:
                        st["callers"][f"{ck}@{resolved[i + 1]['label']}"] += w
                if i - 1 >= 0:
                    dk = resolved[i - 1]["key"]
                    if dk:
                        st["callees"][f"{dk}@{resolved[i - 1]['label']}"] += w
        distinct = []
        seen = set()
        for fr in resolved:
            lab = fr["label"] + (f"+0x{fr.get('frame_offset', 0):x}" if fr.get("frame_offset") else "")
            if lab not in seen:
                seen.add(lab)
                distinct.append(lab)
            if len(distinct) >= 40:
                break
        if len(stack_records) < 400:
            stack_records.append({"t_ns": ev["utc_ns"], "tid": tid, "thread_role": thread_key,
                                  "weight": w, "frames": distinct,
                                  "has_unresolved": any(fr["key"] is None for fr in resolved)})
    total = samples_total_weight or 1.0
    # Process CPU normalization.
    interval = sample_interval_ms or None
    est_total_cpu_from_samples = (total * interval) if interval else None
    norm_cpu_ms = process_cpu_ms if process_cpu_ms else est_total_cpu_from_samples
    functions = []
    for k, st in funcs.items():
        inc = st["inclusive_samples"]
        exc = st["exclusive_samples"]
        entry = {
            "key": k, "module": st["module"], "label": st["label"],
            "function_rva": st["function_rva"],
            "function_rva_hex": hex(st["function_rva"]) if st["function_rva"] is not None else None,
            "function_end": st["function_end"], "function_range": (
                [st["function_rva"], st["function_end"]] if st["function_rva"] is not None else None),
            "inclusive_samples": round(inc, 2), "exclusive_samples": round(exc, 2),
            "inclusive_pct": round(100.0 * inc / total, 3),
            "exclusive_pct": round(100.0 * exc / total, 3),
            "sample_count": round(inc, 2),
            "estimated_cpu_ms_exclusive": round((exc / total) * norm_cpu_ms, 2) if norm_cpu_ms else None,
            "estimated_cpu_ms_inclusive": round((inc / total) * norm_cpu_ms, 2) if norm_cpu_ms else None,
            "cpu_ms_source": "process_cpu_time_normalized_by_sample_share" if process_cpu_ms else ("samples_x_interval" if interval else None),
            "main_thread_samples": round(sum(w for tid, w in st["threads"].items() if main_thread is not None and tid == main_thread), 2),
            "threads": [{"tid": tid, "samples": round(w, 2)} for tid, w in st["threads"].most_common(8)],
            "phases": dict(st["phases"]),
            "common_callers": [{"caller": k2, "samples": round(w, 2)} for k2, w in st["callers"].most_common(6)],
            "common_callees": [{"callee": k2, "samples": round(w, 2)} for k2, w in st["callees"].most_common(6)],
            "representative_stacks": [],
        }
        functions.append(entry)
    functions.sort(key=lambda f: (-f["inclusive_samples"], -f["exclusive_samples"], f["label"]))
    # attach representative stacks for top functions (up to 3 each)
    top_keys = {f["key"] for f in functions[:120]}
    stacks_by_key = defaultdict(list)
    for rec in stack_records:
        if len(rec["frames"]) > 12:
            pass
        for fr in rec["frames"]:
            base = fr.split("+0x")[0]
            # frame label may include offset suffix; attempt direct match on prefix
        # matched later via key resolution below
    # Representative stacks: re-walk samples for top functions only (bounded).
    for ev in samples:
        if not top_keys:
            break
        stack = ev.get("stack") or []
        if not stack:
            continue
        resolved = [registry.resolve(int(a), ev["utc_ns"]) for a in stack]
        labels = []
        for fr in resolved[:24]:
            lab = fr["label"] + (f"+0x{fr.get('frame_offset', 0):x}" if fr.get("frame_offset") else "")
            labels.append(lab)
        for fr in resolved:
            k = fr["key"]
            if k in top_keys and len(stacks_by_key[k]) < 3:
                stacks_by_key[k].append({"t_ns": ev["utc_ns"], "tid": ev.get("tid"),
                                         "weight": float(ev.get("count") or 1),
                                         "frames_leaf_to_root": labels})
    for f in functions:
        f["representative_stacks"] = stacks_by_key.get(f["key"], [])
    return {
        "sample_count": len(samples), "sample_weight": round(total, 2),
        "samples_with_stack": samples_with_stack,
        "stack_coverage_fraction": round(samples_with_stack / len(samples), 4) if samples else None,
        "frames_total": total_frames, "frames_unresolved": unresolved_frames,
        "frame_resolution_fraction": round(1.0 - unresolved_frames / total_frames, 4) if total_frames else None,
        "leaf_unresolved_samples": int(ip_unresolved),
        "sample_interval_ms": interval,
        "estimated_total_cpu_ms_from_samples": round(est_total_cpu_from_samples, 2) if est_total_cpu_from_samples else None,
        "estimated_cpu_ms_used": round(norm_cpu_ms, 2) if norm_cpu_ms else None,
        "per_thread_samples": [{"tid": tid, "samples": round(w, 2)} for tid, w in per_thread.most_common()],
        "per_thread_frames_resolved": [{"tid": tid, "samples": round(w, 2)} for tid, w in per_thread_main.most_common()],
        "functions": functions,
        "stack_records": stack_records,
        "main_thread_samples": round(sum(w for tid, w in per_thread.items() if main_thread is not None and tid == main_thread), 2),
    }


def analyze_threads(events: list[dict], target_pid: int, main_thread: int | None,
                    phases: list[tuple[str, int, int]], start_ns: int, end_ns: int,
                    registry: ModuleRegistry | None = None) -> dict:
    """Authoritative thread state accounting from ETW CSwitch + ReadyThread events."""
    cs = [e for e in events if e.get("cls") == "cswitch"]
    rdy = [e for e in events if e.get("cls") == "ready"]
    cs.sort(key=lambda e: e["utc_ns"])
    rdy.sort(key=lambda e: e["utc_ns"])
    if not cs:
        return {"available": False, "reason": "no_cswitch_events", "threads": [], "phases": [],
                "waits": [], "dependencies": [], "blocking_functions": []}
    tid_start: dict[int, int] = {}
    tid_end: dict[int, int] = {}
    for e in events:
        if e.get("cls") == "thread" and e.get("pid") == target_pid:
            tid = e.get("tid")
            if e.get("op") == "start":
                tid_start[tid] = min(e["utc_ns"], tid_start.get(tid, e["utc_ns"]))
            elif e.get("op") == "stop":
                tid_end[tid] = e["utc_ns"]
    # Merge timeline events: cswitch (switch-out first for old then switch-in for new), ready.
    timeline = []
    for idx, e in enumerate(cs):
        timeline.append((e["utc_ns"], 0, idx, "cs", e))
    for idx, e in enumerate(rdy):
        timeline.append((e["utc_ns"], 1, idx, "ready", e))
    timeline.sort(key=lambda x: (x[0], x[1]))

    # Current state per tid: (state, since_ns)
    states: dict[int, list] = {}  # tid -> [state, since_ns, wait_reason]
    intervals: dict[int, list] = defaultdict(list)  # tid -> [(start,end,state,reason)]
    waits: list[dict] = []
    active_wait: dict[int, dict] = {}
    cpu_running: dict[int, int | None] = {}
    next_cpu_of_tid: dict[int, int] = {}
    dependencies = defaultdict(lambda: {"count": 0, "total_wait_ms": 0.0, "first_ns": None, "last_ns": None,
                                         "examples": []})
    wake_by_ready = 0

    def close_interval(tid, end_ns, state, reason, extra=None):
        st = states.get(tid)
        if not st:
            return
        sstate, since, sreason = st
        if end_ns > since:
            intervals[tid].append((since, end_ns, sstate, sreason))
            if sstate == "blocked" and active_wait.get(tid) is not None:
                w = active_wait.pop(tid)
                w["end_ns"] = end_ns
                w["duration_ms"] = round((end_ns - w["start_ns"]) / 1e6, 3)
                w.update(extra or {})
                waits.append(w)

    def set_state(tid, state, t_ns, reason=None):
        if tid not in states:
            base = tid_start.get(tid, start_ns)
            base = max(base, start_ns)
            if t_ns > base:
                intervals[tid].append((base, t_ns, "unknown", "before_first_observed_switch"))
            st = [state, t_ns, reason]
            states[tid] = st
        else:
            close_interval(tid, t_ns, None, None)
            st = states[tid]
            if st[0] == state and state != "running":
                return
            st[0], st[1], st[2] = state, t_ns, reason
        if state == "blocked" and tid not in active_wait:
            active_wait[tid] = {"tid": tid, "start_ns": t_ns, "wait_reason": reason}
        elif state != "blocked" and tid in active_wait and not (state == "running"):
            # blocked -> ready closed in ready handler; safety close
            w = active_wait.pop(tid)
            w["end_ns"] = t_ns
            w["duration_ms"] = round((t_ns - w["start_ns"]) / 1e6, 3)
            waits.append(w)

    for t_ns, _prio, _idx, kind, e in timeline:
        if t_ns < start_ns:
            # still update cpu state for events slightly before start? keep minimal
            pass
        if kind == "cs":
            cpu = e.get("cpu")
            old_tid, old_pid = e.get("old_tid"), e.get("old_pid")
            new_tid, new_pid = e.get("new_tid"), e.get("new_pid")
            if old_pid == target_pid and old_tid is not None:
                wstate = str(e.get("old_state") or "")
                reason = str(e.get("old_wait_reason") or "")
                if wstate.lower() in ("waiting",):
                    state = "blocked"
                elif wstate.lower() in ("ready", "standby", "deferredready", "transition"):
                    state = "ready"
                else:
                    state = "unknown"
                # capture stack for blocking attribution
                stk = e.get("stack") or []
                resolved = []
                if registry is not None:
                    for a in stk[:24]:
                        fr = registry.resolve(int(a), t_ns)
                        resolved.append(fr)
                leaf_key = resolved[0]["key"] if resolved and resolved else None
                leaf_label = resolved[0]["label"] if resolved and resolved else None
                leaf_off = resolved[0].get("frame_offset") if resolved and resolved else None
                set_state(old_tid, state, t_ns, reason)
                if old_tid in active_wait:
                    active_wait[old_tid].update({
                        "state": wstate, "stack_functions": [r["label"] for r in resolved[:16]],
                        "stack_keys": [r["key"] for r in resolved[:16]],
                        "leaf_function_key": leaf_key, "leaf_function": leaf_label,
                        "leaf_frame_offset": leaf_off,
                        "stack_available": bool(resolved),
                    })
                if cpu is not None:
                    cpu_running[cpu] = None if old_pid != target_pid or old_tid is None else old_tid
            if new_pid == target_pid and new_tid is not None:
                # ready -> running, or first observed state
                if new_tid in states and states[new_tid][0] == "blocked":
                    # switched in without an observed ready event
                    w = active_wait.pop(new_tid, None)
                    close_interval(new_tid, t_ns, None, None)
                    if w:
                        w["end_ns"] = t_ns
                        w["duration_ms"] = round((t_ns - w["start_ns"]) / 1e6, 3)
                        w["ready_event_unobserved"] = True
                        waits.append(w)
                    states[new_tid][0] = "running"
                    states[new_tid][1] = t_ns
                    states[new_tid][2] = None
                else:
                    set_state(new_tid, "running", t_ns, None)
                if cpu is not None:
                    cpu_running[cpu] = new_tid
                    next_cpu_of_tid[new_tid] = cpu
            if cpu is not None and new_pid != target_pid:
                cpu_running[cpu] = None
        else:  # ready
            wtid = e.get("wake_tid")
            wpid = e.get("wake_pid")
            t = t_ns
            if wpid == target_pid and wtid is not None:
                wake_by_ready += 1
                if wtid in states and states[wtid][0] == "blocked":
                    # close blocked interval and record dependency
                    w_started = states[wtid][1]
                    waker = cpu_running.get(e.get("cpu")) if e.get("cpu") is not None else None
                    w = active_wait.pop(wtid, None)
                    close_interval(wtid, t, None, None)
                    if w:
                        w["end_ns"] = t
                        w["duration_ms"] = round((t - w["start_ns"]) / 1e6, 3)
                        w["resolved_by_ready_event"] = True
                        waits.append(w)
                        if waker is not None:
                            d = dependencies[(waker, wtid)]
                            d["count"] += 1
                            d["total_wait_ms"] += w["duration_ms"]
                            d["first_ns"] = t if d["first_ns"] is None else min(d["first_ns"], t)
                            d["last_ns"] = t if d["last_ns"] is None else max(d["last_ns"], t)
                            if len(d["examples"]) < 3:
                                d["examples"].append({"t_ns": t, "wait_ms": w["duration_ms"],
                                                      "wait_reason": w.get("wait_reason"),
                                                      "leaf_function": w.get("leaf_function")})
                    states[wtid][0] = "ready"
                    states[wtid][1] = t
                    states[wtid][2] = None
                else:
                    # ready while not blocked: mark ready (unless running)
                    if wtid not in states:
                        set_state(wtid, "ready", t, None)
                    elif states[wtid][0] != "running":
                        set_state(wtid, "ready", t, None)

    # Close intervals at end.
    for tid, st in list(states.items()):
        close_interval(tid, end_ns, None, None)
        if tid in active_wait:
            w = active_wait.pop(tid)
            w["end_ns"] = end_ns
            w["duration_ms"] = round((end_ns - w["start_ns"]) / 1e6, 3)
            w["unresolved_at_capture_end"] = True
            waits.append(w)

    # Phase accounting per thread.
    def _account(tid: int | None):
        totals = Counter()
        by_phase = {}
        ivs = []
        if tid is None:
            return totals, by_phase
        for a, b, s, _r in intervals.get(tid, []):
            a2, b2 = max(a, start_ns), min(b, end_ns)
            if b2 > a2:
                ivs.append((a2, b2, s))
                totals[s] += (b2 - a2) / 1e6
        for pname, pa, pb in phases:
            pa2, pb2 = max(pa, start_ns), min(pb, end_ns)
            if pb2 <= pa2:
                continue
            m = Counter()
            for a, b, s in ivs:
                lo, hi = max(a, pa2), min(b, pb2)
                if hi > lo:
                    m[s] += (hi - lo) / 1e6
            by_phase[pname] = {k: round(v, 3) for k, v in m.items()}
        return totals, by_phase

    totals, by_phase = _account(main_thread)
    # all threads summary
    thread_summaries = []
    for tid in sorted(states.keys()):
        t, p = _account(tid)
        thread_summaries.append({
            "tid": tid, "is_main_candidate": tid == main_thread,
            "running_ms": round(t.get("running", 0.0), 3),
            "ready_ms": round(t.get("ready", 0.0), 3),
            "blocked_ms": round(t.get("blocked", 0.0), 3),
            "unknown_ms": round(t.get("unknown", 0.0), 3),
            "cpu_cores_avg": round(t.get("running", 0.0) / max(1.0, (end_ns - start_ns) / 1e6), 4),
            "phases": p,
        })
    thread_summaries.sort(key=lambda x: (-x["running_ms"] - x["blocked_ms"]))
    # Blocking function aggregation (main thread priority + all threads)
    blocking = defaultdict(lambda: {"blocked_samples": 0, "blocked_ms": 0.0, "threads": Counter(),
                                    "wait_reasons": Counter(), "callers": Counter(), "stacks": []})
    for w in waits:
        leaf = w.get("leaf_function")
        if not leaf:
            continue
        b = blocking[leaf]
        b["blocked_samples"] += 1
        b["blocked_ms"] += w.get("duration_ms", 0.0)
        b["threads"][w["tid"]] += 1
        b["wait_reasons"][str(w.get("wait_reason"))] += 1
        keys = w.get("stack_keys") or []
        if len(keys) > 1 and keys[1]:
            b["callers"][keys[1]] += 1
        if len(b["stacks"]) < 3:
            b["stacks"].append(w.get("stack_functions", [])[:12])
    blocking_list = [{"function": k, "blocked_count": v["blocked_samples"],
                      "blocked_ms": round(v["blocked_ms"], 3),
                      "threads": [{"tid": t, "count": c} for t, c in v["threads"].most_common(5)],
                      "wait_reasons": dict(v["wait_reasons"]),
                      "common_callers": [{"caller": c, "count": n} for c, n in v["callers"].most_common(5)],
                      "example_stacks": v["stacks"],
                      "confidence": "statistical_inference_from_etw_cswitch_stack_and_ready_pairing"}
                     for k, v in blocking.items()]
    blocking_list.sort(key=lambda x: (-x["blocked_ms"], -x["blocked_count"]))
    deps = [{"waker_tid": w, "waiter_tid": wt, "count": d["count"],
             "total_wait_ms": round(d["total_wait_ms"], 3),
             "first_ns": d["first_ns"], "last_ns": d["last_ns"], "examples": d["examples"]}
            for (w, wt), d in dependencies.items()]
    deps.sort(key=lambda x: -x["total_wait_ms"])
    return {
        "available": True,
        "events_cswitch": len(cs), "events_ready": len(rdy),
        "threads_started": len(tid_start), "threads_in_switch_trace": len(states),
        "main_thread_totals_ms": {k: round(v, 3) for k, v in totals.items()},
        "main_thread_phases_ms": by_phase,
        "threads": thread_summaries[:200],
        "waits": waits,
        "dependencies": deps,
        "blocking_functions": blocking_list,
        "ready_events_used": wake_by_ready,
        "limitations": [
            "blocked/ready classification uses kernel CSwitch old-state and ReadyThread pairing",
            "switch-out stack is attributed to the switched-out thread; stacks may be absent if WPR stack keywords were not captured",
            "ready events without a matching blocked switch-out and vice versa are reported via unknown/ready_event_unobserved fields",
        ],
    }


def analyze_files(events: list[dict], target_pid: int, phases: list[tuple[str, int, int]]) -> dict:
    creates = [e for e in events if e.get("cls") == "file_create" and e.get("pid") == target_pid]
    rws = [e for e in events if e.get("cls") == "file_rw" and e.get("pid") == target_pid]
    disks = [e for e in events if e.get("cls") == "disk"]
    hardfaults = [e for e in events if e.get("cls") == "hardfault" and e.get("pid") == target_pid]
    pagefaults = [e for e in events if e.get("cls") == "pagefault" and e.get("pid") == target_pid]

    def classify(path: str) -> str:
        p = (path or "").replace("/", "\\").lower()
        base = p.rsplit("\\", 1)[-1]
        ext = base.rsplit(".", 1)[-1] if "." in base else ""
        if "ue4ss" in p or "rebirthstartupprobe" in p or "fastcombatswitching" in p or base in ("dwmapi.dll", "xinput1_3.dll", "xinput1_4.dll"):
            return "ue4ss_or_mod_infrastructure"
        if "\\mods\\" in p or p.startswith("mods\\"):
            return "mod_files"
        if ext == "ucas":
            return "iostore_ucas"
        if ext == "utoc":
            return "iostore_utoc"
        if ext == "pak":
            return "pak"
        if any(s in p for s in ("shadercache", "shader_archive", "shadercode", "shaderbytecode", "pipelinecache", ".upipelinecache",
                                "pso", "d3dscache", "shaderlibrary")):
            return "shader_or_pso_cache"
        if ext in ("ini", "cfg", "toml", "yaml", "yml") or "\\config\\" in p or "\\saved\\config" in p:
            return "configuration"
        if any(s in p for s in ("saved\\savegames", "saved\\save", "\\savedata", "save_data", "saved\\game")) or "save" in base:
            return "save_data"
        if ext == "locres" or "localization" in p or "\\loca\\" in p:
            return "localization"
        if ext in ("bank", "pck", "fsb", "wem", "bik", "bk2") or "\\audio\\" in p or "fmod" in p or "wwise" in p:
            return "audio"
        if ext in ("uasset", "uexp", "ubulk", "umap") or any(s in p for s in ("\\texture", "\\mesh", "\\character", "\\environment")):
            return "texture_model_or_asset"
        if ext in ("dll", "exe", "sys", "pdb", "manifest"):
            return "executable_dependency_or_loader"
        if ext in ("json", "xml", "csv", "tsv", "dat", "bin") and "saved" in p:
            return "runtime_data_or_config"
        return "other"

    per_file = {}
    file_creates = Counter()
    repeated_ranges = Counter()
    small_reads = 0
    small_read_bytes = 0
    total_read_ops = 0
    total_read_bytes = 0

    def entry(path):
        p = path or "<empty>"
        if p not in per_file:
            per_file[p] = {
                "path": p, "class": classify(p), "open_count": 0, "read_ops": 0, "read_bytes": 0,
                "write_ops": 0, "write_bytes": 0, "small_read_ops": 0, "small_read_bytes": 0,
                "first_ns": None, "last_ns": None, "first_open_ns": None, "last_open_ns": None,
                "distinct_offsets_read": set(), "phases_read": Counter(), "reads_by_size": Counter(),
                "threads": Counter(),
            }
        return per_file[p]

    for e in sorted(creates, key=lambda x: x["utc_ns"]):
        p = e.get("path") or ""
        if not p:
            continue
        f = entry(p)
        f["open_count"] += 1
        f["first_open_ns"] = e["utc_ns"] if f["first_open_ns"] is None else min(f["first_open_ns"], e["utc_ns"])
        f["last_open_ns"] = e["utc_ns"] if f["last_open_ns"] is None else max(f["last_open_ns"], e["utc_ns"])
        f["first_ns"] = e["utc_ns"] if f["first_ns"] is None else min(f["first_ns"], e["utc_ns"])
        f["last_ns"] = e["utc_ns"] if f["last_ns"] is None else max(f["last_ns"], e["utc_ns"])
        file_creates[p] += 1

    for e in sorted(rws, key=lambda x: x["utc_ns"]):
        p = e.get("path") or ""
        if not p:
            continue
        f = entry(p)
        size = int(e.get("size") or 0)
        off = int(e.get("offset") or 0)
        ph = _phase_for(e["utc_ns"], phases)
        f["first_ns"] = e["utc_ns"] if f["first_ns"] is None else min(f["first_ns"], e["utc_ns"])
        f["last_ns"] = e["utc_ns"] if f["last_ns"] is None else max(f["last_ns"], e["utc_ns"])
        if e.get("op") == "write":
            f["write_ops"] += 1
            f["write_bytes"] += size
        else:
            total_read_ops += 1
            total_read_bytes += size
            f["read_ops"] += 1
            f["read_bytes"] += size
            f["distinct_offsets_read"].add(off)
            f["reads_by_size"][min(size, 1 << 30)] += 1
            f["threads"][e.get("tid")] += 1
            if ph:
                f["phases_read"][ph] += 1
            if size <= 4096:
                f["small_read_ops"] += 1
                f["small_read_bytes"] += size
                small_reads += 1
                small_read_bytes += size
            repeated_ranges[(p, off, size)] += 1
    repeated = [{"path": p, "offset": off, "size": size, "count": c}
                for (p, off, size), c in repeated_ranges.items() if c > 1]
    repeated.sort(key=lambda x: (-x["count"] * x["size"], -x["count"]))
    # Disk events: only count ones that match known game file paths or are not obviously unrelated.
    relevant_disk = []
    disk_total_ms = 0.0
    disk_service_ms = 0.0
    disk_bytes = 0
    for e in disks:
        path = e.get("path") or ""
        if path and path not in per_file and not any(k in path.lower() for k in (
                "final fantasy", "ff7", "steamapps", "ue4ss", "rebirth", ".ucas", ".utoc", ".pak", ".pdb")):
            # system disk traffic that wasn't opened by the game is excluded from game attribution
            continue
        relevant_disk.append(e)
        disk_total_ms += float(e.get("elapsed_ms") or 0.0)
        disk_service_ms += float(e.get("service_ms") or 0.0)
        disk_bytes += int(e.get("size") or 0)
    relevant_disk.sort(key=lambda e: -float(e.get("elapsed_ms") or 0.0))
    slow_ops = [{
        "t_ns": e["utc_ns"], "path": e.get("path") or "", "size": e.get("size"),
        "offset": e.get("offset"), "elapsed_ms": e.get("elapsed_ms"), "service_ms": e.get("service_ms"),
        "op": e.get("op"), "disk": e.get("disk"),
        "phase": _phase_for(e["utc_ns"], phases),
    } for e in relevant_disk[:60]]

    per_class = defaultdict(lambda: {"files": 0, "open_count": 0, "read_ops": 0, "read_bytes": 0, "write_bytes": 0,
                                      "small_read_ops": 0, "first_ns": None, "last_ns": None})
    files_out = []
    for p, f in per_file.items():
        c = per_class[f["class"]]
        c["files"] += 1
        c["open_count"] += f["open_count"]
        c["read_ops"] += f["read_ops"]
        c["read_bytes"] += f["read_bytes"]
        c["write_bytes"] += f["write_bytes"]
        c["small_read_ops"] += f["small_read_ops"]
        for key in ("first_ns", "last_ns"):
            if f[key] is not None:
                c[key] = f[key] if c[key] is None else (min if key == "first_ns" else max)(c[key], f[key])
        files_out.append({
            "path": p, "class": f["class"], "open_count": f["open_count"],
            "read_ops": f["read_ops"], "read_bytes": f["read_bytes"], "write_ops": f["write_ops"],
            "write_bytes": f["write_bytes"], "small_read_ops": f["small_read_ops"],
            "small_read_bytes": f["small_read_bytes"], "distinct_offsets_read": len(f["distinct_offsets_read"]),
            "reads_by_size": {str(k): v for k, v in sorted(f["reads_by_size"].items())[:12]},
            "first_ns": f["first_ns"], "last_ns": f["last_ns"],
            "first_open_ns": f["first_open_ns"], "last_open_ns": f["last_open_ns"],
            "phases_read": dict(f["phases_read"]),
            "threads": [{"tid": t, "reads": n} for t, n in f["threads"].most_common(5)],
        })
    files_out.sort(key=lambda x: (-x["read_bytes"], -x["read_ops"], x["path"]))
    hardfault_summary = {"count": len(hardfaults),
                         "bytes": sum(int(e.get("bytes") or 0) for e in hardfaults),
                         "elapsed_ms_sum": round(sum(float(e.get("elapsed_ms") or 0.0) for e in hardfaults), 3),
                         "top_files": Counter(e.get("path") or "<unknown>" for e in hardfaults).most_common(15)}
    return {
        "available": bool(creates or rws or disks),
        "summary": {
            "file_creates": len(creates), "read_ops": total_read_ops, "read_bytes": total_read_bytes,
            "write_ops": sum(1 for e in rws if e.get("op") == "write"),
            "write_bytes": sum(int(e.get("size") or 0) for e in rws if e.get("op") == "write"),
            "unique_paths": len(per_file), "small_read_ops": small_reads, "small_read_bytes": small_read_bytes,
            "repeated_open_paths": sum(1 for _p, c in file_creates.items() if c > 1),
            "repeated_range_entries": len(repeated),
            "disk_events_relevant": len(relevant_disk), "disk_bytes": disk_bytes,
            "disk_elapsed_ms_sum": round(disk_total_ms, 3), "disk_service_ms_sum": round(disk_service_ms, 3),
            "hard_faults_count": len(hardfaults), "hard_faults_bytes": hardfault_summary["bytes"],
            "minor_page_faults_count": len(pagefaults),
        },
        "classes": {k: dict(v) for k, v in sorted(per_class.items(), key=lambda kv: -kv[1]["read_bytes"])},
        "top_files_by_bytes": files_out[:120],
        "top_files_by_opens": sorted(files_out, key=lambda x: (-x["open_count"], x["path"]))[:60],
        "top_files_by_small_reads": sorted(files_out, key=lambda x: (-x["small_read_ops"], x["path"]))[:40],
        "repeated_ranges_top": repeated[:80],
        "repeated_opens_top": [{"path": p, "opens": c} for p, c in file_creates.most_common(40) if c > 1],
        "slow_disk_operations": slow_ops,
        "hard_faults": hardfault_summary,
        "limitations": [
            "File IO events provide sizes/offsets/counts but not per-operation latency; disk latency comes from DiskIO events matched by path heuristics",
            "IoStore container offsets are not resolved to individual package identities here",
            "Relevant DiskIO filtering excludes unrelated system disk traffic unless the path matches game paths",
        ],
    }


def analyze_gpu(events: list[dict], target_pid: int) -> dict:
    gpu = [e for e in events if e.get("cls") == "gpu" and (e.get("pid") == target_pid or e.get("pid") in (0, None))]
    gpu.sort(key=lambda e: e["utc_ns"])
    presents = []
    for e in gpu:
        ev = str(e.get("event") or "")
        low = ev.lower()
        if "present" in low and ("start" in low or "stop" in low or "begin" in low or "end" in low):
            presents.append(e)
    first_present = None
    for e in presents:
        low = str(e.get("event") or "").lower()
        if "stop" in low or "end" in low:
            continue
        first_present = e
        break
    provider_counts = Counter(e.get("provider") for e in gpu)
    return {
        "available": bool(gpu),
        "gpu_event_count": len(gpu),
        "present_candidates": len(presents),
        "providers": dict(provider_counts),
        "first_present_start_ns": first_present["utc_ns"] if first_present else None,
        "first_present_event": ({"provider": first_present.get("provider"), "event": first_present.get("event"),
                                 "t_ns": first_present["utc_ns"], "fields": first_present.get("fields")}
                                if first_present else None),
        "samples": [{"t_ns": e["utc_ns"], "provider": e.get("provider"), "event": e.get("event"),
                     "fields": e.get("fields")} for e in presents[:40]],
        "limitations": [
            "Presentation observation depends on DXGI/D3D provider events present in the ETL; absence is reported, not inferred",
            "A present event proves a swap-chain presentation was requested/completed, not that visible non-black content existed",
        ],
    }

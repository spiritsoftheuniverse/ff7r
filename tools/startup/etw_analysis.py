"""Performance-corrected offline analysis of extracted ETW events.

All work happens after collection stops.  Addresses are resolved to RVAs using
image mappings valid at each event's timestamp; PE exception-directory function
ranges group addresses into candidate functions.  No PDB symbols are required.

Performance design (O(N) or O(N log N), bounded memory):
  * reads compact columnar EtwDataset produced by etw_stream.ingest_jsonl,
  * binary-search image span lookup with a per-(span, RVA) resolution cache,
  * sampled stacks resolved once per (stack signature, image-load epoch) and reused,
  * thread accounting via a chronological state machine that never resolves stacks
    per context switch: wait stacks are aggregated by raw signature bytes and only
    the top signatures / top waits are resolved,
  * file operations indexed by file_object / file_key identities,
  * no all-pairs correlations.
"""
from __future__ import annotations

import bisect
import heapq
import os
import time
from array import array
from collections import Counter, defaultdict
from pathlib import Path

from .pe import PEFile, PEError
from .etw_stream import (EtwDataset, STATE_CODES, STATE_NAMES)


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


class PhaseLookup:
    """Sorted non-overlapping phase ranges with binary-search lookup."""

    def __init__(self, phases: list[tuple[str, int, int]]):
        self.ranges = [(a, b, name) for name, a, b in phases if b > a]
        self.ranges.sort(key=lambda r: r[0])
        self.starts = [r[0] for r in self.ranges]

    def find(self, t_ns: int):
        i = bisect.bisect_right(self.starts, t_ns) - 1
        if i >= 0:
            a, b, name = self.ranges[i]
            if a <= t_ns < b:
                return name
        return None

    def overlaps(self, a: int, b: int):
        """Yield (phase_name, overlap_ns) for [a, b)."""
        if b <= a or not self.ranges:
            return
        i = bisect.bisect_right(self.starts, a) - 1
        if i < 0:
            i = 0
        n = len(self.ranges)
        while i < n:
            sa, sb, name = self.ranges[i]
            if sa >= b:
                break
            lo = a if a > sa else sa
            hi = b if b < sb else sb
            if hi > lo:
                yield name, hi - lo
            i += 1


class ModuleRegistry:
    """Resolve absolute addresses to module + RVA + PE function bounds.

    Image mappings are sorted by base address with a prefix-max-end interval
    index, giving O(log M) binary search plus a short overlap walk.  Built once
    from all image-load events; mappings are checked against the event timestamp.
    """

    MAX_OVERLAP_WALK = 256

    def __init__(self, images, target_pid: int, exe_path: str | None,
                 exe_sha_matches: bool = False, extra_module_dirs: list[str] | None = None):
        self.target_pid = target_pid
        self.exe_path = exe_path
        self.exe_sha_matches = exe_sha_matches
        self.extra_dirs = extra_module_dirs or []
        self.module_paths: dict[str, str] = {}
        self._pe_cache: dict[str, PEFile | None] = {}
        self._label_cache: dict[tuple, str] = {}
        self._frame_cache: dict[tuple, dict] = {}
        self._unresolved_permanent: dict[int, dict] = {}
        self.stats = Counter()
        # Accept either EtwDataset.images (dict t_ns,pid,...) or legacy event dicts.
        if images is None:
            images = []
        if images and isinstance(images[0], dict) and "cls" in images[0]:
            images = [{"t_ns": e.get("utc_ns"), "pid": e.get("pid"), "name": e.get("name"),
                       "addr": e.get("addr"), "size": e.get("size")}
                      for e in images if e.get("cls") == "image"]
        spans: dict[tuple, dict] = {}
        image_times = set()
        for ev in images:
            name = ev.get("name") or ""
            if not name or ev.get("t_ns") is None:
                continue
            addr = int(ev.get("addr") or 0)
            size = int(ev.get("size") or 0)
            if addr <= 0 or size <= 0:
                continue
            pid = int(ev.get("pid") if ev.get("pid") is not None else -1)
            if pid not in (target_pid, 0, 4):
                continue
            key = _basename(name).lower()
            if not key:
                continue
            path = _norm_path(name)
            self.module_paths.setdefault(key, path)
            # Target-process mapping wins if the same span appears in both.
            skey = (addr, size, key, path)
            sp = spans.get(skey)
            if sp is None:
                sp = {"addr": addr, "size": size, "end": addr + size, "key": key, "path": path,
                      "name": _basename(name), "times": [], "pid": pid}
                spans[skey] = sp
            elif pid == target_pid:
                sp["pid"] = pid
            sp["times"].append(int(ev["t_ns"]))
            image_times.add(int(ev["t_ns"]))
        if exe_path:
            self.module_paths[os.path.basename(exe_path).lower()] = exe_path
        self._spans = sorted(spans.values(), key=lambda s: (s["addr"], s["end"], s["key"]))
        for sp in self._spans:
            sp["times"] = sorted(set(sp["times"]))
        self._starts = [s["addr"] for s in self._spans]
        prefix = []
        mx = -1
        for s in self._spans:
            if s["end"] > mx:
                mx = s["end"]
            prefix.append(mx)
        self._prefix_max_end = prefix
        self._image_times = sorted(image_times)
        self._last_epoch = -1
        self._epoch = 0
        self.max_size = max((s["size"] for s in self._spans), default=1)

    # -- image epoch (for caching stacks across mapping changes) -----------
    def epoch_at(self, t_ns: int) -> int:
        if not self._image_times:
            return 0
        ep = bisect.bisect_right(self._image_times, t_ns)
        if ep != self._last_epoch:
            self._last_epoch = ep
            self._epoch = ep
        return ep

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
                    self.stats["pe_parses"] += 1
                    pe = PEFile(path)
                    # ModuleRegistry only needs sections + exception-directory function
                    # bounds; release the raw file bytes (up to 124 MiB for the game exe)
                    # so parsing many modules does not retain hundreds of MiB.
                    pe.data = b""
            except (OSError, PEError):
                pe = None
        # Bound cache growth (only ~number of loaded modules in practice).
        if len(self._pe_cache) < 512:
            self._pe_cache[key] = pe
        return pe

    def find_span(self, addr: int, t_ns: int):
        """Return (span_index, time_index) for the latest mapping covering addr at t."""
        spans = self._spans
        if not spans:
            return None
        i = bisect.bisect_right(self._starts, addr) - 1
        if i < 0:
            return None
        best = None
        best_time = -1
        j = i
        prefix = self._prefix_max_end
        walked = 0
        while j >= 0 and prefix[j] > addr and walked < self.MAX_OVERLAP_WALK:
            sp = spans[j]
            if sp["addr"] <= addr < sp["end"]:
                times = sp["times"]
                if times[0] <= t_ns:
                    k = bisect.bisect_right(times, t_ns) - 1
                    if k >= 0 and times[k] > best_time:
                        best_time = times[k]
                        best = (j, k)
            j -= 1
            walked += 1
        return best

    def resolve(self, addr: int, t_ns: int) -> dict:
        addr = int(addr)
        found = self.find_span(addr, t_ns)
        if found is None:
            # No mapping at this time.  Cache permanently only if no span can ever cover addr.
            sp = self._unresolved_permanent.get(addr)
            if sp is not None:
                self.stats["resolve_cache_hits"] += 1
                return sp
            can_ever = False
            i = bisect.bisect_right(self._starts, addr) - 1
            j = i
            walked = 0
            while j >= 0 and self._prefix_max_end[j] > addr and walked < self.MAX_OVERLAP_WALK:
                spx = self._spans[j]
                if spx["addr"] <= addr < spx["end"] and spx["times"][0] <= t_ns:
                    # A mapping exists in range but only at a later time; do not cache globally.
                    can_ever = True
                    break
                j -= 1
                walked += 1
            res = {"address": addr, "module": None, "rva": None, "function_rva": None,
                   "function_end": None, "key": None, "label": f"unresolved_0x{addr:x}",
                   "reason": "no_image_mapping_valid_at_event_time"}
            self.stats["resolve_misses"] += 1
            if not can_ever:
                self._unresolved_permanent[addr] = res
            return res
        span_idx, time_idx = found
        skey = (span_idx, time_idx, addr - self._spans[span_idx]["addr"])
        cached = self._frame_cache.get(skey)
        if cached is not None:
            self.stats["resolve_cache_hits"] += 1
            return cached
        self.stats["resolve_misses"] += 1
        sp = self._spans[span_idx]
        key = sp["key"]
        rva = addr - sp["addr"]
        func = None
        if sp["pid"] == self.target_pid:
            pe = self.get_pe(key)
            if pe is not None:
                try:
                    if pe.executable(rva):
                        func = pe.function_of(rva)
                except Exception:
                    func = None
        if func:
            frva, fend = func
            lab = self._label_cache.get((key, frva))
            if lab is None:
                lab = f"{key}!sub_{frva:x}"
                self._label_cache[(key, frva)] = lab
            res = {"address": addr, "module": key, "rva": rva, "function_rva": frva,
                   "function_end": fend, "key": f"{key}!{frva:x}", "label": lab,
                   "frame_offset": rva - frva}
        elif sp["pid"] == self.target_pid:
            pe = self.get_pe(key)
            if pe is not None and pe.executable(rva):
                # Executable address with no .pdata runtime-function boundary (hand-written
                # assembly/thunks/stripped unwind info).  Keep it as its own leaf bucket so
                # it is a concrete RVA target rather than one giant module-wide bucket.
                lab = f"{key}!nopdata_0x{rva:x}"
                res = {"address": addr, "module": key, "rva": rva, "function_rva": None,
                       "function_end": None, "key": f"{key}!nopdata_{rva:x}", "label": lab,
                       "no_pdata": True}
            else:
                lab = self._label_cache.get((key, rva))
                if lab is None:
                    lab = f"{key}+0x{rva:x}"
                    self._label_cache[(key, rva)] = lab
                res = {"address": addr, "module": key, "rva": rva, "function_rva": None,
                       "function_end": None, "key": f"{key}!module_level", "label": lab}
        else:
            res = {"address": addr, "module": key, "rva": rva, "function_rva": None,
                   "function_end": None, "key": None, "label": f"{key}+0x{rva:x}"}
        self._frame_cache[skey] = res
        return res

    # Backward-compatible alias.
    find_load = find_span

    def stats_dict(self) -> dict:
        d = dict(self.stats)
        d.update({"spans": len(self._spans), "frame_cache_entries": len(self._frame_cache),
                  "pe_modules_cached": len(self._pe_cache)})
        return d


def _frame_label(fr: dict) -> str:
    if fr.get("frame_offset"):
        return f"{fr['label']}+0x{fr['frame_offset']:x}"
    return fr["label"]


def _resolve_sig(registry: ModuleRegistry, sig: bytes, t_ns: int):
    if not sig:
        return ()
    arr = array("Q")
    arr.frombytes(sig)
    return tuple(registry.resolve(int(a), t_ns) for a in arr)


def analyze_samples(dataset: EtwDataset, registry: ModuleRegistry, target_pid: int,
                    main_thread: int | None, phases: list[tuple[str, int, int]],
                    sample_interval_ms: float | None, process_cpu_ms: float | None,
                    progress=None) -> dict:
    """Aggregate sampled CPU stacks into function hotspots.

    Stacks with identical bytes within the same image-load epoch are resolved
    once and reused.  Representative stacks for top functions are captured during
    the single aggregation pass (no second full pass).
    """
    phase_lookup = PhaseLookup(phases)
    n = len(dataset.sample_t)
    t_arr, tid_arr, w_arr, ip_arr = dataset.sample_t, dataset.sample_tid, dataset.sample_weight, dataset.sample_ip
    off_arr, len_arr, pool = dataset.sample_off, dataset.sample_len, dataset.sample_pool
    if dataset.sample_sorted:
        order = range(n)
    else:
        order = sorted(range(n), key=t_arr.__getitem__)

    funcs: dict[str, dict] = {}
    unresolved_frames = 0
    total_frames = 0
    # Captured stacks (at least one stack frame extracted from the ETL) are kept
    # distinct from instruction-pointer-only fallback samples (sample has an IP
    # but no call stack).  Only the former count as stack coverage.
    samples_with_stack = 0
    ip_only_fallback_samples = 0
    no_stack_no_ip_samples = 0
    samples_total_weight = 0.0
    per_thread = Counter()
    per_thread_resolved = Counter()
    leaf_unresolved_samples = 0
    stack_records_meta = []
    sig_cache: dict[tuple, tuple] = {}
    unique_signatures = 0
    t_start = time.perf_counter()
    processed = 0
    last_tick = t_start

    for idx in order:
        processed += 1
        t_ns = int(t_arr[idx])
        tid = int(tid_arr[idx])
        w = float(w_arr[idx])
        samples_total_weight += w
        per_thread[tid] += w
        slen = int(len_arr[idx])
        if slen:
            soff = int(off_arr[idx])
            stack_arr = pool[soff:soff + slen]
            sig = stack_arr.tobytes()
            epoch = registry.epoch_at(t_ns)
            cache_key = (sig, epoch)
            resolved = sig_cache.get(cache_key)
            if resolved is None:
                unique_signatures += 1
                resolved = tuple(registry.resolve(int(a), t_ns) for a in stack_arr)
                # Bound cache entries for pathological traces; preserving coverage by
                # recomputing uncached stacks if the bound is reached.
                if len(sig_cache) < 400_000:
                    sig_cache[cache_key] = resolved
            samples_with_stack += 1
            if resolved and resolved[0].get("key"):
                per_thread_resolved[tid] += w
            elif not resolved or not resolved[0].get("key"):
                leaf_unresolved_samples += 1
        else:
            ip = int(ip_arr[idx])
            if ip:
                resolved = (registry.resolve(ip, t_ns),)
                ip_only_fallback_samples += 1
                leaf_unresolved_samples += 1
            else:
                no_stack_no_ip_samples += 1
                resolved = ()
                continue
        frames_n = len(resolved)
        total_frames += frames_n
        phase = phase_lookup.find(t_ns)
        leaf = resolved[0] if resolved else None
        leaf_key = leaf.get("key") if leaf else None
        sample_already_rep = False
        seen_keys = set()
        for fi, fr in enumerate(resolved):
            k = fr.get("key")
            if k is None:
                unresolved_frames += 1
                continue
            st = funcs.get(k)
            if st is None:
                _lbl = (fr["label"] if (fr.get("function_rva") is not None or fr.get("no_pdata"))
                        else f"{fr['module']}!module_level(no_pe_bounds)")
                st = {"module": fr["module"], "function_rva": fr.get("function_rva"),
                      "function_end": fr.get("function_end"), "key": k,
                      "label": _lbl, "no_pdata": bool(fr.get("no_pdata")),
                      "inclusive_samples": 0.0, "exclusive_samples": 0.0,
                      "threads": Counter(), "phases": Counter(), "callers": Counter(),
                      "callees": Counter(), "rep_stacks": [], "sample_ips": Counter()}
                funcs[k] = st
            if fi == 0:
                st["exclusive_samples"] += w
                st["sample_ips"][fr["rva"]] += w
            if k not in seen_keys:
                seen_keys.add(k)
                st["inclusive_samples"] += w
                st["threads"][tid] += w
                if phase:
                    st["phases"][phase] += w
                if fi + 1 < frames_n:
                    caller = resolved[fi + 1]
                    ck = caller.get("key")
                    if ck:
                        st["callers"][f"{ck}@{_frame_label(caller)}"] += w
                if fi - 1 >= 0:
                    callee = resolved[fi - 1]
                    dk = callee.get("key")
                    if dk:
                        st["callees"][f"{dk}@{_frame_label(callee)}"] += w
                if len(st["rep_stacks"]) < 3:
                    st["rep_stacks"].append((t_ns, tid, w, resolved))
        if len(stack_records_meta) < 400:
            stack_records_meta.append((t_ns, tid, w, resolved))
        if progress is not None and (processed & 0x1FFF) == 0:
            now = time.perf_counter()
            if now - last_tick >= 0.5:
                progress.tick(processed, n, extra={"unique_stacks": unique_signatures})
                last_tick = now

    total = samples_total_weight or 1.0
    interval = sample_interval_ms or None
    est_total_cpu_from_samples = (total * interval) if interval else None
    norm_cpu_ms = process_cpu_ms if process_cpu_ms else est_total_cpu_from_samples
    functions = []
    for k, st in funcs.items():
        inc = st["inclusive_samples"]
        exc = st["exclusive_samples"]
        rep_labels = []
        for (rt, rtid, rw, rf) in st["rep_stacks"]:
            labels = [_frame_label(f) for f in rf[:24]]
            rep_labels.append({"t_ns": rt, "tid": rtid, "weight": rw, "frames_leaf_to_root": labels})
        entry = {
            "key": k, "module": st["module"], "label": st["label"],
            "function_rva": st["function_rva"],
            "no_pdata_boundary": bool(st.get("no_pdata")),
            "function_rva_hex": hex(st["function_rva"]) if st["function_rva"] is not None else None,
            "function_end": st["function_end"],
            "function_range": ([st["function_rva"], st["function_end"]] if st["function_rva"] is not None else None),
            "inclusive_samples": round(inc, 2), "exclusive_samples": round(exc, 2),
            "inclusive_pct": round(100.0 * inc / total, 3),
            "exclusive_pct": round(100.0 * exc / total, 3),
            "sample_count": round(inc, 2),
            "estimated_cpu_ms_exclusive": round((exc / total) * norm_cpu_ms, 2) if norm_cpu_ms else None,
            "estimated_cpu_ms_inclusive": round((inc / total) * norm_cpu_ms, 2) if norm_cpu_ms else None,
            "cpu_ms_source": ("process_cpu_time_normalized_by_sample_share" if process_cpu_ms
                              else ("samples_x_interval" if interval else None)),
            "main_thread_samples": round(sum(w for tid, w in st["threads"].items()
                                             if main_thread is not None and tid == main_thread), 2),
            "threads": [{"tid": tid, "samples": round(w, 2)} for tid, w in st["threads"].most_common(8)],
            "phases": dict(st["phases"]),
            "common_callers": [{"caller": k2, "samples": round(w, 2)} for k2, w in st["callers"].most_common(6)],
            "common_callees": [{"callee": k2, "samples": round(w, 2)} for k2, w in st["callees"].most_common(6)],
            "representative_stacks": rep_labels,
        }
        functions.append(entry)
    functions.sort(key=lambda f: (-f["inclusive_samples"], -f["exclusive_samples"], f["label"]))
    stack_records = []
    for (rt, rtid, rw, rf) in stack_records_meta:
        labels = [_frame_label(f) for f in rf[:40]]
        stack_records.append({"t_ns": rt, "tid": rtid,
                              "thread_role": "main" if (main_thread is not None and rtid == main_thread) else "worker",
                              "weight": rw, "frames": labels,
                              "has_unresolved": any(f.get("key") is None for f in rf)})
    return {
        "sample_count": n, "sample_weight": round(total, 2),
        "samples_with_stack": samples_with_stack,
        "stack_coverage_fraction": round(samples_with_stack / n, 4) if n else None,
        "captured_stack_samples": samples_with_stack,
        "ip_only_fallback_samples": ip_only_fallback_samples,
        "ip_only_fallback_fraction": round(ip_only_fallback_samples / n, 4) if n else None,
        "no_stack_no_ip_samples": no_stack_no_ip_samples,
        "samples_with_any_ip": samples_with_stack + ip_only_fallback_samples,
        "frames_total": total_frames, "frames_unresolved": unresolved_frames,
        "frame_resolution_fraction": round(1.0 - unresolved_frames / total_frames, 4) if total_frames else None,
        "leaf_unresolved_samples": int(leaf_unresolved_samples),
        "sample_interval_ms": interval,
        "estimated_total_cpu_ms_from_samples": round(est_total_cpu_from_samples, 2) if est_total_cpu_from_samples else None,
        "estimated_cpu_ms_used": round(norm_cpu_ms, 2) if norm_cpu_ms else None,
        "per_thread_samples": [{"tid": tid, "samples": round(w, 2)} for tid, w in per_thread.most_common()],
        "per_thread_frames_resolved": [{"tid": tid, "samples": round(w, 2)} for tid, w in per_thread_resolved.most_common()],
        "functions": functions,
        "stack_records": stack_records,
        "main_thread_samples": round(sum(w for tid, w in per_thread.items()
                                         if main_thread is not None and tid == main_thread), 2),
        "unique_stack_signatures": unique_signatures,
        "elapsed_ms": round((time.perf_counter() - t_start) * 1000.0, 1),
    }


def analyze_threads(dataset: EtwDataset, target_pid: int, main_thread: int | None,
                    phases: list[tuple[str, int, int]], start_ns: int, end_ns: int,
                    registry: ModuleRegistry | None = None, progress=None) -> dict:
    """Chronological state-machine thread accounting from CSwitch + ReadyThread.

    Thread identities are lifetime-aware: ThreadStart/ThreadStop events pair into
    per-lifetime records so a TID reused after ThreadStop never merges two threads'
    state.  State intervals are capped at each lifetime's observed stop; a
    terminated thread is never extended to the capture endpoint.

    Wait stacks are aggregated as raw signature bytes during the pass; only the
    top blocked-time signatures and top waits are resolved afterwards.  Direct
    wait intervals are also clipped to phase boundaries so they can be reconciled
    against the phase state accounting.
    """
    t_start = time.perf_counter()
    nc = len(dataset.cs_t)
    nr = len(dataset.rd_t)
    if nc == 0:
        return {"available": False, "reason": "no_cswitch_events", "threads": [], "phases": [],
                "waits": [], "main_thread_waits": [], "dependencies": [],
                "blocking_functions": [], "main_thread_blocking_functions": [],
                "wait_phase_reconciliation": {}, "thread_lifetimes_considered": 0}

    phase_lookup = PhaseLookup(phases)
    n_phases = len(phase_lookup.ranges)

    # ---- lifetime-aware thread identities --------------------------------
    raw_lifetimes = list(getattr(dataset, "thread_lifetimes", None) or [])
    if not raw_lifetimes:
        # Backward-compatible fallback for datasets built without the helper.
        tids = set(dataset.thread_start_by_tid) | set(dataset.thread_stop_by_tid)
        for tid in sorted(tids):
            raw_lifetimes.append({
                "tid": tid, "start_ns": dataset.thread_start_by_tid.get(tid),
                "stop_ns": dataset.thread_stop_by_tid.get(tid),
                "start_observed": tid in dataset.thread_start_by_tid,
                "stop_observed": tid in dataset.thread_stop_by_tid,
            })
    lifetimes: list[dict] = []
    for l in raw_lifetimes:
        l = dict(l)
        l["lifetime_id"] = len(lifetimes)
        lifetimes.append(l)
    for life in lifetimes:
        life["terminated"] = bool(life.get("stop_observed"))
    lives_by_tid: dict[int, list[dict]] = defaultdict(list)
    for life in lifetimes:
        lives_by_tid[int(life["tid"])].append(life)
    for arr in lives_by_tid.values():
        arr.sort(key=lambda l: (l["start_ns"] if l.get("start_ns") is not None else -10**30))
    lid_to_life: dict[int, dict] = {l["lifetime_id"]: l for l in lifetimes}

    def life_start(life: dict) -> int:
        s = life.get("start_ns")
        return int(s) if s is not None else int(start_ns)

    def life_end(life: dict) -> int:
        e = life.get("stop_ns")
        if e is None:
            return int(end_ns)
        return int(e) if e < end_ns else int(end_ns)

    def resolve_lifetime(tid: int, t_ns: int) -> dict:
        arr = lives_by_tid.get(tid)
        if not arr:
            life = {"lifetime_id": len(lifetimes), "tid": tid, "pid": target_pid,
                    "start_ns": t_ns, "stop_ns": None, "start_observed": False,
                    "stop_observed": False, "terminated": False,
                    "lifetime_index": len(lifetimes)}
            lifetimes.append(life)
            lid_to_life[life["lifetime_id"]] = life
            lives_by_tid[tid] = [life]
            return life
        chosen = None
        for life in arr:
            s = life.get("start_ns")
            e = life.get("stop_ns")
            if (s is None or int(s) <= t_ns) and (e is None or t_ns <= int(e)):
                chosen = life  # latest matching (arr is start-sorted)
        if chosen is not None:
            return chosen
        first_start = arr[0].get("start_ns")
        if first_start is not None and t_ns < int(first_start):
            # Kernel event slightly anticipates the ThreadStart record.
            return arr[0]
        # Event after the last observed ThreadStop for a known TID: it is a
        # trailing/out-of-order kernel record and must not create a phantom
        # lifetime or revive the terminated thread.  A genuine TID reuse has a
        # new ThreadStart event and therefore a new lifetime already.
        return None

    # per-lid accounting: [running, ready, blocked, unknown] milliseconds
    totals: dict[int, list] = {}
    phase_totals: dict[int, dict[str, list]] = {}
    state_by_lid: dict[int, int] = {}
    since_by_lid: dict[int, int] = {}
    reason_by_lid: dict[int, int] = {}
    active_wait: dict[int, dict] = {}
    cpu_running: dict[int, int | None] = {}
    waits_heap: list[tuple] = []
    main_waits_heap: list[tuple] = []
    wait_seq = 0
    sig_stats: dict[bytes, list] = {}
    dependencies: dict[tuple, list] = defaultdict(lambda: [0, 0.0, None, None, []])
    wake_by_ready = 0
    # Direct wait duration clipped to each phase for the main thread, used to
    # reconcile CF-switch wait extraction with phase accounting.
    main_direct_wait_phase: dict[str, float] = defaultdict(float)
    main_direct_wait_phase_count: dict[str, int] = defaultdict(int)
    main_wait_reasons: dict[int, list] = defaultdict(lambda: [0, 0.0])
    lived_events_seen = 0

    t_arr = dataset.cs_t
    rd_t_arr = dataset.rd_t

    # state codes: 0 unknown, 1 blocked, 2 ready, 3 running, 4 terminated
    # total array slots: [running, ready, blocked, unknown]
    TOTAL_SLOT = {0: 3, 1: 2, 2: 1, 3: 0, 4: 3}

    def account(lid: int, since: int, end_t: int, state_code: int):
        if end_t <= since:
            return
        life = lid_to_life.get(lid)
        if life is None:
            return
        lo = since if since > start_ns else start_ns
        hi = end_t if end_t < end_ns else end_ns
        ls = life_start(life)
        le = life_end(life)
        if lo < ls:
            lo = ls
        if hi > le:
            hi = le
        if hi <= lo:
            return
        state_idx = TOTAL_SLOT.get(state_code, 3)
        ms = (hi - lo) / 1e6
        tot = totals.get(lid)
        if tot is None:
            tot = [0.0, 0.0, 0.0, 0.0]
            totals[lid] = tot
            phase_totals[lid] = {}
        tot[state_idx] += ms
        pto = phase_totals[lid]
        for pname, ov in phase_lookup.overlaps(lo, hi):
            arr = pto.get(pname)
            if arr is None:
                arr = [0.0, 0.0, 0.0, 0.0]
                pto[pname] = arr
            arr[state_idx] += ov / 1e6

    def set_state(lid: int, state: int, t_ns: int, reason_idx: int | None = None):
        life = lid_to_life[lid]
        if lid in state_by_lid:
            account(lid, since_by_lid[lid], t_ns, state_by_lid[lid])
        else:
            base = life_start(life)
            base = base if base > start_ns else start_ns
            if t_ns > base:
                account(lid, base, t_ns, STATE_CODES["unknown"])  # before first observed switch
        state_by_lid[lid] = state
        since_by_lid[lid] = t_ns
        if reason_idx is not None:
            reason_by_lid[lid] = reason_idx
        if state == STATE_CODES["blocked"]:
            if lid not in active_wait:
                active_wait[lid] = {"start_ns": t_ns, "reason_idx": reason_idx or 0,
                                    "stack_off": 0, "stack_len": 0,
                                    "frame_offset": None, "state": "Wait"}

    def close_wait(lid: int, end_t: int, resolved_by_ready: bool, unobserved: bool,
                   t_for_sig: int):
        """Finalize active blocked wait; aggregate signature and heap."""
        nonlocal wait_seq
        w = active_wait.pop(lid, None)
        if w is None:
            return None
        life = lid_to_life[lid]
        tid = int(life["tid"])
        le = life_end(life)
        if end_t > le:
            end_t = le
        if end_t > end_ns:
            end_t = end_ns
        dur_ms = (end_t - w["start_ns"]) / 1e6
        if dur_ms < 0:
            dur_ms = 0.0
        soff, slen = w.get("stack_off", 0), w.get("stack_len", 0)
        if slen:
            sig = dataset.cs_pool[soff:soff + slen].tobytes()
        else:
            sig = b""
        st = sig_stats.get(sig)
        if st is None:
            # [count, total_ms, tid_counts, reason_counts, first, last, rep_start,
            #  rep_end, rep_tid, per_tid_ms]
            st = [0, 0.0, Counter(), Counter(), end_t, end_t, w["start_ns"], t_for_sig, tid, {}]
            sig_stats[sig] = st
        st[0] += 1
        st[1] += dur_ms
        st[2][tid] += 1
        st[3][w.get("reason_idx", 0)] += 1
        tms_map = st[9]
        tms_map[tid] = tms_map.get(tid, 0.0) + dur_ms
        if w["start_ns"] < st[4]:
            st[4] = w["start_ns"]
        if end_t > st[5]:
            st[5] = end_t
        wait_seq += 1
        item = (dur_ms, wait_seq, tid, w["start_ns"], end_t, w.get("reason_idx", 0), sig,
                resolved_by_ready, unobserved, lid)
        if len(waits_heap) < 600:
            heapq.heappush(waits_heap, item)
        elif dur_ms > waits_heap[0][0]:
            heapq.heapreplace(waits_heap, item)
        if main_thread is not None and tid == main_thread:
            if len(main_waits_heap) < 250:
                heapq.heappush(main_waits_heap, item)
            elif dur_ms > main_waits_heap[0][0]:
                heapq.heapreplace(main_waits_heap, item)
            rs = main_wait_reasons[w.get("reason_idx", 0)]
            rs[0] += 1
            rs[1] += dur_ms
            # Clip this wait to the capture window, lifetime bounds and phases.
            lo = max(w["start_ns"], start_ns, life_start(life))
            hi = min(end_t, end_ns, le)
            if hi > lo:
                for pname, ov in phase_lookup.overlaps(lo, hi):
                    main_direct_wait_phase[pname] += ov / 1e6
                    main_direct_wait_phase_count[pname] += 1
        return {"tid": tid, "lifetime_id": lid, "duration_ms": dur_ms, "signature": sig,
                "reason_idx": w.get("reason_idx", 0),
                "resolved_by_ready_event": resolved_by_ready, "ready_event_unobserved": unobserved}

    def cs_iter():
        arrays = (dataset.cs_t, dataset.cs_cpu, dataset.cs_old_tid, dataset.cs_old_pid,
                  dataset.cs_new_tid, dataset.cs_new_pid, dataset.cs_state, dataset.cs_reason,
                  dataset.cs_off, dataset.cs_len)
        if dataset.cs_sorted:
            return zip(*arrays)
        return iter(sorted(zip(*arrays), key=lambda x: x[0]))

    def rd_iter():
        arrays = (dataset.rd_t, dataset.rd_cpu, dataset.rd_tid, dataset.rd_pid)
        if dataset.rd_sorted:
            return zip(*arrays)
        return iter(sorted(zip(*arrays), key=lambda x: x[0]))

    ci = cs_iter()
    ri = rd_iter()
    c = next(ci, None)
    r = next(ri, None)
    processed = 0
    last_tick = time.perf_counter()
    while c is not None or r is not None:
        if c is not None and (r is None or c[0] <= r[0]):
            t_ns, cpu, old_tid, old_pid, new_tid, new_pid, st_code, reason_idx, stack_off, stack_len = c
            c = next(ci, None)
            processed += 1
            if old_pid == target_pid and old_tid:
                life = resolve_lifetime(int(old_tid), t_ns)
                if life is not None:
                    lid = life["lifetime_id"]
                    if st_code == STATE_CODES["blocked"]:
                        state_out = STATE_CODES["blocked"]
                    elif st_code == STATE_CODES["ready"]:
                        state_out = STATE_CODES["ready"]
                    else:
                        state_out = STATE_CODES["unknown"]
                    set_state(lid, state_out, t_ns, reason_idx)
                    if state_out == STATE_CODES["blocked"] and lid in active_wait:
                        active_wait[lid]["stack_off"] = stack_off
                        active_wait[lid]["stack_len"] = stack_len
                    if cpu >= 0:
                        cpu_running[cpu] = lid
            if new_pid == target_pid and new_tid:
                life = resolve_lifetime(int(new_tid), t_ns)
                if life is not None:
                    lid = life["lifetime_id"]
                    prev = state_by_lid.get(lid)
                    if prev == STATE_CODES["blocked"]:
                        close_wait(lid, t_ns, False, True, t_ns)
                        account(lid, since_by_lid.get(lid, t_ns), t_ns, STATE_CODES["blocked"])
                        state_by_lid[lid] = STATE_CODES["running"]
                        since_by_lid[lid] = t_ns
                    else:
                        set_state(lid, STATE_CODES["running"], t_ns)
                    if cpu >= 0:
                        cpu_running[cpu] = lid
            if cpu >= 0 and new_pid != target_pid:
                cpu_running[cpu] = None
        else:
            t_ns, cpu, wake_tid, wake_pid = r
            r = next(ri, None)
            processed += 1
            if wake_pid == target_pid and wake_tid:
                wake_by_ready += 1
                life = resolve_lifetime(int(wake_tid), t_ns)
                if life is None:
                    continue
                lid = life["lifetime_id"]
                if state_by_lid.get(lid) == STATE_CODES["blocked"]:
                    waker_lid = cpu_running.get(cpu) if cpu is not None and cpu >= 0 else None
                    wstart = since_by_lid.get(lid, t_ns)
                    w = close_wait(lid, t_ns, True, False, t_ns)
                    account(lid, wstart, t_ns, STATE_CODES["blocked"])
                    state_by_lid[lid] = STATE_CODES["ready"]
                    since_by_lid[lid] = t_ns
                    waker_tid = None
                    if waker_lid is not None and waker_lid in lid_to_life:
                        waker_tid = int(lid_to_life[waker_lid]["tid"])
                    if w is not None and waker_tid is not None:
                        d = dependencies[(waker_tid, int(wake_tid))]
                        d[0] += 1
                        d[1] += w["duration_ms"]
                        d[2] = t_ns if d[2] is None else min(d[2], t_ns)
                        d[3] = t_ns if d[3] is None else max(d[3], t_ns)
                        if len(d[4]) < 3:
                            d[4].append((t_ns, w["duration_ms"], w["reason_idx"], w["signature"]))
                else:
                    if state_by_lid.get(lid) != STATE_CODES["running"]:
                        set_state(lid, STATE_CODES["ready"], t_ns)
        if progress is not None and (processed & 0xFFFF) == 0:
            now = time.perf_counter()
            if now - last_tick >= 0.5:
                progress.tick(processed, nc + nr, extra={"threads": len(state_by_lid)})
                last_tick = now
        lived_events_seen += 1

    # Finalize open intervals and active waits at each lifetime's actual end
    # (ThreadStop when observed, otherwise capture end).  Terminated threads are
    # never extended to the capture endpoint.
    for life in lifetimes:
        lid = life["lifetime_id"]
        le = life_end(life)
        if lid in state_by_lid:
            account(lid, since_by_lid[lid], le, state_by_lid[lid])
            if lid in active_wait:
                close_wait(lid, le, False, False, le)
        else:
            # Thread observed only via start/stop lifetime events (no CSwitch).
            account(lid, life_start(life), le, STATE_CODES["unknown"])
    for lid in list(active_wait.keys()):
        if lid not in state_by_lid:
            close_wait(lid, life_end(lid_to_life[lid]), False, False, life_end(lid_to_life[lid]))

    if progress is not None:
        progress.end("thread_accounting", events=processed, extra={"threads": len(state_by_lid)})
        progress.begin("wait_dependency_analysis", total=len(sig_stats), unit="signatures")
    # ---- post-pass: resolve top signatures and waits ---------------------
    reason_names = dataset.reason_names
    resolved_sig_cache: dict[bytes, tuple] = {}
    if registry is not None:
        def frames_for_sig(sig: bytes, t_ns: int):
            got = resolved_sig_cache.get(sig)
            if got is None:
                got = _resolve_sig(registry, sig, t_ns)
                if len(resolved_sig_cache) < 5000:
                    resolved_sig_cache[sig] = got
            return got
    else:
        def frames_for_sig(sig: bytes, t_ns: int):
            return ()

    def first_user_frame(frames):
        # CSwitch stacks begin in kernel mode (ntoskrnl/dxgkrnl/win32k) and then
        # cross the syscall/user transition into target-process user modules.  The
        # first resolved user-mode frame is the direct user caller of the wait.
        for fr in frames:
            if fr.get("key"):
                return fr, frames.index(fr)
        return None, -1

    blocking = defaultdict(lambda: {"blocked_samples": 0, "blocked_ms": 0.0, "threads": Counter(),
                                    "thread_ms": defaultdict(float),
                                    "wait_reasons": Counter(), "callers": Counter(), "stacks": []})
    main_blocking = defaultdict(lambda: {"blocked_samples": 0, "blocked_ms": 0.0,
                                         "wait_reasons": Counter(), "stacks": []})
    no_stack_waits = 0
    no_stack_ms = 0.0
    # Prioritise signatures observed on the main/game thread (the critical path),
    # then remaining signatures by total blocked time.
    def _sig_priority(kv):
        st_v = kv[1]
        on_main = 0 if (main_thread is not None and main_thread in st_v[2]) else 1
        return (on_main, -st_v[1])
    sig_items = sorted(sig_stats.items(), key=_sig_priority)
    RESOLVE_SIG_LIMIT = 2500
    covered_ms = 0.0
    total_blocked_ms = sum(v[1] for v in sig_stats.values())
    for sig_i, (sig, st) in enumerate(sig_items[:RESOLVE_SIG_LIMIT]):
        if progress is not None and (sig_i & 0x3F) == 0:
            progress.tick(sig_i, min(RESOLVE_SIG_LIMIT, len(sig_items)),
                          extra={"resolved_ms": round(covered_ms, 1)})
        count, tms, tc, rc, first_ns, last_ns, rep_start, rep_end, rep_tid, tc_ms = st
        if sig:
            frames = frames_for_sig(sig, rep_start)
            leaf, leaf_i = first_user_frame(frames)
            leaf_label = leaf.get("label") if leaf else None
            if leaf_label:
                covered_ms += tms
                b = blocking[leaf_label]
                b["blocked_samples"] += count
                b["blocked_ms"] += tms
                for tid_x, c_x in tc.items():
                    b["threads"][tid_x] += c_x
                for tid_x, ms_x in tc_ms.items():
                    b["thread_ms"][tid_x] += ms_x
                for ridx, c_x in rc.items():
                    b["wait_reasons"][reason_names[ridx] if ridx < len(reason_names) else str(ridx)] += c_x
                if leaf_i + 1 < len(frames) and frames[leaf_i + 1].get("key"):
                    b["callers"][frames[leaf_i + 1]["key"]] += count
                if len(b["stacks"]) < 3:
                    b["stacks"].append([f["label"] for f in frames[:24]])
                if main_thread is not None and main_thread in tc_ms:
                    main_ms = tc_ms[main_thread]
                    mb = main_blocking[leaf_label]
                    mb["blocked_samples"] += tc.get(main_thread, 0)
                    mb["blocked_ms"] += main_ms
                    for ridx, c_x in rc.items():
                        mb["wait_reasons"][reason_names[ridx] if ridx < len(reason_names) else str(ridx)] += c_x
                    if len(mb["stacks"]) < 3:
                        mb["stacks"].append([f["label"] for f in frames[:24]])
            else:
                no_stack_waits += count
                no_stack_ms += tms
        else:
            no_stack_waits += count
            no_stack_ms += tms

    blocking_list = [{"function": k, "blocked_count": v["blocked_samples"],
                      "blocked_ms": round(v["blocked_ms"], 3),
                      "main_thread_blocked_ms": round(v["thread_ms"].get(main_thread, 0.0), 3) if main_thread is not None else 0.0,
                      "max_thread_blocked_ms": round(max(v["thread_ms"].values()), 3) if v["thread_ms"] else 0.0,
                      "threads_by_blocked_ms": [{"tid": t, "blocked_ms": round(ms, 3), "count": v["threads"].get(t, 0)}
                                                for t, ms in sorted(v["thread_ms"].items(), key=lambda kv2: -kv2[1])[:5]],
                      "threads": [{"tid": t, "count": c} for t, c in v["threads"].most_common(5)],
                      "wait_reasons": dict(v["wait_reasons"]),
                      "common_callers": [{"caller": c, "count": n} for c, n in v["callers"].most_common(5)],
                      "example_stacks": v["stacks"],
                      "leaf_selection": "first_resolved_user_mode_frame_below_kernel_transition",
                      "confidence": "statistical_inference_from_etw_cswitch_stack_and_ready_pairing"}
                     for k, v in blocking.items()]
    blocking_list.sort(key=lambda x: (-x["blocked_ms"], -x["blocked_count"]))
    main_blocking_list = [{"function": k, "blocked_count": v["blocked_samples"],
                           "blocked_ms": round(v["blocked_ms"], 3),
                           "wait_reasons": dict(v["wait_reasons"]),
                           "example_stacks": v["stacks"],
                           "thread": "main_candidate",
                           "thread_tid": main_thread,
                           "confidence": "statistical_inference_from_etw_cswitch_stack_and_ready_pairing"}
                          for k, v in main_blocking.items()]
    main_blocking_list.sort(key=lambda x: (-x["blocked_ms"], -x["blocked_count"]))

    def format_wait(item):
        dur_ms, seq, tid, s_ns, e_ns, ridx, sig, res_ready, unobs, lid = item
        frames = frames_for_sig(sig, s_ns) if sig else ()
        leaf, leaf_i = first_user_frame(frames)
        leaf_key = leaf.get("key") if leaf else None
        leaf_label = leaf.get("label") if leaf else None
        life = lid_to_life.get(lid, {})
        out = {
            "tid": tid, "lifetime_id": lid,
            "lifetime_index": life.get("lifetime_index", lid),
            "start_ns": s_ns, "end_ns": e_ns, "duration_ms": round(dur_ms, 3),
            "wait_reason": reason_names[ridx] if ridx < len(reason_names) else str(ridx),
            "state": "Wait",
            "is_main_candidate_thread": tid == main_thread,
            "stack_functions": [f["label"] for f in frames[:24]],
            "stack_keys": [f.get("key") for f in frames[:24]],
            "leaf_function_key": leaf_key, "leaf_function": leaf_label,
            "leaf_function_selection": "first_resolved_user_mode_frame" if leaf else None,
            "leaf_stack_index": leaf_i if leaf else None,
            "leaf_frame_offset": leaf.get("frame_offset") if leaf else None,
            "stack_available": bool(frames),
            "stack_frame_count": len(frames),
        }
        if res_ready:
            out["resolved_by_ready_event"] = True
        if unobs:
            out["ready_event_unobserved"] = True
        if not res_ready and not unobs:
            out["unresolved_at_capture_end"] = True
        return out

    # Global wait ranking (main-first then duration), deduped by sequence.
    merged_waits = {}
    for it in list(waits_heap) + list(main_waits_heap):
        merged_waits[it[1]] = it  # dedup by sequence
    waits_out = [format_wait(item) for item in sorted(
        merged_waits.values(), key=lambda x: (0 if x[2] == main_thread else 1, -x[0]))[:450]]
    # Independent main-thread wait ranking (never crowded out by global waits).
    main_waits_out = [format_wait(item) for item in sorted(
        {it[1]: it for it in main_waits_heap}.values(), key=lambda x: -x[0])[:250]]

    deps_out = []
    for (waker, waiter), d in dependencies.items():
        examples = []
        for (t_ns, ms, ridx, sig) in d[4]:
            frames = frames_for_sig(sig, t_ns) if sig else ()
            leaf, _li = first_user_frame(frames)
            examples.append({"t_ns": t_ns, "wait_ms": ms,
                             "wait_reason": reason_names[ridx] if ridx < len(reason_names) else str(ridx),
                             "leaf_function": leaf.get("label") if leaf else None})
        deps_out.append({"waker_tid": waker, "waiter_tid": waiter, "count": d[0],
                         "total_wait_ms": round(d[1], 3), "first_ns": d[2], "last_ns": d[3],
                         "examples": examples})
    deps_out.sort(key=lambda x: -x["total_wait_ms"])

    # ---- thread summaries (one entry per lifetime identity) --------------
    def phase_dict_lid(lid: int):
        out = {}
        for pname, arr in (phase_totals.get(lid) or {}).items():
            d = {}
            for i, nm in enumerate(("running", "ready", "blocked", "unknown")):
                if arr[i]:
                    d[nm] = round(arr[i], 3)
            out[pname] = d
        return out

    def totals_dict_arr(arr):
        d = {}
        for i, nm in enumerate(("running", "ready", "blocked", "unknown")):
            if arr[i] or nm in ("running", "ready", "blocked", "unknown"):
                d[nm] = round(arr[i], 3)
        return d

    def agg_for_tid(tid: int):
        arr = [0.0, 0.0, 0.0, 0.0]
        phases: dict[str, list] = {}
        for life in lives_by_tid.get(tid, []):
            lid = life["lifetime_id"]
            tarr = totals.get(lid)
            if tarr:
                for i in range(4):
                    arr[i] += tarr[i]
            for pname, parr in (phase_totals.get(lid) or {}).items():
                dst = phases.setdefault(pname, [0.0, 0.0, 0.0, 0.0])
                for i in range(4):
                    dst[i] += parr[i]
        return arr, phases

    thread_summaries = []
    duration_total_ms = max(1.0, (end_ns - start_ns) / 1e6)
    for life in lifetimes:
        lid = life["lifetime_id"]
        arr = totals.get(lid, [0.0, 0.0, 0.0, 0.0])
        if not any(arr) and not (life.get("start_observed") or life.get("stop_observed")):
            continue
        ls = life_start(life)
        le = life_end(life)
        thread_summaries.append({
            "tid": int(life["tid"]), "lifetime_id": lid,
            "lifetime_index": life.get("lifetime_index", lid),
            "is_main_candidate": (main_thread is not None and int(life["tid"]) == main_thread),
            "lifetime_start_ns": ls, "lifetime_stop_ns": (int(life["stop_ns"]) if life.get("stop_ns") is not None else None),
            "lifetime_start_ms_from_s00": round((ls - start_ns) / 1e6, 3),
            "lifetime_end_ms_from_s00": round((le - start_ns) / 1e6, 3),
            "terminated": bool(life.get("stop_observed")),
            "start_observed": bool(life.get("start_observed")),
            "running_ms": round(arr[0], 3), "ready_ms": round(arr[1], 3),
            "blocked_ms": round(arr[2], 3), "unknown_ms": round(arr[3], 3),
            "cpu_cores_avg": round(arr[0] / duration_total_ms, 4),
            "phases": phase_dict_lid(lid),
        })
    thread_summaries.sort(key=lambda x: (-(0 if x["is_main_candidate"] else 1),
                                         -(x["running_ms"] + x["blocked_ms"]), x["tid"], x["lifetime_id"]))
    if main_thread is not None:
        main_arr, main_ph = agg_for_tid(main_thread)
        main_tot = totals_dict_arr(main_arr)
        main_phases = {}
        for pname, arr in main_ph.items():
            d = {}
            for i, nm in enumerate(("running", "ready", "blocked", "unknown")):
                if arr[i]:
                    d[nm] = round(arr[i], 3)
            main_phases[pname] = d
    else:
        main_tot, main_phases = {}, {}

    # ---- wait/phase reconciliation ----------------------------------------
    main_blocked_by_phase: dict[str, float] = {}
    if main_thread is not None:
        for life in lives_by_tid.get(main_thread, []):
            for pname, parr in (phase_totals.get(life["lifetime_id"]) or {}).items():
                main_blocked_by_phase[pname] = main_blocked_by_phase.get(pname, 0.0) + parr[2]
    recon_phases = []
    for pname in [r[2] for r in phase_lookup.ranges]:
        if not pname:
            continue
        acct = round(main_blocked_by_phase.get(pname, 0.0), 3)
        direct = round(main_direct_wait_phase.get(pname, 0.0), 3)
        recon_phases.append({
            "phase": pname,
            "main_blocked_accounted_ms": acct,
            "main_direct_wait_clipped_ms": direct,
            "delta_ms": round(direct - acct, 3),
            "main_direct_wait_count": int(main_direct_wait_phase_count.get(pname, 0)),
        })
    total_acct = round(sum(v for v in main_blocked_by_phase.values()), 3)
    total_direct = round(sum(v for v in main_direct_wait_phase.values()), 3)
    wait_phase_reconciliation = {
        "note": ("Direct wait extraction (CSwitch switch-out paired with ReadyThread/switch-in) "
                 "is clipped to phase boundaries and lifetime bounds; it should equal the phase "
                 "state-machine blocked total for the main thread."),
        "main_blocked_accounted_ms": total_acct,
        "main_direct_wait_clipped_ms": total_direct,
        "delta_ms": round(total_direct - total_acct, 3),
        "phases": recon_phases,
    }

    main_reason_ranking = [
        {"wait_reason": reason_names[ridx] if ridx < len(reason_names) else str(ridx),
         "count": int(v[0]), "blocked_ms": round(v[1], 3)}
        for ridx, v in sorted(main_wait_reasons.items(), key=lambda kv: -kv[1][1])
    ]
    reused_tids = sorted(tid for tid, arr in lives_by_tid.items() if len(arr) > 1)

    elapsed_ms = round((time.perf_counter() - t_start) * 1000.0, 1)
    if progress is not None:
        progress.end("wait_dependency_analysis", events=len(sig_items),
                     extra={"resolved_signatures": min(RESOLVE_SIG_LIMIT, len(sig_items)),
                            "distinct": len(sig_items)})
    return {
        "available": True,
        "events_cswitch": nc, "events_ready": nr,
        "threads_started": len(lifetimes), "threads_in_switch_trace": len(state_by_lid),
        "thread_lifetimes_considered": len(lifetimes),
        "tid_reuse_detected": reused_tids,
        "thread_identity_model": "lifetime_aware_start_stop_capped",
        "main_thread_totals_ms": main_tot,
        "main_thread_phases_ms": main_phases,
        "threads": thread_summaries[:400],
        "waits": waits_out,
        "main_thread_waits": main_waits_out,
        "main_thread_wait_reason_ranking": main_reason_ranking,
        "dependencies": deps_out,
        "blocking_functions": blocking_list,
        "main_thread_blocking_functions": main_blocking_list[:80],
        "ready_events_used": wake_by_ready,
        "wait_count": sum(v[0] for v in sig_stats.values()),
        "blocked_ms_total": round(total_blocked_ms, 3),
        "distinct_wait_stack_signatures": len(sig_stats),
        "resolved_wait_stack_signatures": min(RESOLVE_SIG_LIMIT, len(sig_stats)),
        "resolved_signature_blocked_ms_coverage": round(covered_ms / total_blocked_ms, 4) if total_blocked_ms else None,
        "no_stack_wait_count": no_stack_waits, "no_stack_wait_ms": round(no_stack_ms, 3),
        "wait_phase_reconciliation": wait_phase_reconciliation,
        "state_machine_elapsed_ms": elapsed_ms,
        "limitations": [
            "blocked/ready classification uses kernel CSwitch old-state and ReadyThread pairing",
            "thread state intervals are terminated at observed ThreadStop events and are never extended to the capture endpoint",
            "TIDs are lifetime-aware: a TID reused after ThreadStop is a separate identity",
            "switch-out stack is attributed to the switched-out thread; stacks may be absent if WPR stack keywords were not captured",
            "waits without a ready event are flagged ready_event_unobserved",
            f"wait-stack resolution covers the top {RESOLVE_SIG_LIMIT} distinct signatures by blocked time; aggregate coverage is reported",
        ],
    }


def analyze_files(dataset: EtwDataset, target_pid: int, phases: list[tuple[str, int, int]],
                  progress=None) -> dict:
    """File/disk analysis with identity maps (file_object/file_key) and indexed repeats."""
    phase_lookup = PhaseLookup(phases)
    creates = dataset.file_creates
    rws = dataset.file_rws
    disks = dataset.disks
    hardfaults = dataset.hardfaults

    # Identity pairing: file_object -> path from creates/rws; file_key -> path from rws.
    file_obj_path: dict[int, str] = {}
    file_key_path: dict[int, str] = {}
    for c in creates:
        fo = c.get("file_object") or 0
        pth = c.get("path") or ""
        if fo and pth:
            file_obj_path[fo] = pth
    for r in rws:
        pth = r.get("path") or ""
        if pth:
            fo = r.get("file_object") or 0
            if fo:
                file_obj_path.setdefault(fo, pth)
            fk = r.get("file_key") or 0
            if fk:
                file_key_path.setdefault(fk, pth)

    def classify(path: str) -> str:
        p = (path or "").lower().replace("/", "\\")
        base = p.rsplit("\\", 1)[-1] if p else ""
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
        if any(s in p for s in ("shadercache", "shader_archive", "shadercode", "shaderbytecode", "pipelinecache",
                                ".upipelinecache", "pso", "d3dscache", "shaderlibrary")):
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

    per_file: dict[str, dict] = {}
    class_cache: dict[str, str] = {}

    def entry(path: str):
        f = per_file.get(path)
        if f is None:
            cls = class_cache.get(path)
            if cls is None:
                cls = classify(path)
                class_cache[path] = cls
            f = {"path": path, "class": cls, "open_count": 0, "read_ops": 0, "read_bytes": 0,
                 "write_ops": 0, "write_bytes": 0, "small_read_ops": 0, "small_read_bytes": 0,
                 "first_ns": None, "last_ns": None, "first_open_ns": None, "last_open_ns": None,
                 "distinct_offsets_read": set(), "phases_read": Counter(), "reads_by_size": Counter(),
                 "threads": Counter()}
            per_file[path] = f
        return f

    for e in creates:
        p = e.get("path") or ""
        if not p:
            fo = e.get("file_object") or 0
            p = file_obj_path.get(fo, "")
            if not p:
                continue
        f = entry(p)
        t = e["t_ns"]
        f["open_count"] += 1
        f["first_open_ns"] = t if f["first_open_ns"] is None else min(f["first_open_ns"], t)
        f["last_open_ns"] = t if f["last_open_ns"] is None else max(f["last_open_ns"], t)
        f["first_ns"] = t if f["first_ns"] is None else min(f["first_ns"], t)
        f["last_ns"] = t if f["last_ns"] is None else max(f["last_ns"], t)

    repeated_ranges = Counter()
    small_reads = 0
    small_read_bytes = 0
    total_read_ops = 0
    total_read_bytes = 0
    write_ops = 0
    write_bytes = 0
    rw_to = rws
    for i, e in enumerate(rw_to):
        p = e.get("path") or ""
        if not p:
            p = file_obj_path.get(e.get("file_object") or 0, "")
            if not p:
                continue
        size = e.get("size") or 0
        t = e["t_ns"]
        f = entry(p)
        f["first_ns"] = t if f["first_ns"] is None else min(f["first_ns"], t)
        f["last_ns"] = t if f["last_ns"] is None else max(f["last_ns"], t)
        if e.get("op") == "write":
            f["write_ops"] += 1
            f["write_bytes"] += size
            write_ops += 1
            write_bytes += size
        else:
            total_read_ops += 1
            total_read_bytes += size
            f["read_ops"] += 1
            f["read_bytes"] += size
            off = e.get("offset") or 0
            f["distinct_offsets_read"].add(off)
            if size < 1 << 30:
                f["reads_by_size"][size] += 1
            else:
                f["reads_by_size"][1 << 30] += 1
            tid = e.get("tid")
            f["threads"][tid] += 1
            ph = phase_lookup.find(t)
            if ph:
                f["phases_read"][ph] += 1
            if size <= 4096:
                f["small_read_ops"] += 1
                f["small_read_bytes"] += size
                small_reads += 1
                small_read_bytes += size
            repeated_ranges[(p, off, size)] += 1
        if progress is not None and (i & 0x3FFF) == 0:
            progress.tick(i, len(rw_to), extra={"files": len(per_file)})

    repeated = [{"path": p, "offset": off, "size": size, "count": c}
                for (p, off, size), c in repeated_ranges.items() if c > 1]
    repeated.sort(key=lambda x: (-x["count"] * x["size"], -x["count"]))

    # Disk relevance: match known paths / file_key identity / game-path keywords.
    known_paths = per_file
    disk_total_ms = 0.0
    disk_service_ms = 0.0
    disk_bytes = 0
    relevant_disk = []
    for i, e in enumerate(disks):
        path = e.get("path") or ""
        if not path:
            path = file_key_path.get(e.get("file_key") or 0, "")
            e["resolved_path"] = path
        if path:
            low = path.lower()
            # Never attribute the profiler's own WPR collector ETL / capture outputs
            # to the game.  The WPR session name contains "RebirthStartup", which
            # otherwise matches the "rebirth" relevance keyword.
            if ("wpr_initiated" in low or "wpr_" in low or "\\captures\\startup\\" in low
                    or low.endswith(".etl")):
                continue
            if path not in known_paths and not any(k in low for k in (
                    "final fantasy", "ff7", "steamapps", "ue4ss", ".ucas", ".utoc", ".pak", ".pdb")):
                continue
        relevant_disk.append(e)
        disk_total_ms += e.get("elapsed_ms") or 0.0
        disk_service_ms += e.get("service_ms") or 0.0
        disk_bytes += e.get("size") or 0
        if progress is not None and (i & 0x3FFF) == 0:
            progress.tick(len(rw_to) + i, len(rw_to) + len(disks), extra={"disk": len(relevant_disk)})
    relevant_disk.sort(key=lambda e: -float(e.get("elapsed_ms") or 0.0))
    slow_ops = [{"t_ns": e["t_ns"], "path": e.get("path") or e.get("resolved_path") or "",
                 "size": e.get("size"), "offset": e.get("offset"), "elapsed_ms": e.get("elapsed_ms"),
                 "service_ms": e.get("service_ms"), "op": e.get("op"), "disk": e.get("disk"),
                 "phase": phase_lookup.find(e["t_ns"])} for e in relevant_disk[:60]]

    per_class = defaultdict(lambda: {"files": 0, "open_count": 0, "read_ops": 0, "read_bytes": 0,
                                     "write_bytes": 0, "small_read_ops": 0, "first_ns": None, "last_ns": None})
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
    hf_paths = Counter((e.get("path") or file_key_path.get(e.get("file_key") or 0, "") or "<unknown>")
                       for e in hardfaults)
    hardfault_summary = {"count": len(hardfaults),
                         "bytes": sum(e.get("bytes") or 0 for e in hardfaults),
                         "elapsed_ms_sum": round(sum(e.get("elapsed_ms") or 0.0 for e in hardfaults), 3),
                         "top_files": hf_paths.most_common(15)}
    return {
        "available": bool(creates or rws or disks),
        "summary": {
            "file_creates": len(creates), "read_ops": total_read_ops, "read_bytes": total_read_bytes,
            "write_ops": write_ops, "write_bytes": write_bytes,
            "unique_paths": len(per_file), "small_read_ops": small_reads, "small_read_bytes": small_read_bytes,
            "repeated_open_paths": sum(1 for f in per_file.values() if f["open_count"] > 1),
            "repeated_range_entries": len(repeated),
            "disk_events_relevant": len(relevant_disk), "disk_bytes": disk_bytes,
            "disk_elapsed_ms_sum": round(disk_total_ms, 3), "disk_service_ms_sum": round(disk_service_ms, 3),
            "hard_faults_count": len(hardfaults), "hard_faults_bytes": hardfault_summary["bytes"],
            "minor_page_faults_count": dataset.pagefault_count,
        },
        "classes": {k: dict(v) for k, v in sorted(per_class.items(), key=lambda kv: -kv[1]["read_bytes"])},
        "top_files_by_bytes": files_out[:120],
        "top_files_by_opens": sorted(files_out, key=lambda x: (-x["open_count"], x["path"]))[:60],
        "top_files_by_small_reads": sorted(files_out, key=lambda x: (-x["small_read_ops"], x["path"]))[:40],
        "repeated_ranges_top": repeated[:80],
        "repeated_opens_top": [{"path": p, "opens": f["open_count"]}
                               for p, f in sorted(per_file.items(), key=lambda kv: (-kv[1]["open_count"], kv[0]))
                               if f["open_count"] > 1][:40],
        "slow_disk_operations": slow_ops,
        "hard_faults": hardfault_summary,
        "limitations": [
            "File IO events provide sizes/offsets/counts but not per-operation latency; disk latency comes from DiskIO events matched by path heuristics",
            "IoStore container offsets are not resolved to individual package identities here",
            "Relevant DiskIO filtering excludes unrelated system disk traffic unless the path matches game paths",
        ],
    }


def analyze_gpu(dataset: EtwDataset, target_pid: int) -> dict:
    present_all = list(dataset.gpu_present_raw)
    if present_all:
        if any(p["t_ns"] < q["t_ns"] for p, q in zip(present_all, present_all[1:])):
            present_all.sort(key=lambda x: x["t_ns"])
    presents = []
    for e in present_all:
        ev = (e.get("event") or "")
        low = ev.lower()
        # Extractor/TraceEvent naming variants:
        #   IDXGISwapChain::Present_Start (manual builder) / Present/Start (dynamic)
        norm = low.replace("_", "/").replace("::", "/")
        if "present" in norm and (norm.endswith("/start") or norm.endswith("/stop")
                                  or norm in ("present", "present/start", "present/stop")
                                  or norm.endswith("/begin") or norm.endswith("/end")):
            presents.append(e)
    # Prefer the swap-chain Present start event from the DXGI provider.
    def _is_swapchain_start(e):
        norm = (e.get("event") or "").lower().replace("_", "/").replace("::", "/")
        return norm.endswith("present/start") or norm == "present/start"
    first_present = None
    for e in presents:
        if _is_swapchain_start(e) and "dxgi" in (e.get("provider") or "").lower():
            first_present = e
            break
    if first_present is None:
        for e in presents:
            if _is_swapchain_start(e):
                first_present = e
                break
    return {
        "available": dataset.gpu_event_count > 0,
        "gpu_event_count": dataset.gpu_event_count,
        "present_candidates": len(presents),
        "providers": dict(dataset.gpu_provider_counts),
        "first_present_start_ns": first_present["t_ns"] if first_present else None,
        "first_present_event": ({"provider": first_present.get("provider"), "event": first_present.get("event"),
                                 "t_ns": first_present["t_ns"], "fields": first_present.get("fields")}
                                if first_present else None),
        "samples": [{"t_ns": e["t_ns"], "provider": e.get("provider"), "event": e.get("event"),
                     "fields": e.get("fields")} for e in presents[:40]],
        "limitations": [
            "Presentation observation depends on DXGI/D3D provider events present in the ETL; absence is reported, not inferred",
            "A present event proves a swap-chain presentation was requested/completed, not that visible non-black content existed",
        ],
    }

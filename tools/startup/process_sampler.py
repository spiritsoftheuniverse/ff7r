"""Low-overhead process/thread counter sampler (ctypes only).

Samples process CPU, memory, IO counters and per-thread CPU time while Rebirth
starts.  It does not touch the game process beyond query APIs and never injects
code.  This is a *sampling* source: its intervals carry the sampling uncertainty
recorded in each sample.
"""
from __future__ import annotations

import ctypes
from ctypes import wintypes
import json
import os
import threading
import time
from pathlib import Path

from .schema import QPC_FREQ, QpcToUtc, qpc_now

_k32 = ctypes.WinDLL("kernel32", use_last_error=True)
_psapi = ctypes.WinDLL("psapi", use_last_error=True)

PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_VM_READ = 0x0010
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
THREAD_QUERY_INFORMATION = 0x0040
THREAD_QUERY_LIMITED_INFORMATION = 0x0800
STILL_ACTIVE = 259
TH32CS_SNAPTHREAD = 0x00000004
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value


class FILETIME(ctypes.Structure):
    _fields_ = [("dwLowDateTime", wintypes.DWORD), ("dwHighDateTime", wintypes.DWORD)]


def _ft_to_100ns(ft: FILETIME) -> int:
    return (int(ft.dwHighDateTime) << 32) | int(ft.dwLowDateTime)


class PROCESS_MEMORY_COUNTERS_EX(ctypes.Structure):
    _fields_ = [
        ("cb", wintypes.DWORD),
        ("PageFaultCount", wintypes.DWORD),
        ("PeakWorkingSetSize", ctypes.c_size_t),
        ("WorkingSetSize", ctypes.c_size_t),
        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
        ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
        ("PagefileUsage", ctypes.c_size_t),
        ("PeakPagefileUsage", ctypes.c_size_t),
        ("PrivateUsage", ctypes.c_size_t),
    ]


class IO_COUNTERS(ctypes.Structure):
    _fields_ = [
        ("ReadOperationCount", ctypes.c_ulonglong),
        ("WriteOperationCount", ctypes.c_ulonglong),
        ("OtherOperationCount", ctypes.c_ulonglong),
        ("ReadTransferCount", ctypes.c_ulonglong),
        ("WriteTransferCount", ctypes.c_ulonglong),
        ("OtherTransferCount", ctypes.c_ulonglong),
    ]


class THREADENTRY32(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("cntUsage", wintypes.DWORD),
        ("th32ThreadID", wintypes.DWORD),
        ("th32OwnerProcessID", wintypes.DWORD),
        ("tpBasePri", wintypes.LONG),
        ("tpDeltaPri", wintypes.LONG),
        ("dwFlags", wintypes.DWORD),
    ]


_k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
_k32.OpenProcess.restype = wintypes.HANDLE
_k32.CloseHandle.argtypes = [wintypes.HANDLE]
_k32.GetProcessTimes.argtypes = [wintypes.HANDLE] + [ctypes.POINTER(FILETIME)] * 4
_k32.GetProcessTimes.restype = wintypes.BOOL
_k32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
_k32.GetExitCodeProcess.restype = wintypes.BOOL
_k32.GetProcessHandleCount.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
_k32.GetProcessHandleCount.restype = wintypes.BOOL
_k32.GetProcessIoCounters.argtypes = [wintypes.HANDLE, ctypes.POINTER(IO_COUNTERS)]
_k32.GetProcessIoCounters.restype = wintypes.BOOL
_psapi.GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESS_MEMORY_COUNTERS_EX), wintypes.DWORD]
_psapi.GetProcessMemoryInfo.restype = wintypes.BOOL
_k32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
_k32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
_k32.Thread32First.argtypes = [wintypes.HANDLE, ctypes.POINTER(THREADENTRY32)]
_k32.Thread32First.restype = wintypes.BOOL
_k32.Thread32Next.argtypes = [wintypes.HANDLE, ctypes.POINTER(THREADENTRY32)]
_k32.Thread32Next.restype = wintypes.BOOL
_k32.OpenThread.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
_k32.OpenThread.restype = wintypes.HANDLE
_k32.GetThreadTimes.argtypes = [wintypes.HANDLE] + [ctypes.POINTER(FILETIME)] * 4
_k32.GetThreadTimes.restype = wintypes.BOOL

TH32CS_SNAPPROCESS = 0x00000002


class PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD), ("cntUsage", wintypes.DWORD), ("th32ProcessID", wintypes.DWORD),
        ("th32DefaultHeapID", ctypes.c_size_t), ("th32ModuleID", wintypes.DWORD), ("cntThreads", wintypes.DWORD),
        ("th32ParentProcessID", wintypes.DWORD), ("pcPriClassBase", wintypes.LONG), ("dwFlags", wintypes.DWORD),
        ("szExeFile", wintypes.WCHAR * 260),
    ]


_k32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
_k32.Process32FirstW.restype = wintypes.BOOL
_k32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
_k32.Process32NextW.restype = wintypes.BOOL


def list_processes() -> list[dict]:
    """Snapshot of processes (pid, ppid, exe name, thread count)."""
    snap = _k32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if not snap or snap == INVALID_HANDLE_VALUE:
        return []
    out = []
    try:
        pe = PROCESSENTRY32W()
        pe.dwSize = ctypes.sizeof(pe)
        ok = _k32.Process32FirstW(snap, ctypes.byref(pe))
        while ok:
            out.append({
                "pid": int(pe.th32ProcessID), "ppid": int(pe.th32ParentProcessID),
                "name": pe.szExeFile, "threads": int(pe.cntThreads),
            })
            pe.dwSize = ctypes.sizeof(pe)
            ok = _k32.Process32NextW(snap, ctypes.byref(pe))
    finally:
        _k32.CloseHandle(snap)
    return out


def find_game_processes(exe_name: str = "ff7rebirth_.exe") -> list[dict]:
    lname = exe_name.lower()
    return [p for p in list_processes() if p["name"].lower() == lname]


def process_image_path(pid: int) -> str | None:
    """Full image path for a PID via QueryFullProcessImageNameW (query-only)."""
    try:
        k32 = _k32
        k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        h = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
        if not h:
            return None
        try:
            buf = ctypes.create_unicode_buffer(1024)
            size = wintypes.DWORD(len(buf))
            fn = getattr(k32, "QueryFullProcessImageNameW", None)
            if fn is None:
                return None
            fn.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)]
            fn.restype = wintypes.BOOL
            if not fn(h, 0, buf, ctypes.byref(size)):
                return None
            return buf.value
        finally:
            _k32.CloseHandle(h)
    except Exception:
        return None


def process_alive(pid: int) -> bool:
    """True if the PID exists and is not exited (uses query-only handles)."""
    try:
        h = open_process(int(pid))
        if not h:
            return False
        try:
            code = wintypes.DWORD(0)
            if not _k32.GetExitCodeProcess(h, ctypes.byref(code)):
                return False
            return int(code.value) == STILL_ACTIVE
        finally:
            _k32.CloseHandle(h)
    except Exception:
        return False


def describe_process(pid: int, name: str | None = None) -> dict:
    """Identity evidence for a candidate target process."""
    return {
        "pid": int(pid),
        "name": name,
        "image_path": process_image_path(pid),
        "creation_time_utc_ns": process_creation_utc_ns(pid),
        "alive": process_alive(pid),
    }


def open_process(pid: int):
    h = _k32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid)
    if not h:
        h = _k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    return h


def process_creation_utc_ns(pid: int) -> int | None:
    h = open_process(pid)
    if not h:
        return None
    try:
        c, e, k, u = FILETIME(), FILETIME(), FILETIME(), FILETIME()
        if not _k32.GetProcessTimes(h, ctypes.byref(c), ctypes.byref(e), ctypes.byref(k), ctypes.byref(u)):
            return None
        return (_ft_to_100ns(c) - 116444736000000000) * 100
    finally:
        _k32.CloseHandle(h)


def read_process_counters(h) -> dict | None:
    c, e, k, u = FILETIME(), FILETIME(), FILETIME(), FILETIME()
    if not _k32.GetProcessTimes(h, ctypes.byref(c), ctypes.byref(e), ctypes.byref(k), ctypes.byref(u)):
        return None
    out = {
        "cpu_user_s": _ft_to_100ns(u) / 1e7,
        "cpu_kernel_s": _ft_to_100ns(k) / 1e7,
        "creation_utc_ns": (_ft_to_100ns(c) - 116444736000000000) * 100,
    }
    mem = PROCESS_MEMORY_COUNTERS_EX()
    mem.cb = ctypes.sizeof(mem)
    if _psapi.GetProcessMemoryInfo(h, ctypes.byref(mem), mem.cb):
        out.update({
            "working_set_bytes": int(mem.WorkingSetSize),
            "private_bytes": int(mem.PrivateUsage),
            "peak_working_set_bytes": int(mem.PeakWorkingSetSize),
            "page_faults": int(mem.PageFaultCount),
        })
    io = IO_COUNTERS()
    if _k32.GetProcessIoCounters(h, ctypes.byref(io)):
        out.update({
            "io_read_bytes": int(io.ReadTransferCount),
            "io_write_bytes": int(io.WriteTransferCount),
            "io_read_ops": int(io.ReadOperationCount),
            "io_write_ops": int(io.WriteOperationCount),
            "io_other_ops": int(io.OtherOperationCount),
        })
    handles = wintypes.DWORD(0)
    if _k32.GetProcessHandleCount(h, ctypes.byref(handles)):
        out["handles"] = int(handles.value)
    code = wintypes.DWORD(0)
    if _k32.GetExitCodeProcess(h, ctypes.byref(code)):
        out["exit_code"] = int(code.value)
        out["running"] = int(code.value) == STILL_ACTIVE
    return out


def read_threads(pid: int) -> list[dict]:
    snap = _k32.CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0)
    if not snap or snap == INVALID_HANDLE_VALUE:
        return []
    threads = []
    try:
        te = THREADENTRY32()
        te.dwSize = ctypes.sizeof(te)
        ok = _k32.Thread32First(snap, ctypes.byref(te))
        while ok:
            if te.th32OwnerProcessID == pid:
                th = _k32.OpenThread(THREAD_QUERY_INFORMATION, False, te.th32ThreadID)
                if not th:
                    th = _k32.OpenThread(THREAD_QUERY_LIMITED_INFORMATION, False, te.th32ThreadID)
                if th:
                    try:
                        c, e, k, u = FILETIME(), FILETIME(), FILETIME(), FILETIME()
                        if _k32.GetThreadTimes(th, ctypes.byref(c), ctypes.byref(e), ctypes.byref(k), ctypes.byref(u)):
                            threads.append({
                                "tid": int(te.th32ThreadID),
                                "cpu_user_s": _ft_to_100ns(u) / 1e7,
                                "cpu_kernel_s": _ft_to_100ns(k) / 1e7,
                                "creation_utc_ns": (_ft_to_100ns(c) - 116444736000000000) * 100,
                            })
                    finally:
                        _k32.CloseHandle(th)
            te.dwSize = ctypes.sizeof(te)
            ok = _k32.Thread32Next(snap, ctypes.byref(te))
    finally:
        _k32.CloseHandle(snap)
    return threads


class ProcessSampler(threading.Thread):
    def __init__(self, pid: int, process_path: Path, thread_path: Path, clock: QpcToUtc,
                 interval_ms: int = 100, thread_interval_ms: int = 250):
        super().__init__(name="startup-process-sampler", daemon=True)
        self.pid = pid
        self.process_path = Path(process_path)
        self.thread_path = Path(thread_path)
        self.clock = clock
        self.interval_s = max(0.02, interval_ms / 1000.0)
        self.thread_interval_s = max(0.05, thread_interval_ms / 1000.0)
        self.stop_event = threading.Event()
        self.samples = 0
        self.thread_samples = 0
        self.max_lag_ms = 0.0
        self.max_sample_ms = 0.0
        self.errors: list[str] = []
        self.exited = False
        self.exit_code = None
        self.creation_utc_ns = process_creation_utc_ns(pid)

    def run(self):
        pf = open(self.process_path, "a", encoding="utf-8", newline="\n")
        tf = open(self.thread_path, "a", encoding="utf-8", newline="\n")
        h = None
        last_thread_sample = 0.0
        next_tick = time.perf_counter()
        try:
            while not self.stop_event.is_set():
                t0 = time.perf_counter()
                lag_ms = max(0.0, (t0 - next_tick) * 1000.0)
                self.max_lag_ms = max(self.max_lag_ms, lag_ms)
                q = qpc_now()
                utc = self.clock.to_utc_ns(q)
                if h is None:
                    h = open_process(self.pid)
                sample = {"qpc": q, "qpc_freq": QPC_FREQ, "utc_ns": utc}
                counters = read_process_counters(h) if h else None
                status = "ok"
                if counters is None:
                    sample["status"] = "process_unavailable"
                    if h is None:
                        sample["reason"] = "open_process_failed"
                    else:
                        self.exited = True
                        sample["reason"] = "counters_unavailable"
                else:
                    sample["status"] = status
                    sample.update(counters)
                    if not counters.get("running", True):
                        self.exited = True
                        self.exit_code = counters.get("exit_code")
                        pf.write(json.dumps(sample, separators=(",", ":")) + "\n")
                        pf.flush()
                        self.samples += 1
                        break
                sample["sampler_lag_ms"] = round(lag_ms, 3)
                pf.write(json.dumps(sample, separators=(",", ":")) + "\n")
                pf.flush()
                self.samples += 1
                if t0 - last_thread_sample >= self.thread_interval_s:
                    last_thread_sample = t0
                    if counters is not None:
                        ts = {"qpc": q, "qpc_freq": QPC_FREQ, "utc_ns": utc, "threads": read_threads(self.pid)}
                        tf.write(json.dumps(ts, separators=(",", ":")) + "\n")
                        tf.flush()
                        self.thread_samples += 1
                elapsed_ms = (time.perf_counter() - t0) * 1000.0
                self.max_sample_ms = max(self.max_sample_ms, elapsed_ms)
                next_tick = t0 + self.interval_s
                wait = max(0.0, next_tick - time.perf_counter())
                self.stop_event.wait(wait)
        except Exception as e:  # pragma: no cover - defensive
            self.errors.append(f"{type(e).__name__}: {e}")
        finally:
            if h:
                _k32.CloseHandle(h)
            pf.close()
            tf.close()

    def stop(self, timeout: float = 3.0):
        self.stop_event.set()
        self.join(timeout)

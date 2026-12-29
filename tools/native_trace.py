"""Standalone reversible native execution tracer controller (Windows x64).

Validates the pinned FF7 Rebirth executable against disk and live signatures,
injects the small tracer DLL, writes a per-run config, and exposes explicit
start/stop/status commands. Probe instrumentation is installed only on start
and every original byte is restored on stop before the JSONL trace is written.

No game parameters are changed by this tool.
"""
import argparse
import bisect
import ctypes as C
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from native_probe_specs import (MAX_IMAGE, PE_SIZE, PE_TIMESTAMP, PREFERRED_BASE,
                                PROBES, PROFILES, SHA256)

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DLL = ROOT / "native_tracer" / "build" / "UnrealProbeNativeTracer.dll"
BUILD_SCRIPT = ROOT / "native_tracer" / "build.ps1"
CTL_SIZE = 4096
CTL_MAGIC = 0x5052544E
CTL_VERSION = 1
CTL_OFF_MAGIC = 0
CTL_OFF_VERSION = 4
CTL_OFF_STATUS = 8
CTL_OFF_ERROR_LEN = 12
CTL_OFF_CONFIG = 16
CTL_CONFIG_CHARS = 512
CTL_OFF_ERROR = 1040
CTL_ERROR_CHARS = 256
CTL_OFF_HOOK_META = 1408
CTL_HOOK_MAGIC = 0x314D4B48
CTL_HOOK_VERSION = 1
CTL_HOOK_HEADER_SIZE = 64
CTL_HOOK_ENTRY_SIZE = 80
CTL_HOOK_MAX = 24
_HOOK_HEADER = struct.Struct("<IIIIQQQQQQ")
_HOOK_ENTRY = struct.Struct("<IIIIQQQQ16s16s")
HOOK_KINDS = {0: "func", 1: "call", 2: "jmp"}
STATUS = {0: "idle", 1: "running", 2: "stopped", 3: "error"}
DEFAULT_CAPACITY = 32768


def require(ok, message):
    if not ok:
        raise ValueError(message)


class PE:
    def __init__(self, data):
        require(64 <= len(data) <= MAX_IMAGE and data[:2] == b"MZ", "invalid MZ")
        pe, = struct.unpack_from("<I", data, 0x3c)
        require(data[pe:pe + 4] == b"PE\0\0", "invalid PE")
        machine, count, self.stamp, _, _, opt_size, _ = struct.unpack_from("<HHIIIHH", data, pe + 4)
        opt = pe + 24
        require(machine == 0x8664 and 0 < count <= 96 and opt_size >= 144
                and opt + opt_size + 40 * count <= len(data)
                and struct.unpack_from("<H", data, opt)[0] == 0x20B, "invalid x64 PE")
        self.data = data
        self.base, = struct.unpack_from("<Q", data, opt + 24)
        self.size, = struct.unpack_from("<I", data, opt + 56)
        self.sections = []
        for i in range(count):
            at = opt + opt_size + 40 * i
            name, virtual, rva, raw, offset = struct.unpack_from("<8sIIII", data, at)
            flags, = struct.unpack_from("<I", data, at + 36)
            require(offset + raw <= len(data) and rva + max(virtual, raw) <= self.size,
                    "invalid section bounds")
            self.sections.append((name.rstrip(b"\0").decode("ascii", "replace"),
                                  rva, max(virtual, raw), offset, flags))
        # Exception directory (.pdata) gives authoritative function bounds.
        self.functions = []
        dirs, = struct.unpack_from("<I", data, opt + 108)
        if dirs > 3:
            pdata, length = struct.unpack_from("<II", data, opt + 112 + 3 * 8)
            if length and length % 12 == 0 and length <= 16 * 1024 * 1024:
                try:
                    raw = self.read(pdata, length)
                    for start, end, unwind in struct.iter_unpack("<III", raw):
                        if start < end and self.executable(start) and self.executable(end - 1):
                            self.functions.append((start, end))
                except ValueError:
                    pass
        self.functions.sort()
        self.function_starts = [f[0] for f in self.functions]

    def section(self, rva, n=1):
        return next((s for s in self.sections if s[1] <= rva and rva + n <= s[1] + s[2]), None)

    def read(self, rva, n):
        s = self.section(rva, n)
        require(s is not None, f"unmapped RVA {rva:#x} length {n}")
        return self.data[s[3] + rva - s[1]:s[3] + rva - s[1] + n]

    def executable(self, rva):
        s = self.section(rva)
        return bool(s and s[4] & 0x20000000)

    def function_of(self, rva):
        i = bisect.bisect_right(self.function_starts, rva) - 1
        if i >= 0 and self.functions[i][0] <= rva < self.functions[i][1]:
            return self.functions[i]
        return None


def delegated_exports(data):
    """Return {name: RVA} for the export table of a PE image."""
    pe, = struct.unpack_from("<I", data, 0x3c)
    _, count, _, _, _, opt_size, _ = struct.unpack_from("<HHIIIHH", data, pe + 4)
    opt = pe + 24
    dirs, = struct.unpack_from("<I", data, opt + 108)
    require(dirs > 0, "image has no export directory")
    exp_rva, exp_size = struct.unpack_from("<II", data, opt + 112)
    require(exp_rva and exp_size >= 40, "empty export directory")
    pe_sections = []
    nsec, = struct.unpack_from("<H", data, pe + 6)
    for i in range(nsec):
        at = opt + opt_size + 40 * i
        _, vsize, va, rsize, roff = struct.unpack_from("<8sIIII", data, at)
        pe_sections.append((va, max(vsize, rsize), roff))

    def off(rva):
        for va, size, roff in pe_sections:
            if va <= rva < va + size:
                return roff + rva - va
        raise ValueError("export RVA unmapped")

    def u32(rva):
        return struct.unpack_from("<I", data, off(rva))[0]

    num_names = u32(exp_rva + 24)
    funcs = u32(exp_rva + 28)
    names = u32(exp_rva + 32)
    ords = u32(exp_rva + 36)
    result = {}
    for i in range(min(num_names, 4096)):
        n_rva = u32(names + 4 * i)
        o_idx = struct.unpack_from("<H", data, off(ords + 2 * i))[0]
        f_rva = u32(funcs + 4 * o_idx)
        name_off = off(n_rva)
        end = data.find(b"\0", name_off, name_off + 512)
        if end < 0:
            continue
        name = data[name_off:end].decode("ascii", "replace")
        result[name] = f_rva
    return result


def validate_disk(exe_path, profile="phase_b", use_capstone=True):
    specs = PROFILES[profile]
    data = Path(exe_path).read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    require(digest == SHA256, "executable SHA-256 mismatch")
    pe = PE(data)
    require((pe.stamp, pe.size, pe.base) == (PE_TIMESTAMP, PE_SIZE, PREFERRED_BASE),
            "disk PE identity mismatch (timestamp/size/imagebase)")
    md = None
    if use_capstone:
        try:
            import capstone
            from capstone.x86 import X86_OP_MEM, X86_REG_RIP
        except ImportError as exc:
            raise ValueError("capstone is required for instruction-boundary validation") from exc
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        md.detail = True
    results = []
    for spec in specs:
        rva = spec["rva"]
        n = spec["steal_len"]
        expected = bytes.fromhex(spec["expected"])
        require(len(expected) == n, f"{spec['name']}: expected length mismatch")
        require(pe.executable(rva) and pe.executable(rva + n - 1),
                f"{spec['name']}: site not in executable section")
        actual = pe.read(rva, n)
        require(actual == expected,
                f"{spec['name']}: disk bytes mismatch at {rva:#x}: {actual.hex()} != {expected.hex()}")
        fn = pe.function_of(rva)
        require(fn is not None, f"{spec['name']}: no .pdata function covers {rva:#x}")
        if spec["kind"] in ("call", "jmp"):
            opcode = 0xE8 if spec["kind"] == "call" else 0xE9
            require(n == 5 and actual[0] == opcode,
                    f"{spec['name']}: not a 5-byte rel32 {spec['kind']}")
            rel, = struct.unpack_from("<i", actual, 1)
            target = rva + 5 + rel
            require(target == spec["target_rva"],
                    f"{spec['name']}: {spec['kind']} target {target:#x} != {spec['target_rva']:#x}")
        if md is not None:
            # Prove the site is reachable by linear decoding from the function start.
            if rva != fn[0]:
                chunk = pe.read(fn[0], rva - fn[0])
                end = fn[0]
                for ins in md.disasm(chunk, 0x140000000 + fn[0]):
                    end = ins.address - 0x140000000 + ins.size
                require(end == rva, f"{spec['name']}: site {rva:#x} is not an instruction boundary (ended {end:#x})")
            # Prove the stolen span covers whole instructions exactly.
            span = 0
            for ins in md.disasm(actual, 0x140000000 + rva):
                span += ins.size
                if span > n:
                    break
            require(span == n, f"{spec['name']}: steal_len {n} splits an instruction (decoded {span})")
            if spec["kind"] in ("call", "jmp"):
                ins = next(md.disasm(actual, 0x140000000 + rva))
                require(ins.mnemonic == spec["kind"] and ins.size == 5,
                        f"{spec['name']}: decoded not {spec['kind']}")
            elif spec["kind"] == "func":
                # Copied stolen instructions must be position-independent.
                for ins in md.disasm(actual, 0x140000000 + rva):
                    require(ins.group(capstone.CS_GRP_JUMP) == 0 and ins.group(capstone.CS_GRP_CALL) == 0,
                            f"{spec['name']}: relative branch inside stolen instructions")
                    for op in ins.operands:
                        if op.type == X86_OP_MEM:
                            require(op.mem.base != X86_REG_RIP,
                                    f"{spec['name']}: RIP-relative instruction cannot be relocated as-is")
        results.append({
            "name": spec["name"], "kind": spec["kind"], "rva": f"0x{rva:x}",
            "rva_int": rva, "steal_len": n, "expected": actual.hex(),
            "target_rva": f"0x{spec['target_rva']:x}",
            "flags": spec.get("flags", 0),
            "snap_off": f"0x{spec.get('snap_off', 0):x}",
            "snap_len": spec.get("snap_len", 0),
            "enclosing_function": f"0x{fn[0]:x}-0x{fn[1]:x}",
            "function_start": rva == fn[0],
        })
    return {"profile": profile, "sha256": digest, "timestamp": f"0x{pe.stamp:x}",
            "size": f"0x{pe.size:x}", "image_base": f"0x{pe.base:x}", "probes": results}


# ---------------------------------------------------------------------------
# Windows process / injection helpers
# ---------------------------------------------------------------------------
class MODULEENTRY32W(C.Structure):
    _fields_ = [("dwSize", C.c_uint32), ("th32ModuleID", C.c_uint32),
                ("th32ProcessID", C.c_uint32), ("GlblcntUsage", C.c_uint32),
                ("ProccntUsage", C.c_uint32), ("modBaseAddr", C.c_void_p),
                ("modBaseSize", C.c_uint32), ("hModule", C.c_void_p),
                ("szModule", C.c_wchar * 256), ("szExePath", C.c_wchar * 260)]


class Target:
    def __init__(self, pid, exe):
        self.pid = pid
        self.exe = str(Path(exe).resolve())
        if os.name != "nt" or C.sizeof(C.c_void_p) != 8:
            raise ValueError("64-bit Windows required")
        self.k32 = C.WinDLL("kernel32", use_last_error=True)
        self._bind()
        access = 0x0002 | 0x0008 | 0x0010 | 0x0020 | 0x0400 | 0x1000 | 0x00100000
        self.handle = self.k32.OpenProcess(access, False, pid)
        if not self.handle:
            raise C.WinError(C.get_last_error())
        try:
            self._verify_image()
            info = self.modules()
            self.base, self.module_size = self._find_module(info, self.exe)
        except BaseException:
            self.close()
            raise

    def _bind(self):
        k = self.k32
        k.OpenProcess.restype = C.c_void_p
        k.OpenProcess.argtypes = [C.c_uint32, C.c_bool, C.c_uint32]
        k.CloseHandle.restype = C.c_bool
        k.CloseHandle.argtypes = [C.c_void_p]
        k.QueryFullProcessImageNameW.restype = C.c_bool
        k.QueryFullProcessImageNameW.argtypes = [C.c_void_p, C.c_uint32, C.c_wchar_p, C.POINTER(C.c_uint32)]
        k.CreateToolhelp32Snapshot.restype = C.c_void_p
        k.CreateToolhelp32Snapshot.argtypes = [C.c_uint32, C.c_uint32]
        k.Module32FirstW.restype = C.c_bool
        k.Module32FirstW.argtypes = [C.c_void_p, C.POINTER(MODULEENTRY32W)]
        k.Module32NextW.restype = C.c_bool
        k.Module32NextW.argtypes = [C.c_void_p, C.POINTER(MODULEENTRY32W)]
        k.ReadProcessMemory.restype = C.c_bool
        k.ReadProcessMemory.argtypes = [C.c_void_p, C.c_void_p, C.c_void_p, C.c_size_t, C.POINTER(C.c_size_t)]
        k.WriteProcessMemory.restype = C.c_bool
        k.WriteProcessMemory.argtypes = [C.c_void_p, C.c_void_p, C.c_void_p, C.c_size_t, C.POINTER(C.c_size_t)]
        k.VirtualAllocEx.restype = C.c_void_p
        k.VirtualAllocEx.argtypes = [C.c_void_p, C.c_void_p, C.c_size_t, C.c_uint32, C.c_uint32]
        k.VirtualFreeEx.restype = C.c_bool
        k.VirtualFreeEx.argtypes = [C.c_void_p, C.c_void_p, C.c_size_t, C.c_uint32]
        k.CreateRemoteThread.restype = C.c_void_p
        k.CreateRemoteThread.argtypes = [C.c_void_p, C.c_void_p, C.c_size_t, C.c_void_p, C.c_void_p, C.c_uint32, C.POINTER(C.c_uint32)]
        k.WaitForSingleObject.restype = C.c_uint32
        k.WaitForSingleObject.argtypes = [C.c_void_p, C.c_uint32]
        k.GetExitCodeThread.restype = C.c_bool
        k.GetExitCodeThread.argtypes = [C.c_void_p, C.POINTER(C.c_uint32)]
        k.CreateFileMappingW.restype = C.c_void_p
        k.CreateFileMappingW.argtypes = [C.c_void_p, C.c_void_p, C.c_uint32, C.c_uint32, C.c_uint32, C.c_wchar_p]
        k.OpenFileMappingW.restype = C.c_void_p
        k.OpenFileMappingW.argtypes = [C.c_uint32, C.c_bool, C.c_wchar_p]
        k.MapViewOfFile.restype = C.c_void_p
        k.MapViewOfFile.argtypes = [C.c_void_p, C.c_uint32, C.c_uint32, C.c_uint32, C.c_size_t]
        k.UnmapViewOfFile.restype = C.c_bool
        k.UnmapViewOfFile.argtypes = [C.c_void_p]

    def _verify_image(self):
        buf = C.create_unicode_buffer(32768)
        size = C.c_uint32(len(buf))
        ok = self.k32.QueryFullProcessImageNameW(self.handle, 0, buf, C.byref(size))
        require(bool(ok), "cannot query process image")
        require(os.path.normcase(os.path.realpath(buf.value)) == os.path.normcase(os.path.realpath(self.exe)),
                "PID image does not match expected executable")

    def modules(self):
        snap = self.k32.CreateToolhelp32Snapshot(0x8, self.pid)
        require(snap and snap != C.c_void_p(-1).value, "module snapshot failed")
        entries = []
        try:
            ent = MODULEENTRY32W()
            ent.dwSize = C.sizeof(ent)
            ok = self.k32.Module32FirstW(snap, C.byref(ent))
            while ok:
                entries.append(MODULEENTRY32W.from_buffer_copy(ent))
                ent.dwSize = C.sizeof(ent)
                ok = self.k32.Module32NextW(snap, C.byref(ent))
        finally:
            self.k32.CloseHandle(snap)
        return entries

    @staticmethod
    def _find_module(modules, path):
        target = os.path.normcase(os.path.realpath(path))
        base_name = os.path.basename(target)
        for m in modules:
            if os.path.normcase(os.path.realpath(m.szExePath)) == target:
                return int(m.modBaseAddr or 0), int(m.modBaseSize)
        for m in modules:
            if os.path.basename(m.szExePath).lower() == base_name:
                return int(m.modBaseAddr or 0), int(m.modBaseSize)
        return None

    def module_base(self, name):
        target = name.lower()
        for m in self.modules():
            if m.szModule.lower() == target:
                return int(m.modBaseAddr or 0), int(m.modBaseSize)
        return None

    def read(self, addr, n):
        require(0 < n <= 1024 * 1024, "read limit")
        buf = C.create_string_buffer(n)
        got = C.c_size_t()
        ok = self.k32.ReadProcessMemory(self.handle, C.c_void_p(addr), buf, n, C.byref(got))
        require(ok and got.value == n, f"ReadProcessMemory failed at {addr:#x}")
        return buf.raw

    def write(self, addr, data):
        got = C.c_size_t()
        ok = self.k32.WriteProcessMemory(self.handle, C.c_void_p(addr), data, len(data), C.byref(got))
        require(ok and got.value == len(data), f"WriteProcessMemory failed at {addr:#x}")

    def remote_call(self, addr, arg=0, timeout_ms=120000):
        tid = C.c_uint32()
        th = self.k32.CreateRemoteThread(self.handle, None, 0, C.c_void_p(addr),
                                         C.c_void_p(arg), 0, C.byref(tid))
        if not th:
            raise C.WinError(C.get_last_error())
        try:
            r = self.k32.WaitForSingleObject(th, timeout_ms)
            require(r == 0, "remote thread timeout")
            code = C.c_uint32()
            require(bool(self.k32.GetExitCodeThread(th, C.byref(code))), "GetExitCodeThread failed")
            return code.value
        finally:
            self.k32.CloseHandle(th)

    def inject_dll(self, dll_path):
        dll_path = str(Path(dll_path).resolve())
        base = self.module_base(Path(dll_path).name)
        if base:
            return base
        k32 = self._kernel32_exports()
        data = Path(dll_path).read_bytes()
        exp = delegated_exports(data)
        require("TracerStart" in exp and "TracerStopAndWrite" in exp, "tracer DLL missing exports")
        size = (len(dll_path.encode("utf-16le")) + 2)
        mem = self.k32.VirtualAllocEx(self.handle, None, size, 0x3000, 0x04)
        require(bool(mem), "VirtualAllocEx failed")
        try:
            buf = dll_path.encode("utf-16le") + b"\0\0"
            self.write(int(mem), buf)
            kbase = self.module_base("kernel32.dll")
            require(kbase is not None, "remote kernel32 not found")
            load_addr = kbase[0] + k32["LoadLibraryW"]
            self.remote_call(load_addr, int(mem))
        finally:
            self.k32.VirtualFreeEx(self.handle, C.c_void_p(int(mem)), 0, 0x8000)
        mod = self.module_base(Path(dll_path).name)
        require(mod is not None, "tracer DLL did not load")
        return mod

    def _kernel32_exports(self):
        sysdir = C.create_unicode_buffer(512)
        C.windll.kernel32.GetSystemDirectoryW(sysdir, 512)
        data = Path(sysdir.value, "kernel32.dll").read_bytes()
        return delegated_exports(data)

    def export_address(self, dll_path, module_base, name):
        exps = delegated_exports(Path(dll_path).read_bytes())
        require(name in exps, f"DLL export missing: {name}")
        return module_base + exps[name]

    def call_dll(self, dll_path, name="TracerStopAndWrite", timeout_ms=120000):
        mod = self.module_base(Path(dll_path).name)
        require(mod is not None, "tracer DLL not loaded")
        return self.remote_call(self.export_address(dll_path, mod[0], name), 0, timeout_ms)

    def unload_dll(self, dll_path):
        mod = self.module_base(Path(dll_path).name)
        if mod is None:
            return False
        k32 = self._kernel32_exports()
        kbase = self.module_base("kernel32.dll")
        require(kbase is not None, "remote kernel32 not found")
        self.remote_call(kbase[0] + k32["FreeLibrary"], mod[0])
        return True

    def verify_live(self, disk_pe, probes):
        require(self.base is not None, "main module missing")
        hdr = self.read(self.base, 4096)
        remote_stamp, remote_size, remote_sections = _pe_header(hdr)
        disk_stamp, disk_size, disk_sections = _pe_header(disk_pe.data[:4096])
        require(remote_stamp == PE_TIMESTAMP and remote_size == PE_SIZE and remote_sections,
                "remote PE header mismatch")
        require((remote_stamp, remote_size, remote_sections) == (disk_stamp, disk_size, disk_sections),
                "remote module layout differs from disk PE")
        require(remote_size == self.module_size, "remote module size mismatch")
        for spec in probes:
            live_bytes = self.read(self.base + spec["rva"], spec["steal_len"])
            require(live_bytes == bytes.fromhex(spec["expected"]),
                    f"live signature mismatch at {spec['rva']:#x} ({spec['name']})")
            fn = disk_pe.function_of(spec["rva"])
            require(fn is not None and disk_pe.read(spec["rva"], spec["steal_len"]) == live_bytes,
                    "live/disk probe mismatch")

    def probe_bytes_live(self, probes):
        out = {}
        for spec in probes:
            b = self.read(self.base + spec["rva"], spec["steal_len"])
            out[spec["name"]] = b.hex()
        return out

    def close(self):
        if getattr(self, "handle", None):
            self.k32.CloseHandle(self.handle)
            self.handle = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


def _pe_header(data):
    if len(data) < 64 or data[:2] != b"MZ":
        return None, None, None
    pe, = struct.unpack_from("<I", data, 0x3c)
    machine, count, stamp, _, _, opt_size, _ = struct.unpack_from("<HHIIIHH", data, pe + 4)
    opt = pe + 24
    if machine != 0x8664 or struct.unpack_from("<H", data, opt)[0] != 0x20B:
        return None, None, None
    size, = struct.unpack_from("<I", data, opt + 56)
    sections = []
    for i in range(count):
        at = opt + opt_size + 40 * i
        if at + 40 > len(data):
            return None, None, None
        name, virtual, rva, raw, raw_off = struct.unpack_from("<8sIIII", data, at)
        flags, = struct.unpack_from("<I", data, at + 36)
        sections.append((name.rstrip(b"\0").decode("ascii", "replace"), rva,
                         rva + max(virtual, raw), flags))
    return stamp, size, sections


# ---------------------------------------------------------------------------
# Control mapping and config file
# ---------------------------------------------------------------------------
def ctl_name(pid):
    return f"Local\\UnrealProbeNativeTracer_{pid}"


def open_or_create_ctl(pid):
    """Return (mapping_handle, view_ptr) for the per-process control mapping."""
    if os.name != "nt":
        raise ValueError("Windows required")
    k32 = C.WinDLL("kernel32", use_last_error=True)
    k32.OpenFileMappingW.restype = C.c_void_p
    k32.OpenFileMappingW.argtypes = [C.c_uint32, C.c_bool, C.c_wchar_p]
    k32.CreateFileMappingW.restype = C.c_void_p
    k32.CreateFileMappingW.argtypes = [C.c_void_p, C.c_void_p, C.c_uint32, C.c_uint32, C.c_uint32, C.c_wchar_p]
    k32.MapViewOfFile.restype = C.c_void_p
    k32.MapViewOfFile.argtypes = [C.c_void_p, C.c_uint32, C.c_uint32, C.c_uint32, C.c_size_t]
    handle = k32.OpenFileMappingW(0x0002 | 0x0004, False, ctl_name(pid))
    if not handle:
        handle = k32.CreateFileMappingW(C.c_void_p(-1).value, None, 0x04, 0, CTL_SIZE, ctl_name(pid))
    require(bool(handle), "cannot create/open control mapping")
    view = k32.MapViewOfFile(handle, 0x0002 | 0x0004, 0, 0, CTL_SIZE)
    require(bool(view), "cannot map control view")
    return int(handle), int(view), k32


def write_ctl_config(view, k32, config_path):
    path = str(Path(config_path).resolve())
    require(len(path) < CTL_CONFIG_CHARS - 1, "config path too long")
    C.memmove(view + CTL_OFF_MAGIC, struct.pack("<I", CTL_MAGIC), 4)
    C.memmove(view + CTL_OFF_VERSION, struct.pack("<I", CTL_VERSION), 4)
    C.memmove(view + CTL_OFF_STATUS, struct.pack("<I", 0), 4)
    C.memmove(view + CTL_OFF_ERROR_LEN, struct.pack("<I", 0), 4)
    raw = path.encode("utf-16le") + b"\0\0"
    C.memmove(view + CTL_OFF_CONFIG, raw, len(raw))
    C.memmove(view + CTL_OFF_ERROR, b"\0" * CTL_ERROR_CHARS, CTL_ERROR_CHARS)


def read_ctl(view):
    status, = struct.unpack_from("<I", (C.c_char * CTL_SIZE).from_address(view).raw, CTL_OFF_STATUS)
    elen, = struct.unpack_from("<I", (C.c_char * CTL_SIZE).from_address(view).raw, CTL_OFF_ERROR_LEN)
    elen = min(elen, CTL_ERROR_CHARS - 1)
    err_raw = C.string_at(view + CTL_OFF_ERROR, elen)
    cfg_raw = C.wstring_at(view + CTL_OFF_CONFIG, CTL_CONFIG_CHARS)
    cfg = cfg_raw.split("\0", 1)[0]
    return {"status": status, "status_name": STATUS.get(status, "unknown"),
            "error": err_raw.decode("utf-8", "replace"), "config_path": cfg}


def read_hook_metadata(view):
    """Parse the tracer's published verified hook installation metadata."""
    raw = C.string_at(view + CTL_OFF_HOOK_META, CTL_HOOK_HEADER_SIZE)
    (magic, version, pid, count, created, module_base, tramp_base,
     tramp_size, common_entry, reserved) = _HOOK_HEADER.unpack(raw)
    require(magic == CTL_HOOK_MAGIC, "hook metadata magic mismatch")
    require(version == CTL_HOOK_VERSION, "hook metadata version mismatch")
    require(0 < count <= CTL_HOOK_MAX, "hook metadata count invalid")
    require(pid > 0 and created > 0, "hook metadata process identity missing")
    require(module_base > 0 and tramp_base > 0 and tramp_size > 0
            and common_entry > 0 and reserved == 0,
            "hook metadata installation fields invalid")
    total = CTL_HOOK_HEADER_SIZE + count * CTL_HOOK_ENTRY_SIZE
    require(CTL_OFF_HOOK_META + total <= CTL_SIZE, "hook metadata out of mapping bounds")
    hooks = []
    for i in range(count):
        off = view + CTL_OFF_HOOK_META + CTL_HOOK_HEADER_SIZE + i * CTL_HOOK_ENTRY_SIZE
        raw_entry = C.string_at(off, CTL_HOOK_ENTRY_SIZE)
        (hid, kind, rva, steal_len, site_va, entry_stub, continuation,
         target_va, expected, patch) = _HOOK_ENTRY.unpack(raw_entry)
        require(hid == i, "hook metadata id out of order")
        require(kind in HOOK_KINDS, "hook metadata kind invalid")
        require(5 <= steal_len <= 16, "hook metadata steal length invalid")
        hooks.append({
            "id": hid, "kind": kind, "kind_name": HOOK_KINDS[kind], "rva": rva,
            "steal_len": steal_len, "site_va": site_va, "entry_stub": entry_stub,
            "continuation": continuation, "target_va": target_va,
            "expected": expected[:steal_len], "patch": patch[:steal_len],
        })
    return {"magic": magic, "version": version, "pid": pid, "process_created": created,
            "module_base": module_base, "tramp_base": tramp_base,
            "tramp_size": tramp_size, "common_entry": common_entry, "hooks": hooks}


def write_config(path, out_path, capacity, probes, *, profile="phase_a", clock_path=None,
                 pre_trigger=0, allow_experiment=False):
    lines = [f"output={Path(out_path).resolve()}", f"sha256={SHA256}",
             f"capacity={capacity}", f"profile={profile}", f"pre_trigger={int(pre_trigger)}"]
    if allow_experiment:
        lines.append("allow_experiment=1")
    if clock_path:
        lines.append(f"clock_path={Path(clock_path).resolve()}")
    for spec in probes:
        lines.append("probe={name}|{kind}|0x{rva:x}|{steal_len}|0x{target_rva:x}|{expected}|{flags}|{snap_off}|{snap_len}".format(
            **{"flags": 0, "snap_off": 0, "snap_len": 0, **spec}))
    Path(path).write_text("\n".join(lines) + "\n", encoding="utf-8")


def parse_config(path):
    cfg = {"probes": []}
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        if line.startswith("output="):
            cfg["output"] = line[7:]
        elif line.startswith("sha256="):
            cfg["sha256"] = line[7:]
        elif line.startswith("profile="):
            cfg["profile"] = line[8:]
        elif line.startswith("clock_path="):
            cfg["clock_path"] = line[11:]
        elif line.startswith("capacity="):
            cfg["capacity"] = int(line[9:])
        elif line.startswith("pre_trigger="):
            cfg["pre_trigger"] = int(line[12:])
        elif line.startswith("allow_experiment="):
            cfg["allow_experiment"] = int(line[17:])
        elif line.startswith("probe="):
            parts = line[6:].split("|")
            if len(parts) in (6, 9):
                item = {"name": parts[0], "kind": parts[1],
                        "rva": int(parts[2], 16), "steal_len": int(parts[3]),
                        "target_rva": int(parts[4], 16), "expected": parts[5],
                        "flags": int(parts[6]) if len(parts) == 9 else 0,
                        "snap_off": int(parts[7]) if len(parts) == 9 else 0,
                        "snap_len": int(parts[8]) if len(parts) == 9 else 0}
                cfg["probes"].append(item)
    return cfg


def probes_from_config(cfg_path, fallback_profile="phase_b"):
    if cfg_path and Path(cfg_path).exists():
        try:
            parsed = parse_config(cfg_path)
            if parsed["probes"]:
                return parsed["probes"], parsed
        except (OSError, ValueError):
            pass
    return PROFILES[fallback_profile], {"probes": PROFILES[fallback_profile], "profile": fallback_profile}


CLOCK_MAGIC = 0x434C4B31
CLOCK_VERSION = 1


def parse_shared_clock(raw):
    """Parse the 64-byte shared clock seqlock file written by the tracer DLL."""
    require(len(raw) == 64, "shared clock record must be 64 bytes")
    seq1, qpc, utc_ft, qpc_freq, magic, version, pid, _reserved = struct.unpack("<QQQQIIQQ", raw[:56])
    seq2, = struct.unpack_from("<Q", raw, 0)
    require(seq1 == seq2 and seq1 % 2 == 0, "shared clock seqlock changed while reading")
    require(magic == CLOCK_MAGIC, "shared clock magic mismatch")
    require(version == CLOCK_VERSION, "shared clock version mismatch")
    require(qpc > 0 and utc_ft > 0 and qpc_freq > 0 and pid > 0, "shared clock fields invalid")
    return {"seq": seq1, "qpc": qpc, "utc_ft": utc_ft, "qpc_freq": qpc_freq, "pid": pid}


def ensure_dll(dll_path):
    dll = Path(dll_path)
    if not dll.exists():
        print(f"[native_trace] building {dll} ...", file=sys.stderr)
        r = subprocess.run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass",
                            "-File", str(BUILD_SCRIPT), "-OutDir", str(dll.parent)])
        if r.returncode != 0 or not dll.exists():
            raise ValueError("tracer DLL build failed")
    return dll


def print_json(obj):
    print(json.dumps(obj, indent=2, sort_keys=True, default=str))


def cmd_validate(a):
    result = validate_disk(a.exe, profile=a.profile)
    print_json(result)
    return 0


def cmd_start(a):
    specs = PROFILES[a.profile]
    info = validate_disk(a.exe, profile=a.profile)
    dll = ensure_dll(a.dll)
    out_path = Path(a.out).resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    cfg_path = out_path.with_suffix(out_path.suffix + ".config.txt")
    capacity = max(256, min(65536, a.capacity))
    clock_path = Path(a.clock_path).resolve() if a.clock_path else out_path.parent / "native_clock_shared.bin"
    pre_trigger = a.pre_trigger
    if pre_trigger is None:
        pre_trigger = 128 if a.profile == "phase_b_input" else 0
    pre_trigger = max(0, min(4096, int(pre_trigger)))
    write_config(cfg_path, out_path, capacity, specs, profile=a.profile,
                 clock_path=clock_path, pre_trigger=pre_trigger,
                 allow_experiment=bool(a.allow_experiment))
    with Target(a.pid, a.exe) as t:
        disk_pe = PE(Path(a.exe).read_bytes())
        t.verify_live(disk_pe, specs)
        handle, view, k32 = open_or_create_ctl(a.pid)
        try:
            write_ctl_config(view, k32, cfg_path)
            mod = t.inject_dll(dll)
            modbase = mod[0] if isinstance(mod, tuple) else mod
            rc = t.call_dll(dll, "TracerStart")
            state = read_ctl(view)
            live_after = t.probe_bytes_live(specs)
            patched = [p["name"] for p in specs if live_after[p["name"]] != p["expected"]]
            result = {"status": "started" if rc == 0 and state["status"] == 1 else "error",
                      "return_code": rc, "state": state, "dll_base": f"0x{modbase:x}",
                      "profile": a.profile, "output": str(out_path), "config": str(cfg_path),
                      "clock_path": str(clock_path), "probes": len(specs),
                      "patched_probe_count": len(patched), "patched_probes": patched,
                      "capacity": capacity, "pre_trigger": pre_trigger,
                      "validation": {"profile": info["profile"],
                                     "probe_count": len(info["probes"])}}
            print_json(result)
            return 0 if result["status"] == "started" else 1
        finally:
            k32.UnmapViewOfFile(C.c_void_p(view))
            k32.CloseHandle(C.c_void_p(handle))


def cmd_stop(a):
    dll = ensure_dll(a.dll)
    with Target(a.pid, a.exe) as t:
        handle, view, k32 = open_or_create_ctl(a.pid)
        try:
            before = read_ctl(view)
            rc = t.call_dll(dll, "TracerStopAndWrite")
            state = read_ctl(view)
            cfg_path = state.get("config_path") or before.get("config_path")
            specs, parsed_cfg = probes_from_config(cfg_path, a.profile)
            live = t.probe_bytes_live(specs)
            mismatches = [p["name"] for p in specs if live[p["name"]] != p["expected"]]
            out = a.out
            if not out and cfg_path and Path(cfg_path).exists():
                out = parsed_cfg.get("output")
            footer = None
            if out and Path(out).exists():
                try:
                    lines = Path(out).read_text(encoding="utf-8").splitlines()
                    footer = json.loads(lines[-1])
                except Exception as exc:
                    footer = {"parse_error": str(exc)}
            result = {"status": "stopped" if rc == 0 and state["status"] == 2 else "error",
                      "return_code": rc, "state": state, "restored": not mismatches,
                      "restore_mismatches": mismatches, "output": out, "footer": footer,
                      "profile": parsed_cfg.get("profile", a.profile),
                      "clock_path": parsed_cfg.get("clock_path")}
            if a.unload:
                result["unloaded"] = t.unload_dll(dll)
            print_json(result)
            return 0 if result["status"] == "stopped" and not mismatches else 1
        finally:
            k32.UnmapViewOfFile(C.c_void_p(view))
            k32.CloseHandle(C.c_void_p(handle))


def cmd_status(a):
    handle, view, k32 = open_or_create_ctl(a.pid)
    try:
        state = read_ctl(view)
        result = {"pid": a.pid, "state": state}
        if a.exe:
            specs, _ = probes_from_config(state.get("config_path"), a.profile)
            with Target(a.pid, a.exe) as t:
                live = t.probe_bytes_live(specs)
                result["patched_probes"] = [p["name"] for p in specs
                                           if live[p["name"]] != p["expected"]]
        print_json(result)
        return 0
    finally:
        k32.UnmapViewOfFile(C.c_void_p(view))
        k32.CloseHandle(C.c_void_p(handle))


def cmd_unload(a):
    dll = ensure_dll(a.dll)
    with Target(a.pid, a.exe) as t:
        state_handle, view, k32 = open_or_create_ctl(a.pid)
        try:
            state = read_ctl(view)
        finally:
            k32.UnmapViewOfFile(C.c_void_p(view))
            k32.CloseHandle(C.c_void_p(state_handle))
        require(state["status"] in (0, 2), "stop tracer before unloading DLL")
        print_json({"unloaded": t.unload_dll(dll), "pid": a.pid})
        return 0


def parse(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)
    exe_default = r"F:\SteamLibrary\steamapps\common\FINAL FANTASY VII REBIRTH\End\Binaries\Win64\ff7rebirth_.exe"
    v = sub.add_parser("validate", help="verify disk SHA-256, signatures and boundaries")
    v.add_argument("--exe", type=Path, default=Path(exe_default))
    v.add_argument("--profile", choices=sorted(PROFILES), default="phase_b")
    v.set_defaults(func=cmd_validate)
    s = sub.add_parser("start", help="inject (if needed) and install reversible probes")
    s.add_argument("--pid", type=int, required=True)
    s.add_argument("--exe", type=Path, default=Path(exe_default))
    s.add_argument("--out", type=Path, required=True)
    s.add_argument("--dll", type=Path, default=DEFAULT_DLL)
    s.add_argument("--capacity", type=int, default=DEFAULT_CAPACITY)
    s.add_argument("--profile", choices=sorted(PROFILES), default="phase_b")
    s.add_argument("--clock-path", type=Path, default=None)
    s.add_argument("--pre-trigger", type=int, default=None,
                   help="pre-trigger ring event count (default 128 for phase_b_input, else 0)")
    s.add_argument("--allow-experiment", action="store_true",
                   help="opt in to the guarded temporal-speed experiment handshake")
    s.set_defaults(func=cmd_start)
    st = sub.add_parser("stop", help="restore all patched bytes and write the JSONL trace")
    st.add_argument("--pid", type=int, required=True)
    st.add_argument("--exe", type=Path, default=Path(exe_default))
    st.add_argument("--dll", type=Path, default=DEFAULT_DLL)
    st.add_argument("--out", type=Path, default=None)
    st.add_argument("--unload", action="store_true")
    st.add_argument("--profile", choices=sorted(PROFILES), default="phase_b")
    st.set_defaults(func=cmd_stop)
    q = sub.add_parser("status", help="show mapping status and live patched probes")
    q.add_argument("--pid", type=int, required=True)
    q.add_argument("--exe", type=Path, default=None)
    q.add_argument("--profile", choices=sorted(PROFILES), default="phase_b")
    q.set_defaults(func=cmd_status)
    u = sub.add_parser("unload", help="unload an inert tracer DLL after stop")
    u.add_argument("--pid", type=int, required=True)
    u.add_argument("--exe", type=Path, default=Path(exe_default))
    u.add_argument("--dll", type=Path, default=DEFAULT_DLL)
    u.set_defaults(func=cmd_unload)
    return p.parse_args(argv)


def main(argv=None):
    a = parse(argv)
    try:
        return a.func(a)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())

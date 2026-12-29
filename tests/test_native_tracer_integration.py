"""Local integration test for the reversible native tracer hook mechanics.

Builds a tiny mock x64 executable, injects UnrealProbeNativeTracer.dll, starts
tracing, stops it, verifies captured register events and exact byte restoration.
Skipped when the local LLVM toolchain or DLL build is unavailable.
"""
import ctypes as C
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import native_trace as NT
from native_trace import PE, Target, delegated_exports


def tool(name):
    base = Path(r"F:\Program Files\LLVM\bin")
    for p in (base / name, base / (name + ".exe")):
        if p.exists():
            return str(p)
    return shutil.which(name)


def sdk_paths():
    root = Path(r"C:\Program Files (x86)\Windows Kits\10")
    inc = root / "Include"
    lib = root / "Lib"
    vers = sorted([p for p in inc.iterdir() if (p / "ucrt").is_dir()], reverse=True)
    lvers = sorted([p for p in lib.iterdir() if (p / "um" / "x64" / "kernel32.lib").is_file()], reverse=True)
    if not vers or not lvers:
        return None
    v, lv = vers[0], lvers[0]
    return ([str(v / "ucrt"), str(v / "shared"), str(v / "um")],
            [str(lv / "um" / "x64"), str(lv / "ucrt" / "x64")])


@unittest.skipUnless(os.name == "nt", "Windows-only native injection test")
class NativeTracerIntegrationTest(unittest.TestCase):
    def test_hook_restore_and_capture(self):
        clang_cl = tool("clang-cl")
        lld = tool("lld-link")
        capstone = None
        try:
            import capstone as capstone_mod
            capstone = capstone_mod
        except ImportError:
            pass
        if not (clang_cl and lld and capstone):
            self.skipTest("clang-cl/lld-link/capstone required")
        sp = sdk_paths()
        if not sp:
            self.skipTest("Windows SDK not found")
        incs, libs = sp
        dll = ROOT / "native_tracer" / "build" / "UnrealProbeNativeTracer.dll"
        if not dll.exists():
            r = subprocess.run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass",
                                "-File", str(ROOT / "native_tracer" / "build.ps1")])
            if r.returncode != 0:
                self.skipTest("tracer DLL build failed")
        tmp = Path(tempfile.mkdtemp(prefix="up-native-test-"))
        self.addCleanup(lambda: shutil.rmtree(tmp, ignore_errors=True))
        exe = tmp / "mock_target.exe"
        obj = tmp / "mock_target.obj"
        cmd = [clang_cl, "/nologo", "/c", "/O2", "/GS-", "/GR-", "/EHs-c-"]
        for i in incs:
            cmd += ["/I", i]
        cmd += [str(ROOT / "tests" / "native_hook_target.cpp"), f"/Fo:{obj}"]
        r = subprocess.run(cmd, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        link = [lld, "/nologo", "/subsystem:console", "/entry:entryPoint", "/nodefaultlib"]
        for i in libs:
            link.append(f"/libpath:{i}")
        link += [f"/out:{exe}", str(obj), "kernel32.lib"]
        r = subprocess.run(link, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        data = exe.read_bytes()
        pe = PE(data)
        exports = delegated_exports(data)
        target_rva = exports["probe_target"]
        loop_rva = exports["run_loop"]
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

        def span(rva, minimum=5):
            raw = pe.read(rva, 48)
            total = 0
            for ins in md.disasm(raw, 0x140000000 + rva):
                total += ins.size
                if total >= minimum:
                    break
            return total, raw[:total]

        span_target, bytes_target = span(target_rva)
        span_loop, bytes_loop = span(loop_rva)
        text_sec = next(s for s in pe.sections if s[0] == ".text")
        text = data[text_sec[3]:text_sec[3] + text_sec[2]]
        call_site = None
        for i in range(len(text) - 5):
            if text[i] == 0xE8:
                rel, = struct.unpack_from("<i", text, i + 1)
                rva = text_sec[1] + i
                if rva + 5 + rel == target_rva:
                    call_site = rva
                    break
        self.assertIsNotNone(call_site, "expected one call to probe_target")
        probes = [
            {"name": "mock_target_entry", "kind": "func", "rva": target_rva,
             "steal_len": span_target, "expected": bytes_target.hex(), "target_rva": 0},
            {"name": "mock_loop_entry", "kind": "func", "rva": loop_rva,
             "steal_len": span_loop, "expected": bytes_loop.hex(), "target_rva": 0},
            {"name": "mock_call_site", "kind": "call", "rva": call_site, "steal_len": 5,
             "expected": text[call_site - text_sec[1]:call_site - text_sec[1] + 5].hex(),
             "target_rva": target_rva},
        ]
        proc = subprocess.Popen([str(exe)], cwd=str(tmp))
        try:
            time.sleep(0.25)
            if proc.poll() is not None:
                self.skipTest("mock target exited before attachment")
            out = tmp / "mock_trace.jsonl"
            cfg = tmp / "mock_config.txt"
            lines = [f"output={out}", f"sha256={hashlib.sha256(data).hexdigest()}", "capacity=4096"]
            for p in probes:
                lines.append("probe={name}|{kind}|0x{rva:x}|{steal_len}|0x{target_rva:x}|{expected}".format(**p))
            cfg.write_text("\n".join(lines) + "\n", encoding="utf-8")
            with Target(proc.pid, exe) as t:
                handle, view, k32 = NT.open_or_create_ctl(proc.pid)
                try:
                    NT.write_ctl_config(view, k32, cfg)
                    t.inject_dll(dll)
                    rc = t.call_dll(dll, "TracerStart")
                    self.assertEqual(rc, 0, NT.read_ctl(view))
                    time.sleep(0.45)
                    rc = t.call_dll(dll, "TracerStopAndWrite")
                    self.assertEqual(rc, 0, NT.read_ctl(view))
                finally:
                    k32.UnmapViewOfFile(C.c_void_p(view))
                    k32.CloseHandle(C.c_void_p(handle))
                for p in probes:
                    live = t.read(t.base + p["rva"], p["steal_len"])
                    self.assertEqual(live.hex(), p["expected"], p["name"])
            rows = [json.loads(l) for l in out.read_text(encoding="utf-8").splitlines()]
            header = rows[0]
            footer = rows[-1]
            self.assertEqual(header["kind"], "header")
            self.assertEqual(footer["kind"], "footer")
            self.assertGreater(footer["attempted"], 0)
            events = [r for r in rows if r["kind"] == "event"]
            self.assertGreater(len(events), 0)
            names = {e["name"] for e in events}
            self.assertIn("mock_target_entry", names)
            self.assertIn("mock_loop_entry", names)
            self.assertIn("mock_call_site", names)
            sample = next(e for e in events if e["name"] == "mock_call_site")
            self.assertTrue(sample["rcx"].startswith("0x"))
            self.assertTrue(sample["rsp"].startswith("0x"))
            summaries = [r for r in rows if r["kind"] == "summary"]
            self.assertTrue(any(s["total"] > 0 for s in summaries))
        finally:
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=5)


if __name__ == "__main__":
    unittest.main()

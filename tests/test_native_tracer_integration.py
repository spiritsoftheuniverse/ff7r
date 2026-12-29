"""Local integration test for the reversible native tracer hook mechanics.

Builds a tiny mock x64 executable, injects UnrealProbeNativeTracer.dll, starts
tracing, verifies register preservation, instruction relocation, snapshots,
pre/post invocation correlation, the shared clock file and exact byte
restoration. Skipped when the local LLVM toolchain or DLL build is unavailable.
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
    def test_hook_restore_capture_snapshot_and_clock(self):
        clang_cl = tool("clang-cl")
        lld = tool("lld-link")
        try:
            import capstone
        except ImportError:
            self.skipTest("capstone required")
        if not (clang_cl and lld):
            self.skipTest("clang-cl/lld-link required")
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
        # /Od keeps predictable instruction shapes; the checksum in the target
        # detects any register corruption caused by the tracer stubs.
        cmd = [clang_cl, "/nologo", "/c", "/Od", "/GS-", "/GR-", "/EHs-c-"]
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
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        md.detail = True
        from capstone.x86 import X86_OP_MEM, X86_REG_RIP

        def span_safe(rva, minimum=5):
            raw = pe.read(rva, 64)
            total = 0
            collected = b""
            for ins in md.disasm(raw, 0x140000000 + rva):
                if ins.group(capstone.CS_GRP_JUMP) or ins.group(capstone.CS_GRP_CALL):
                    raise AssertionError(f"relative branch in mock stolen bytes at {rva:#x}")
                for op in ins.operands:
                    if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
                        raise AssertionError(f"RIP-relative instruction in mock stolen bytes at {rva:#x}")
                total += ins.size
                collected += ins.bytes
                if total >= minimum:
                    break
            self.assertGreaterEqual(total, minimum)
            return total, collected

        target_rva = exports["probe_target"]
        loop_rva = exports["run_loop"]
        state_rva = exports["state_probe"]
        init_rva = exports["init_state"]
        span_target, bytes_target = span_safe(target_rva)
        span_loop, bytes_loop = span_safe(loop_rva)
        span_state, bytes_state = span_safe(state_rva)
        text_sec = next(s for s in pe.sections if s[0] == ".text")
        text = data[text_sec[3]:text_sec[3] + text_sec[2]]

        def find_calls(callee):
            result = []
            for i in range(len(text) - 5):
                if text[i] == 0xE8:
                    rel, = struct.unpack_from("<i", text, i + 1)
                    rva = text_sec[1] + i
                    if rva + 5 + rel == callee:
                        result.append(rva)
            return result

        target_calls = find_calls(target_rva)
        init_calls = find_calls(init_rva)
        self.assertTrue(target_calls, "expected call to probe_target")
        self.assertTrue(init_calls, "expected call to init_state")
        call_site = target_calls[0]
        pre_init_site = init_calls[0]
        post_rva = pre_init_site + 5
        span_post, bytes_post = span_safe(post_rva)
        # Find an unconditional rel32 jmp inside exported entryPoint to test kind="jmp".
        entry_rva = exports["entryPoint"]
        entry_raw = pe.read(entry_rva, 0x200)
        jmp_probe = None
        for ins in md.disasm(entry_raw, 0x140000000 + entry_rva):
            if ins.mnemonic == "jmp" and ins.size == 5:
                jr = ins.address - 0x140000000
                rel, = struct.unpack_from("<i", pe.read(jr, 5), 1)
                jmp_probe = {"name": "mock_jmp", "kind": "jmp", "rva": jr, "steal_len": 5,
                             "expected": pe.read(jr, 5).hex(), "target_rva": jr + 5 + rel,
                             "flags": 0, "snap_off": 0, "snap_len": 0}
                break
        probes = [
            {"name": "mock_loop_entry", "kind": "func", "rva": loop_rva,
             "steal_len": span_loop, "expected": bytes_loop.hex(), "target_rva": 0,
             "flags": 1, "snap_off": 0, "snap_len": 0},
            {"name": "mock_target_entry", "kind": "func", "rva": target_rva,
             "steal_len": span_target, "expected": bytes_target.hex(), "target_rva": 0,
             "flags": 8, "snap_off": 0x40000000, "snap_len": 16},
            {"name": "mock_state_entry", "kind": "func", "rva": state_rva,
             "steal_len": span_state, "expected": bytes_state.hex(), "target_rva": 0,
             "flags": 8, "snap_off": 0, "snap_len": 16},
            {"name": "mock_call_site", "kind": "call", "rva": call_site, "steal_len": 5,
             "expected": text[call_site - text_sec[1]:call_site - text_sec[1] + 5].hex(),
             "target_rva": target_rva, "flags": 0, "snap_off": 0, "snap_len": 0},
            {"name": "mock_pre_init", "kind": "call", "rva": pre_init_site, "steal_len": 5,
             "expected": text[pre_init_site - text_sec[1]:pre_init_site - text_sec[1] + 5].hex(),
             "target_rva": init_rva, "flags": 10, "snap_off": 0, "snap_len": 16},
            {"name": "mock_post_init", "kind": "func", "rva": post_rva,
             "steal_len": span_post, "expected": bytes_post.hex(), "target_rva": 0,
             "flags": 44, "snap_off": 0, "snap_len": 16},
        ]
        if jmp_probe:
            probes.append(jmp_probe)
        proc = subprocess.Popen([str(exe)], cwd=str(tmp))
        try:
            time.sleep(0.25)
            if proc.poll() is not None:
                self.skipTest("mock target exited before attachment")
            out = tmp / "mock_trace.jsonl"
            cfg = tmp / "mock_config.txt"
            clock = tmp / "mock_clock.bin"
            lines = [f"output={out}", f"sha256={hashlib.sha256(data).hexdigest()}",
                     "capacity=8192", "profile=integration", f"clock_path={clock}",
                     "pre_trigger=8"]
            for p in probes:
                lines.append("probe={name}|{kind}|0x{rva:x}|{steal_len}|0x{target_rva:x}|{expected}|{flags}|{snap_off}|{snap_len}".format(**p))
            cfg.write_text("\n".join(lines) + "\n", encoding="utf-8")
            with Target(proc.pid, exe) as t:
                handle, view, k32 = NT.open_or_create_ctl(proc.pid)
                try:
                    # Write a 6-field legacy-style config prefix too? Here 9 fields is expected.
                    NT.write_ctl_config(view, k32, cfg)
                    t.inject_dll(dll)
                    rc = t.call_dll(dll, "TracerStart")
                    self.assertEqual(rc, 0, NT.read_ctl(view))
                    meta = NT.read_hook_metadata(view)
                    self.assertEqual(meta["pid"], proc.pid)
                    self.assertEqual(meta["module_base"], t.base)
                    self.assertEqual(len(meta["hooks"]), len(probes))
                    for hook, p in zip(meta["hooks"], probes):
                        self.assertEqual(hook["rva"], p["rva"])
                        self.assertEqual(hook["kind_name"], p["kind"])
                        self.assertEqual(hook["expected"].hex(), p["expected"])
                        self.assertEqual(t.read(t.base + p["rva"], p["steal_len"]),
                                         hook["patch"])
                        self.assertEqual(hook["site_va"], t.base + p["rva"])
                    # Shared clock file must be live and advance.
                    time.sleep(0.08)
                    raw1 = clock.read_bytes()
                    c1 = NT.parse_shared_clock(raw1)
                    self.assertEqual(c1["pid"], proc.pid)
                    time.sleep(0.04)
                    raw2 = clock.read_bytes()
                    c2 = NT.parse_shared_clock(raw2)
                    self.assertGreater(c2["qpc"], c1["qpc"])
                    self.assertGreaterEqual(c2["seq"], c1["seq"])
                    time.sleep(0.15)
                    rc = t.call_dll(dll, "TracerStopAndWrite")
                    self.assertEqual(rc, 0, NT.read_ctl(view))
                    self.assertEqual(struct.unpack_from(
                        "<I", C.string_at(view + NT.CTL_OFF_HOOK_META, 4))[0], 0)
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
            self.assertEqual(header["profile"], "integration")
            self.assertEqual(header["trigger_mode"], 1)
            self.assertEqual(header["pre_trigger_capacity"], 8)
            self.assertEqual(footer["kind"], "footer")
            self.assertGreater(footer["attempted"], 0)
            self.assertEqual(footer["triggered"], 1)
            self.assertGreater(footer["pre_trigger_events_kept"], 0)
            self.assertGreater(footer["trigger_seq"], 0)
            events = [r for r in rows if r["kind"] == "event"]
            self.assertGreater(len(events), 0)
            # Pre-trigger ring events must be flushed before the trigger event
            # and retain chronological sequence numbers.
            self.assertEqual([e["seq"] for e in events], list(range(1, len(events) + 1)))
            pre_events = [e for e in events if e["seq"] < footer["trigger_seq"]]
            self.assertTrue(pre_events, "pre-trigger ring events missing")
            trigger_event = next(e for e in events if e["seq"] == footer["trigger_seq"])
            self.assertEqual(trigger_event["probe"], footer["trigger_probe"])
            names = {e["name"] for e in events}
            for name in ("mock_loop_entry", "mock_target_entry", "mock_state_entry",
                         "mock_call_site", "mock_pre_init", "mock_post_init"):
                self.assertIn(name, names)
            if jmp_probe:
                self.assertIn("mock_jmp", names)
            # Invalid snapshot pointer (RCX is a small integer in probe_target) must be
            # rejected safely (no snapshot field) while events continue normally.
            target_events = [e for e in events if e["name"] == "mock_target_entry"]
            self.assertTrue(target_events)
            self.assertTrue(all("snapshot" not in e for e in target_events))
            # Valid snapshot: state_probe receives &MockState initialized to known bytes.
            state_events = [e for e in events if e["name"] == "mock_state_entry"]
            self.assertTrue(state_events)
            expected_state = struct.pack("<QQ", 0x1122334455667788, 0x99AABBCCDDEEFF00)
            self.assertTrue(any(e.get("snapshot") == expected_state.hex() for e in state_events))
            self.assertTrue(all(e.get("snap_len") == 16 for e in state_events))
            # Pre/post pair shares invocation id and saved struct pointer; pre sees zeros,
            # post sees initialized state. RCX is not relied on after the call.
            pre = [e for e in events if e["name"] == "mock_pre_init"]
            post = [e for e in events if e["name"] == "mock_post_init"]
            self.assertTrue(pre and post)
            post_by_inv = {}
            for e in post:
                post_by_inv.setdefault(e.get("invocation"), []).append(e)
            paired = 0
            for e in pre:
                inv = e.get("invocation")
                if not inv or inv not in post_by_inv:
                    continue
                p2 = post_by_inv[inv][0]
                self.assertEqual(e.get("struct_ptr"), p2.get("struct_ptr"))
                self.assertEqual(e.get("snapshot"), "00" * 16)
                self.assertEqual(p2.get("snapshot"), expected_state.hex())
                paired += 1
            self.assertGreater(paired, 0, "expected paired pre/post invocation events")
            summaries = [r for r in rows if r["kind"] == "summary"]
            self.assertTrue(any(s["total"] > 0 for s in summaries))
            # Instruction relocation + register preservation: target checks its own
            # arithmetic result and exits 0 only if all calls remained exact.
            rc = proc.wait(timeout=6)
            self.assertEqual(rc, 0)
        finally:
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=5)


if __name__ == "__main__":
    unittest.main()

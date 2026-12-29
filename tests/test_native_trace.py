import json
import os
from pathlib import Path
import struct
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import native_trace as NT
from native_probe_specs import PROBES, SHA256, PE_SIZE, PE_TIMESTAMP, PREFERRED_BASE
import analyze_native_trace as ANT

EXE = Path(r"F:\SteamLibrary\steamapps\common\FINAL FANTASY VII REBIRTH\End\Binaries\Win64\ff7rebirth_.exe")
FILETIME_UNIX_EPOCH = 116444736000000000


class NativeTraceValidationTest(unittest.TestCase):
    def test_pinned_executable_validation(self):
        if not EXE.exists():
            self.skipTest("Rebirth executable not present")
        try:
            import capstone  # noqa: F401
        except ImportError:
            self.skipTest("capstone not installed")
        result = NT.validate_disk(EXE, profile="phase_a")
        self.assertEqual(result["sha256"], SHA256)
        self.assertEqual(result["profile"], "phase_a")
        self.assertEqual(result["timestamp"], f"0x{PE_TIMESTAMP:x}")
        self.assertEqual(result["size"], f"0x{PE_SIZE:x}")
        self.assertEqual(len(result["probes"]), len(PROBES))
        for p in result["probes"]:
            self.assertEqual(p["expected"], p["expected"])
            self.assertTrue(p["enclosing_function"].startswith("0x"))
        names = {p["name"]: p for p in result["probes"]}
        # 0xD4A980 is inside the .pdata function starting at 0xD4A7F0.
        self.assertEqual(names["leader_update_entry"]["rva"], "0xd4a7f0")
        self.assertEqual(names["leader_scale_call"]["target_rva"], "0x10d2e20")
        self.assertEqual(names["leader_interp_call"]["target_rva"], "0x10d11ac")

    def test_phase_b_profile_validation(self):
        if not EXE.exists():
            self.skipTest("Rebirth executable not present")
        try:
            import capstone  # noqa: F401
        except ImportError:
            self.skipTest("capstone not installed")
        result = NT.validate_disk(EXE, profile="phase_b")
        self.assertEqual(result["profile"], "phase_b")
        names = {p["name"]: p for p in result["probes"]}
        self.assertEqual(len(names), 8)
        self.assertNotIn("scale_calc", names)
        self.assertEqual(names["transition_func_entry"]["rva"], "0x1384a40")
        self.assertEqual(names["transition_flag_read"]["rva"], "0x1384a65")
        self.assertEqual(names["transition_param_94_read"]["rva"], "0x1384b2d")
        self.assertEqual(names["transition_param_a0_read"]["rva"], "0x1384b3a")
        self.assertEqual(names["transition_pre_init"]["kind"], "call")
        self.assertEqual(names["transition_pre_init"]["target_rva"], "0xd4ad88")
        self.assertEqual(names["transition_post_init"]["kind"], "jmp")
        self.assertEqual(names["transition_post_init"]["target_rva"], "0x1384ae2")
        self.assertEqual(names["transition_pre_init"]["flags"], 26)
        self.assertEqual(names["transition_post_init"]["flags"], 12)
        self.assertEqual(names["transition_flag_read"]["snap_off"], "0x90")
        self.assertEqual(names["transition_flag_read"]["snap_len"], 32)

    def test_phase_b_input_profile_validation(self):
        if not EXE.exists():
            self.skipTest("Rebirth executable not present")
        try:
            import capstone  # noqa: F401
        except ImportError:
            self.skipTest("capstone not installed")
        result = NT.validate_disk(EXE, profile="phase_b_input")
        self.assertEqual(result["profile"], "phase_b_input")
        names = {p["name"]: p for p in result["probes"]}
        self.assertEqual(len(names), 12)
        self.assertNotIn("scale_calc", names)
        self.assertEqual(names["set_leader_ufunction_entry"]["rva"], "0x3d004d4")
        self.assertEqual(names["set_leader_ufunction_entry"]["flags"], 33)
        self.assertEqual(names["set_leader_wrapper_call_native"]["target_rva"], "0xf89a30")
        self.assertEqual(names["set_leader_native_entry"]["rva"], "0xf89a30")
        self.assertEqual(names["set_leader_native_entry"]["flags"], 32)
        self.assertEqual(names["set_leader_core_call"]["rva"], "0xf89a6c")
        self.assertEqual(names["set_leader_core_call"]["target_rva"], "0xf8ad68")
        self.assertEqual(names["set_leader_core_call"]["flags"], 72)
        self.assertEqual(names["set_leader_core_call"]["snap_off"], "0x150")
        self.assertEqual(names["transition_func_entry"]["flags"], 152)
        self.assertEqual(names["transition_pre_init"]["flags"], 26)
        self.assertEqual(names["transition_post_init"]["flags"], 12)

    def test_rejects_wrong_sha(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "fake.exe"
            p.write_bytes(b"MZ" + b"\0" * 100)
            with self.assertRaises(ValueError):
                NT.validate_disk(p, use_capstone=False)

    def test_config_write_parse_roundtrip(self):
        with tempfile.TemporaryDirectory() as d:
            cfg = Path(d) / "c.txt"
            out = Path(d) / "trace.jsonl"
            NT.write_config(cfg, out, 4096, PROBES)
            parsed = NT.parse_config(cfg)
            self.assertEqual(parsed["output"], str(out.resolve()))
            self.assertEqual(parsed["sha256"], SHA256)
            self.assertEqual(parsed["capacity"], 4096)
            self.assertEqual(len(parsed["probes"]), len(PROBES))
            self.assertEqual(parsed["probes"][0]["rva"], 0x10D2E20)
            self.assertEqual(parsed["probes"][3]["kind"], "call")
            self.assertEqual(parsed["probes"][3]["target_rva"], 0x10D2E20)

    def test_ctl_config_roundtrip(self):
        if os.name != "nt":
            self.skipTest("Windows only")
        import ctypes as C
        handle, view, k32 = NT.open_or_create_ctl(999999)
        try:
            with tempfile.TemporaryDirectory() as d:
                cfg = Path(d) / "cfg with spaces.txt"
                cfg.write_text("x", encoding="utf-8")
                NT.write_ctl_config(view, k32, cfg)
                state = NT.read_ctl(view)
                self.assertEqual(state["config_path"], str(cfg.resolve()))
                self.assertEqual(state["status_name"], "idle")
        finally:
            k32.UnmapViewOfFile(C.c_void_p(view))
            k32.CloseHandle(C.c_void_p(handle))


    def test_windows_path_json_serialization(self):
        import io
        import contextlib
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            NT.print_json({"output": Path("C:/tmp/native_trace.jsonl"), "nested": {"p": Path("a/b")}})
        parsed = json.loads(buf.getvalue())
        self.assertEqual(parsed["output"], str(Path("C:/tmp/native_trace.jsonl")))
        self.assertEqual(parsed["nested"]["p"], str(Path("a/b")))

    def test_invalid_winerror_handler_catches_oserror(self):
        original = NT.cmd_validate
        def boom(args):
            raise getattr(__import__("ctypes"), "WinError", OSError)(5)
        NT.cmd_validate = boom
        try:
            rc = NT.main(["validate", "--exe", str(EXE)])
        finally:
            NT.cmd_validate = original
        self.assertEqual(rc, 1)

    def test_shared_clock_parser(self):
        raw = struct.pack("<QQQQIIQQ", 4, 123456, 132000000000000000,
                          10000000, NT.CLOCK_MAGIC, NT.CLOCK_VERSION, 4242, 0)
        raw = raw[:56] + b"\0" * 8
        parsed = NT.parse_shared_clock(raw)
        self.assertEqual(parsed["seq"], 4)
        self.assertEqual(parsed["qpc"], 123456)
        self.assertEqual(parsed["pid"], 4242)
        with self.assertRaises(ValueError):
            NT.parse_shared_clock(b"\0" * 64)
        # odd sequence (writer active) is rejected
        odd = struct.pack("<QQQQIIQQ", 5, 1, 1, 1, NT.CLOCK_MAGIC, NT.CLOCK_VERSION, 1, 0) + b"\0" * 8
        with self.assertRaises(ValueError):
            NT.parse_shared_clock(odd)


class NativeTraceAnalysisTest(unittest.TestCase):
    def write_trace(self, path, events, start_ft, end_ft, probes=None, dropped=0):
        probes = probes or [
            {"id": 0, "name": "scale_calc", "rva": "0x10d2e20", "kind": "func", "steal_len": 5},
            {"id": 1, "name": "leader_update_entry", "rva": "0xd4a7f0", "kind": "func", "steal_len": 7},
        ]
        rows = [{"kind": "header", "schema": "unrealprobe-native-trace-v1", "pid": 123,
                 "module_base": "0x140000000", "exe_sha256": SHA256, "qpc_freq": 1000,
                 "start_qpc": 1000, "start_utc_ft": start_ft, "capacity": 100,
                 "probe_count": len(probes), "probes": probes}]
        for i, e in enumerate(events):
            base = {"kind": "event", "seq": i + 1, "probe": e["probe"],
                    "name": probes[e["probe"]]["name"], "qpc": 1000 + e["dt_ms"],
                    "tid": e.get("tid", 10), "rsp": "0x1000", "stack_top": "0x2000",
                    "rcx": e.get("rcx", "0x0"), "rdx": "0x0", "r8": "0x0", "r9": "0x0",
                    "rax": "0x0", "rbx": "0x0", "rsi": "0x0", "rdi": "0x0", "rbp": "0x0",
                    "r10": "0x0", "r11": "0x0", "r12": "0x0", "r13": "0x0", "r14": "0x0",
                    "r15": "0x0", "rflags": "0x0"}
            for k in ("xmm0_bits", "xmm1_bits", "xmm2_bits", "xmm3_bits"):
                base[k] = e.get(k, "0x0")
            rows.append(base)
        for p in probes:
            rows.append({"kind": "summary", "probe": p["id"], "name": p["name"],
                         "total": sum(1 for e in events if e["probe"] == p["id"]),
                         "threads": [{"tid": 10, "count": sum(1 for e in events if e["probe"] == p["id"])}]})
        rows.append({"kind": "footer", "events_written": len(events),
                     "events_dropped_capacity": dropped, "attempted": len(events) + dropped,
                     "thread_count": 1, "thread_overflow": 0,
                     "end_qpc": 1000 + (end_ft - start_ft) / 10000,
                     "end_utc_ft": end_ft})
        path.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")

    def test_analysis_conversion_and_comparison(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            start_ft = 132000000000000000  # unix seconds 1700000000
            start_unix = (start_ft - FILETIME_UNIX_EPOCH) / 1e7
            # baseline: constant inputs; switching: changing rcx and xmm0 values
            base = d / "base.jsonl"
            sw = d / "switch.jsonl"
            self.write_trace(base, [
                {"probe": 0, "dt_ms": 100, "rcx": "0x1111", "xmm0_bits": "0x3f800000"},
                {"probe": 0, "dt_ms": 200, "rcx": "0x1111", "xmm0_bits": "0x3f800000"},
            ], start_ft, start_ft + 1_000_000)
            self.write_trace(sw, [
                {"probe": 0, "dt_ms": 100, "rcx": "0x1111", "xmm0_bits": "0x3f800000"},
                {"probe": 0, "dt_ms": 900, "rcx": "0x2222", "xmm0_bits": "0x40000000"},
                {"probe": 1, "dt_ms": 950, "rcx": "0x3333"},
            ], start_ft, start_ft + 2_000_000)
            # UnrealProbe capture with a pawn switch marker in the same second.
            cap = d / "capture.jsonl"
            marker_unix = int(start_unix)
            cap.write_text("".join(json.dumps(r) + "\n" for r in [
                {"kind": "header", "schema": 1, "data": {"profile": "test"}},
                {"kind": "sample", "seq": 1, "unix_s": marker_unix, "lua_clock_s": 1.0,
                 "data": {"requested_class": "PlayerController", "object": "pc", "sample_index": 1,
                          "fields": {"Pawn": "Cloud"}, "missing": []}},
                {"kind": "marker", "seq": 2, "unix_s": marker_unix, "lua_clock_s": 1.1,
                 "data": {"label": "pawn_change", "index": 1, "from": "Cloud", "to": "Tifa", "sample_index": 2}},
                {"kind": "sample", "seq": 3, "unix_s": marker_unix, "lua_clock_s": 1.2,
                 "data": {"requested_class": "PlayerController", "object": "pc", "sample_index": 2,
                          "fields": {"Pawn": "Tifa"}, "missing": []}},
                {"kind": "footer", "data": {"retained": 3, "dropped": 0, "attempted": 3}},
            ]), encoding="utf-8")
            out = d / "report.json"
            result = ANT.analyze({"baseline": base, "switching": sw},
                                 {"baseline": cap, "switching": cap}, out)
            self.assertTrue(out.exists())
            swp = result["scenarios"]["switching"]["probes"]["scale_calc"]
            self.assertEqual(swp["events"], 2)
            self.assertGreaterEqual(swp["fields"]["rcx"]["changes"], 1)
            self.assertGreaterEqual(swp["fields"]["xmm0_bits"]["changes"], 1)
            self.assertEqual(swp["fields"]["rcx"]["distinct"], 2)
            self.assertGreaterEqual(swp["marker_window_events"], 1)
            comp = result["comparison"]["scale_calc"]
            self.assertIn("rcx", comp["switch_sensitive_fields"])
            self.assertIn("xmm0_bits", comp["switch_sensitive_fields"])
            self.assertEqual(result["markers"]["switching"]["pawn_switches"][0]["to"], "Tifa")

    def test_transition_snapshot_pairs_and_highres_marker_clock(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            start_ft = 132000000000000000
            start_qpc = 1000
            # 1ms = 10000 qpc ticks for readability (qpc_freq 10,000,000)
            trace = d / "phaseb.jsonl"
            snap_pre = struct.pack("<B3xffffff3x", 0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0)
            snap_post = struct.pack("<B3xffffff3x", 1, 0.2, 1.0, 2.0, 0.3, 0.5, 3.0)
            snap_pre = snap_pre[:0x20].ljust(0x20, b"\0")
            snap_post = snap_post[:0x20].ljust(0x20, b"\0")
            probes = [
                {"id": 0, "name": "transition_pre_init", "rva": "0x1384f42", "kind": "call",
                 "steal_len": 5, "flags": 26, "snap_off": "0x90", "snap_len": 32},
                {"id": 1, "name": "transition_post_init", "rva": "0x1384f47", "kind": "jmp",
                 "steal_len": 5, "flags": 12, "snap_off": "0x90", "snap_len": 32},
            ]
            rows = [{"kind": "header", "schema": "unrealprobe-native-trace-v1", "pid": 1,
                     "module_base": "0x140000000", "exe_sha256": SHA256, "qpc_freq": 10000000,
                     "start_qpc": start_qpc, "start_utc_ft": start_ft, "capacity": 10,
                     "probe_count": 2, "profile": "phase_b", "probes": probes}]
            for i, (pid, name, dt, snap) in enumerate([
                    (0, "transition_pre_init", 100000, snap_pre),
                    (1, "transition_post_init", 102000, snap_post)]):
                rows.append({"kind": "event", "seq": i + 1, "probe": pid, "name": name,
                             "qpc": start_qpc + dt, "tid": 10, "invocation": 7,
                             "struct_ptr": "0x123400", "rsp": "0x1", "stack_top": "0x2",
                             "rcx": "0x3", "rdx": "0x4", "r8": "0x5", "r9": "0x6",
                             "rax": "0x7", "rbx": "0x8", "rsi": "0x9", "rdi": "0xa",
                             "rbp": "0xb", "r10": "0x0", "r11": "0x0", "r12": "0x0",
                             "r13": "0x0", "r14": "0x0", "r15": "0x0", "rflags": "0x0",
                             "xmm0_bits": "0x0", "snap_off": "0x90", "snap_len": 32,
                             "snapshot": snap.hex()})
            for pid, name in enumerate(["transition_pre_init", "transition_post_init"]):
                rows.append({"kind": "summary", "probe": pid, "name": name, "total": 1,
                             "threads": [{"tid": 10, "count": 1}]})
            rows.append({"kind": "footer", "events_written": 2, "events_dropped_capacity": 0,
                         "attempted": 2, "thread_count": 1, "thread_overflow": 0,
                         "end_qpc": start_qpc + 200000, "end_utc_ft": start_ft + 200000})
            trace.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
            cap = d / "capture.jsonl"
            # marker native_clock 150ms after trace start (qpc = start + 1,500,000)
            marker_qpc = start_qpc + 1500000
            cap_rows = [
                {"kind": "header", "schema": 1, "data": {"profile": "test"}},
                {"kind": "marker", "seq": 1, "unix_s": int((start_ft - FILETIME_UNIX_EPOCH) / 1e7),
                 "data": {"label": "pawn_change", "index": 1,
                          "native_clock": {"qpc": marker_qpc, "qpc_freq": 10000000}}},
                {"kind": "footer", "data": {"retained": 1, "dropped": 0, "attempted": 1}},
            ]
            cap.write_text("".join(json.dumps(r) + "\n" for r in cap_rows), encoding="utf-8")
            result = ANT.analyze({"switching": trace}, {"switching": cap})
            scen = result["scenarios"]["switching"]
            self.assertEqual(len(scen["transition_pairs"]), 1)
            pair = scen["transition_pairs"][0]
            self.assertEqual(pair["invocation"], 7)
            self.assertAlmostEqual(pair["duration_ms"], 0.2, places=4)
            self.assertEqual(pair["pre"]["flag_90"], 0)
            self.assertEqual(pair["post"]["flag_90"], 1)
            self.assertAlmostEqual(pair["post"]["f_a0"], 0.3, places=5)
            self.assertAlmostEqual(pair["delta"]["f_94"], 0.2, places=5)
            probe = scen["probes"]["transition_post_init"]
            self.assertTrue(probe["marker_windows"])
            self.assertEqual(probe["marker_windows"][0]["clock_source"], "native_clock_qpc")
            self.assertAlmostEqual(probe["marker_windows"][0]["marker_unix"],
                                   (start_ft - FILETIME_UNIX_EPOCH) / 1e7 + 0.15, places=5)

    def test_input_dispatch_decoding_and_leader_sequence(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            start_ft = 132000000000000000
            start_qpc = 1000
            probes = [
                {"id": 0, "name": "set_leader_ufunction_entry", "rva": "0x3d004d4", "kind": "func",
                 "steal_len": 5, "flags": 33, "snap_off": "0x0", "snap_len": 0},
                {"id": 1, "name": "set_leader_wrapper_call_native", "rva": "0x3d005c3", "kind": "call",
                 "steal_len": 5, "flags": 0, "snap_off": "0x0", "snap_len": 0},
                {"id": 2, "name": "set_leader_native_entry", "rva": "0xf89a30", "kind": "func",
                 "steal_len": 5, "flags": 32, "snap_off": "0x0", "snap_len": 0},
                {"id": 3, "name": "set_leader_core_call", "rva": "0xf89a6c", "kind": "call",
                 "steal_len": 5, "flags": 72, "snap_off": "0x150", "snap_len": 16},
            ]
            rows = [{"kind": "header", "schema": "unrealprobe-native-trace-v1", "pid": 1,
                     "module_base": "0x140000000", "exe_sha256": SHA256, "qpc_freq": 10000000,
                     "start_qpc": start_qpc, "start_utc_ft": start_ft, "capacity": 100,
                     "pre_trigger_capacity": 8, "trigger_mode": 1, "profile": "phase_b_input",
                     "probe_count": len(probes), "probes": probes}]
            snap = (bytes([2]) + b"\0" * 15).hex()  # original leader = Tifa (2)
            evs = [
                (0, "set_leader_ufunction_entry", 0, {"rcx": "0x1111", "rdx": "0x2222", "r8": "0x3333", "r9": "0x0"}),
                (1, "set_leader_wrapper_call_native", 50000, {"rcx": "0x1", "rdx": "0x1", "r8": "0x0", "r9": "0x0"}),
                (2, "set_leader_native_entry", 50000, {"rcx": "0x1", "rdx": "0x1", "r8": "0x0", "r9": "0x0"}),
                (3, "set_leader_core_call", 100000, {"rcx": "0x4444", "rdx": "0x5555", "r8": "0x1", "r9": "0x0"}),
            ]
            for i, (pid, name, dt, regs) in enumerate(evs):
                row = {"kind": "event", "seq": i + 1, "probe": pid, "name": name,
                       "qpc": start_qpc + dt, "tid": 10, "invocation": 1,
                       "struct_ptr": "0x4444", "rsp": "0x1", "stack_top": "0x2",
                       "rcx": regs["rcx"], "rdx": regs["rdx"], "r8": regs["r8"], "r9": regs["r9"],
                       "rax": "0x0", "rbx": "0x0", "rsi": "0x0", "rdi": "0x0", "rbp": "0x0",
                       "r10": "0x0", "r11": "0x0", "r12": "0x0", "r13": "0x0", "r14": "0x0",
                       "r15": "0x0", "rflags": "0x0", "xmm0_bits": "0x0"}
                if name == "set_leader_core_call":
                    row.update({"snap_off": "0x150", "snap_len": 16, "snapshot": snap})
                rows.append(row)
            for pid, name in enumerate([p["name"] for p in probes]):
                rows.append({"kind": "summary", "probe": pid, "name": name, "total": 1,
                             "threads": [{"tid": 10, "count": 1}]})
            rows.append({"kind": "footer", "events_written": len(evs),
                         "events_dropped_capacity": 0, "attempted": len(evs),
                         "triggered": 1, "trigger_qpc": start_qpc, "trigger_seq": 1,
                         "trigger_probe": 0, "pre_trigger_capacity": 8,
                         "pre_trigger_events_kept": 0, "pre_trigger_dropped": 0,
                         "thread_count": 1, "thread_overflow": 0,
                         "end_qpc": start_qpc + 1000000, "end_utc_ft": start_ft + 1000000})
            trace = d / "input.jsonl"
            trace.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
            result = ANT.analyze({"switching": trace}, {})
            scen = result["scenarios"]["switching"]
            self.assertTrue(scen["triggered"])
            self.assertEqual(scen["trigger_qpc"], start_qpc)
            seqs = scen["leader_sequences"]
            self.assertEqual(len(seqs), 1)
            seq = seqs[0]
            self.assertEqual(seq["requested_leader"], 1)  # Barret
            self.assertTrue(seq["bIsInputTrigered"])
            self.assertFalse(seq["bForce"])
            self.assertEqual(seq["original_leader"], 2)  # Tifa
            self.assertEqual(seq["requested_actor"], "0x5555")
            self.assertAlmostEqual(seq["core_delta_ms"], 10.0, places=3)

    def test_trace_validation_errors(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "bad.jsonl"
            p.write_text(json.dumps({"kind": "header", "schema": "unrealprobe-native-trace-v1"}) + "\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                ANT.load_native_trace(p)


if __name__ == "__main__":
    unittest.main()

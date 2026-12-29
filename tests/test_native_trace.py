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
        result = NT.validate_disk(EXE)
        self.assertEqual(result["sha256"], SHA256)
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

    def test_trace_validation_errors(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "bad.jsonl"
            p.write_text(json.dumps({"kind": "header", "schema": "unrealprobe-native-trace-v1"}) + "\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                ANT.load_native_trace(p)


if __name__ == "__main__":
    unittest.main()

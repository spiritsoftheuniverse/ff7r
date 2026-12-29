import ctypes as C
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import native_trace as NT
import camera_transition_static as STATIC
import camera_transition_speed_runtime as RT
import analyze_transition_experiment as AN

EXE = Path(r"F:\SteamLibrary\steamapps\common\FINAL FANTASY VII REBIRTH\End\Binaries\Win64\ff7rebirth_.exe")


class TransitionStaticTest(unittest.TestCase):
    def test_static_analysis_on_pinned_exe(self):
        if not EXE.exists():
            self.skipTest("Rebirth executable not present")
        result = STATIC.analyze(EXE)
        self.assertEqual(result["sha256"], STATIC.SHA256)
        self.assertEqual(result["constants"]["two_pi"], 6.2831854820251465)
        self.assertEqual(result["constants"]["half"], 0.5)
        self.assertIn("none", result["spatial_offsets"]["duration_effect"])
        self.assertIn("module+0x18", result["temporal_path"]["interpolator_fields"])
        self.assertEqual(result["temporal_path"]["interpolator_fields"]["module+0x18"],
                         "duration seconds [I+0x08]")
        self.assertIn("module+0x24", result["temporal_path"]["interpolator_fields"])
        self.assertIn("active module+0x18", result["temporal_path"]["experiment_target"])
        self.assertIn("+0x94", result["spatial_offsets"]["fields"])
        self.assertIn("0xD4AD88", result["coefficient_config_source"]["init"])


class TransitionRuntimeMathTest(unittest.TestCase):
    def test_scaled_duration_is_inverse_speed(self):
        self.assertAlmostEqual(RT.scaled_duration(0.75, 2.0), 0.375)
        self.assertAlmostEqual(RT.scaled_duration(0.75, 4.0), 0.1875)
        for bad in (0, -1, float("nan"), float("inf")):
            with self.assertRaises(ValueError):
                RT.scaled_duration(0.75, bad)
        with self.assertRaises(ValueError):
            RT.scaled_duration(0.001, 2.0)

    def test_command_packet_guard(self):
        p = RT.command_packet(RT.KIND_APPLY, 0x200000, 0x100000, 0x3f400000, 0x3e800000)
        self.assertEqual((p["kind"], p["module"], p["vtable"]), (RT.KIND_APPLY, 0x200000, 0x100000))
        with self.assertRaises(ValueError):
            RT.command_packet(99, 0x200000, 0x100000, 0x3f400000, 0x3e800000)
        with self.assertRaises(ValueError):
            RT.command_packet(RT.KIND_APPLY, 0, 0x100000, 0x3f400000, 0x3e800000)

    def test_journal_is_persistent_and_validated(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "journal.json"
            rec = {"schema": RT.SCHEMA, "pid": 1, "process_created": 2,
                   "exe_sha256": RT.SHA256, "module_base": 0x140000000,
                   "module": 0x200000, "vtable": 0x100000,
                   "original_duration_bits": 0x3f400000,
                   "original_remaining_bits": 0x3f400000,
                   "speed": 2.0, "scaled_duration_bits": 0x3e800000}
            RT.save_journal(p, rec)
            self.assertEqual(RT.load_journal(p)["speed"], 2.0)
            with self.assertRaises(FileExistsError):
                RT.save_journal(p, rec)
            bad = dict(rec, schema="wrong")
            badp = Path(d) / "bad.json"
            badp.write_text(json.dumps(bad), encoding="utf-8")
            with self.assertRaises(ValueError):
                RT.load_journal(badp)


class FakeLive:
    """Minimal in-memory module image for read_live unit tests."""
    def __init__(self):
        self.base = 0x140000000
        self.vtable = self.base + 0x6540000
        self.module = self.base + 0x9000000
        self.state = self.module + RT.EXP_STRUCT_TO_MODULE
        self.duration = 0.75
        self.remaining = 0.75
        self.progress = 0.0
        self.alpha = 0.0
        self.mem = {}
        self.write_qword(self.module, self.vtable)
        self.write_qword(self.vtable + 0x28, self.base + RT.UPDATE_RVA)
        self.write_qword(self.vtable + 0x40, self.base + RT.ALPHA_GETTER_RVA)
        self.write_float(self.module + RT.MODULE_DURATION, self.duration)
        self.write_float(self.module + RT.MODULE_REMAINING, self.remaining)
        self.write_float(self.module + RT.MODULE_PROGRESS, self.progress)
        self.write_float(self.module + RT.MODULE_ALPHA, self.alpha)

    def write_qword(self, at, value):
        self.mem[at] = struct.pack("<Q", value)

    def write_float(self, at, value):
        self.mem[at] = struct.pack("<f", value)

    def write_u32(self, at, value):
        self.mem[at] = struct.pack("<I", value)

    def read(self, at, n):
        out = bytearray()
        pos = at
        while len(out) < n:
            if pos in self.mem:
                chunk = self.mem[pos]
                take = min(len(chunk), n - len(out))
                out += chunk[:take]
                pos += take
            else:
                out.append(0)
                pos += 1
        return bytes(out)

    def view(self):
        buf = (C.c_char * 4096)()
        addr = C.addressof(buf)
        RT.put_u64(addr, RT.CTL_LIVE_STRUCT, self.state)
        RT.put_u64(addr, RT.CTL_LIVE_QPC, 123456)
        RT.put_u64(addr, RT.CTL_LIVE_MODULE, self.module)
        RT.put_u32(addr, RT.CTL_LIVE_DURATION, RT.bits(self.duration))
        RT.put_u32(addr, RT.CTL_LIVE_REMAINING, RT.bits(self.remaining))
        RT.put_u32(addr, RT.CTL_LIVE_PROGRESS, RT.bits(self.progress))
        RT.put_u32(addr, RT.CTL_LIVE_ALPHA, RT.bits(self.alpha))
        RT.put_u64(addr, RT.CTL_LIVE_SEQ, 4)
        return buf, addr


class TransitionLiveValidationTest(unittest.TestCase):
    def test_read_live_validates_memory_and_telemetry(self):
        f = FakeLive()
        buf, addr = f.view()
        out = RT.read_live(addr, f.read, f.base)
        self.assertEqual(out["module"], f.module)
        self.assertAlmostEqual(out["duration"], 0.75)
        self.assertAlmostEqual(out["alpha"], 0.0)
        # Mismatched telemetry is rejected.
        RT.put_u32(addr, RT.CTL_LIVE_DURATION, RT.bits(0.5))
        with self.assertRaises(ValueError):
            RT.read_live(addr, f.read, f.base)
        # Restore telemetry, corrupt vtable getter, reject.
        RT.put_u32(addr, RT.CTL_LIVE_DURATION, RT.bits(0.75))
        f.write_qword(f.vtable + 0x40, f.base + 0x195d451)
        with self.assertRaises(ValueError):
            RT.read_live(addr, f.read, f.base)

    def test_alpha_getter_slot_is_the_identity_check(self):
        f = FakeLive()
        buf, addr = f.view()
        out = RT.read_live(addr, f.read, f.base)
        self.assertEqual(out["module"], f.module)
        f.write_qword(f.vtable + 0x40, f.base + 0x195d451)
        with self.assertRaises(ValueError):
            RT.read_live(addr, f.read, f.base)

    def test_config_allow_experiment_roundtrip(self):
        from native_probe_specs import PROFILES
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            cfg = d / "c.txt"
            NT.write_config(cfg, d / "o.jsonl", 32768, PROFILES["phase_b"],
                            profile="phase_b", allow_experiment=True)
            parsed = NT.parse_config(cfg)
            self.assertEqual(parsed["allow_experiment"], 1)
            NT.write_config(cfg, d / "o.jsonl", 32768, PROFILES["phase_b"], profile="phase_b")
            self.assertNotIn("allow_experiment", NT.parse_config(cfg))

    def test_argument_guard(self):
        a = RT.parse(["--pid", "42", "--exe", str(EXE), "--apply", "--speed", "2", "--state", "j.json"])
        self.assertTrue(a.apply)
        with self.assertRaises(SystemExit):
            RT.parse(["--pid", "42", "--exe", str(EXE), "--apply"])
        with self.assertRaises(SystemExit):
            RT.parse(["--pid", "42", "--exe", str(EXE), "--restore", "--speed", "2", "--state", "j.json"])


class TransitionMetricsTest(unittest.TestCase):
    def test_alpha_unwrapping_and_metric_report(self):
        import math
        # sin(2*pi*alpha - pi/2) = -cos(2*pi*alpha)
        self.assertAlmostEqual(AN.alpha_from_sin(-math.cos(0.0)), 0.0)
        self.assertAlmostEqual(AN.alpha_from_sin(-math.cos(math.pi)), 0.5)
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            trace = d / "trace.jsonl"
            start = 1000
            freq = 10000000
            probes = [{"id": 0, "name": "transition_func_entry", "rva": "0x1384a40",
                       "kind": "func", "steal_len": 7, "flags": 25, "snap_off": "0x90", "snap_len": 32},
                      {"id": 1, "name": "transition_param_94_read", "rva": "0x1384b2d",
                       "kind": "func", "steal_len": 8, "flags": 8, "snap_off": "0x90", "snap_len": 32}]
            snap0 = (bytes([0]) + b"\0" * 31).hex()
            snap1 = (bytes([1]) + b"\0" * 31).hex()
            rows = [{"kind": "header", "schema": "unrealprobe-native-trace-v1", "pid": 1,
                     "module_base": "0x140000000", "exe_sha256": RT.SHA256, "qpc_freq": freq,
                     "start_qpc": start, "start_utc_ft": 132000000000000000, "capacity": 100,
                     "profile": "phase_b", "probe_count": 2, "probes": probes}]
            seq = 0
            for inv, alpha in enumerate([0.05, 0.15, 0.25, 0.4, 0.5, 0.65, 0.8, 0.95], 1):
                qpc = start + int((inv - 1) * 0.022 * freq)
                seq += 1
                rows.append({"kind": "event", "seq": seq, "probe": 0, "name": "transition_func_entry",
                             "qpc": qpc, "tid": 1, "invocation": inv, "rcx": "0x1",
                             "xmm0_bits": "0x0", "snap_off": "0x90", "snap_len": 32,
                             "snapshot": snap0 if inv == 1 else snap1,
                             "struct_ptr": "0x200218"})
                seq += 1
                sinv = -math.cos(2 * math.pi * alpha)
                bits_hex = f"0x{struct.unpack('<I', struct.pack('<f', sinv))[0]:08x}"
                rows.append({"kind": "event", "seq": seq, "probe": 1, "name": "transition_param_94_read",
                             "qpc": qpc + 100, "tid": 1, "invocation": inv, "rcx": "0x1",
                             "xmm0_bits": bits_hex, "snap_off": "0x90", "snap_len": 32,
                             "snapshot": snap0 if inv == 1 else snap1, "struct_ptr": "0x200218"})
            rows.append({"kind": "footer", "events_written": seq, "events_dropped_capacity": 0,
                         "attempted": seq, "thread_count": 1, "thread_overflow": 0,
                         "end_qpc": start + freq, "end_utc_ft": 132000000000000000 + freq})
            trace.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
            cap = d / "capture.jsonl"
            cap_rows = [{"kind": "header", "schema": 1, "data": {"interval_ms": 16}},
                        {"kind": "marker", "seq": 1, "data": {
                            "label": "pawn_change", "from": "Cloud", "to": "Tifa", "sample_index": 0,
                            "native_clock": {"qpc": start, "qpc_freq": freq}}},
                        {"kind": "footer", "data": {"retained": 1, "dropped": 0, "attempted": 1}}]
            cap.write_text("".join(json.dumps(r) + "\n" for r in cap_rows), encoding="utf-8")
            res = AN.analyze(trace, cap)
            self.assertEqual(res["transition_count"], 1)
            t = res["transitions"][0]
            self.assertEqual(t["invocations"], 8)
            self.assertAlmostEqual(t["alpha_start"], 0.05, places=3)
            self.assertAlmostEqual(t["alpha_end"], 0.95, places=3)
            self.assertGreater(t["duration_estimate_ms"], 150)
            self.assertEqual(res["switches"][0]["transition_index"], 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)

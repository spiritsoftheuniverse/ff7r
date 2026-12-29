import ctypes as C
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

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


class SparseMemory:
    def __init__(self):
        self.segments = []
        self.overrides = []

    def add(self, at, data):
        self.segments.append((at, bytes(data)))
        self.segments.sort(key=lambda item: item[0])

    def overwrite(self, at, data):
        self.overrides.append((at, bytes(data)))

    def read(self, at, n):
        out = bytearray(n)
        pos = at
        end = at + n
        for seg_at, data in self.segments:
            seg_end = seg_at + len(data)
            if seg_end <= pos:
                continue
            if seg_at >= end:
                break
            lo = max(pos, seg_at)
            hi = min(end, seg_end)
            out[lo - at:hi - at] = data[lo - seg_at:hi - seg_at]
            pos = hi
            if pos >= end:
                break
        for seg_at, data in self.overrides:
            seg_end = seg_at + len(data)
            lo = max(at, seg_at)
            hi = min(end, seg_end)
            if lo < hi:
                out[lo - at:hi - at] = data[lo - seg_at:hi - seg_at]
        return bytes(out)


def make_synthetic_exe(probes):
    clusters = [
        (0x1384A30, 0x70), (0x1384B20, 0x30), (0x1384C90, 0x30),
        (0x1384E30, 0x40), (0x1384F40, 0x10), (0xD4AD80, 0x10),
        (0xD4B0C0, 0x20), (0xD51A10, 0x20), (0xD53770, 0xA0),
        (0xCA2D60, 0x20), (0x195D440, 0x20),
    ]
    payload = bytearray()
    sections = []
    raw_entries = []
    for index, (rva, size) in enumerate(clusters):
        raw_off = 0x1000 + len(payload)
        payload.extend(b"\0" * size)
        raw_entries.append((raw_off, rva, size))
        sections.append((f".s{index:02d}", rva, size, raw_off, size, 0x60000020))

    def put(rva, data):
        for raw_off, start, size in raw_entries:
            if start <= rva and rva + len(data) <= start + size:
                off = raw_off - 0x1000 + rva - start
                payload[off:off + len(data)] = data
                return
        raise AssertionError(f"synthetic RVA {rva:#x} not covered")

    for rva, sig in RT.SIGNATURES.items():
        put(rva, sig)
    for spec in probes:
        put(spec["rva"], bytes.fromhex(spec["expected"]))

    data = bytearray(0x1000)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", data, 0x84, 0x8664, len(sections),
                     RT.STAMP, 0, 0, 0xF0, 0x2022)
    opt = 0x98
    struct.pack_into("<H", data, opt, 0x20B)
    struct.pack_into("<Q", data, opt + 24, RT.PREFERRED_BASE)
    struct.pack_into("<I", data, opt + 56, RT.SIZE)
    at = opt + 0xF0
    for name, rva, vsize, raw_off, rsize, flags in sections:
        raw_name = name.encode("ascii").ljust(8, b"\0")
        struct.pack_into("<8sIIII", data, at, raw_name, vsize, rva, rsize, raw_off)
        struct.pack_into("<I", data, at + 36, flags)
        at += 40
    data.extend(payload)
    return bytes(data), sections


def build_mock_installation(base, tramp_base, tramp_size, common_entry, probes):
    tramp = bytearray(tramp_size)
    cur = 0
    hooks = []
    patches = {}
    for index, spec in enumerate(probes):
        e = (cur + 15) & ~15
        entry = e
        tramp[entry] = 0x68
        struct.pack_into("<I", tramp, entry + 1, index)
        tramp[entry + 5:entry + 11] = b"\xff\x25\x00\x00\x00\x00"
        struct.pack_into("<Q", tramp, entry + 11, common_entry)
        cur = entry + 19
        c = (cur + 15) & ~15
        expected = bytes.fromhex(spec["expected"])
        kind = spec["kind"]
        rva = spec["rva"]
        site = base + rva
        if kind == "func":
            cont = (expected + b"\xff\x25\x00\x00\x00\x00" +
                    struct.pack("<Q", site + spec["steal_len"]))
        elif kind == "call":
            cont = (b"\xff\x35\x06\x00\x00\x00\xff\x25\x08\x00\x00\x00" +
                    struct.pack("<Q", site + 5) +
                    struct.pack("<Q", base + spec["target_rva"]))
        else:
            cont = (b"\xff\x25\x00\x00\x00\x00" +
                    struct.pack("<Q", base + spec["target_rva"]))
        tramp[c:c + len(cont)] = cont
        cur = c + len(cont)
        entry_stub = tramp_base + entry
        continuation = tramp_base + c
        rel = entry_stub - (site + 5)
        patch = b"\xe9" + struct.pack("<i", rel) + expected[5:]
        patches[site] = patch
        hooks.append({
            "id": index, "kind": kind, "rva": rva,
            "steal_len": spec["steal_len"], "site_va": site,
            "entry_stub": entry_stub, "continuation": continuation,
            "target_va": 0 if kind == "func" else base + spec["target_rva"],
            "expected": expected, "patch": patch,
        })
    return bytes(tramp), hooks, patches


def write_hook_metadata(view, pid, process_created, base, tramp_base,
                        tramp_size, common_entry, hooks):
    header = NT._HOOK_HEADER.pack(
        NT.CTL_HOOK_MAGIC, NT.CTL_HOOK_VERSION, pid, len(hooks), process_created,
        base, tramp_base, tramp_size, common_entry, 0)
    C.memmove(view + NT.CTL_OFF_HOOK_META, header, len(header))
    for i, h in enumerate(hooks):
        raw = NT._HOOK_ENTRY.pack(
            h["id"], {"func": 0, "call": 1, "jmp": 2}[h["kind"]], h["rva"],
            h["steal_len"], h["site_va"], h["entry_stub"], h["continuation"],
            h["target_va"], h["expected"].ljust(16, b"\0"),
            h["patch"].ljust(16, b"\0"))
        off = view + NT.CTL_OFF_HOOK_META + NT.CTL_HOOK_HEADER_SIZE + i * NT.CTL_HOOK_ENTRY_SIZE
        C.memmove(off, raw, len(raw))


class TransitionReadOnlyIntegrationTest(unittest.TestCase):
    """Exercises the real run_inspect path with relocated headers and heap state."""

    def make_environment(self, heap_offset=0x100, region_size=0x1000):
        from native_probe_specs import PHASE_B_PROBES
        data, sections = make_synthetic_exe(PHASE_B_PROBES)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        exe = Path(self.tmp.name) / "synthetic.exe"
        exe.write_bytes(data)
        disk_sha = __import__("hashlib").sha256(data).hexdigest()
        base = 0x7FF7822A0000
        pref = RT.PREFERRED_BASE
        heap_alloc = 0x1B0000000000
        module = heap_alloc + heap_offset
        state = module + RT.EXP_STRUCT_TO_MODULE
        tramp_base = base - 0x200000
        tramp_size = 0x1000
        common_entry = 0x7FF700001234
        tramp, hooks, patches = build_mock_installation(
            base, tramp_base, tramp_size, common_entry, PHASE_B_PROBES)
        header = bytearray(data[:0x1000])
        struct.pack_into("<Q", header, 0x98 + 24, base)
        mem = SparseMemory()
        mem.add(base, header)
        for _name, rva, _vsize, raw_off, size, _flags in sections:
            mem.add(base + rva, data[raw_off:raw_off + size])
        for site, patch in patches.items():
            mem.overwrite(site, patch)
        vtable_rva = 0x1800000
        vtable = base + vtable_rva
        vtable_bytes = bytearray(0x48)
        struct.pack_into("<Q", vtable_bytes, 0x28, base + RT.UPDATE_RVA)
        struct.pack_into("<Q", vtable_bytes, 0x40, base + RT.ALPHA_GETTER_RVA)
        mem.add(vtable, vtable_bytes)
        mem.add(tramp_base, tramp)
        module_bytes = bytearray(0x400)
        struct.pack_into("<Q", module_bytes, 0, vtable)
        struct.pack_into("<f", module_bytes, RT.MODULE_DURATION, 0.75)
        struct.pack_into("<f", module_bytes, RT.MODULE_REMAINING, 0.75)
        struct.pack_into("<f", module_bytes, RT.MODULE_PROGRESS, 0.0)
        struct.pack_into("<f", module_bytes, RT.MODULE_ALPHA, 0.0)
        mem.add(module, module_bytes)

        pid = 424242
        created = 132000000000000000
        writes = []
        def read(at, n):
            return mem.read(at, n)
        def identity():
            return created
        def region_query(at, length=1, *, allow_execute=False):
            for alloc, rbase, rsize in ((heap_alloc, heap_alloc, region_size),
                                        (tramp_base, tramp_base, 0x4000)):
                if rbase <= at and at + length <= rbase + rsize:
                    return [alloc, rbase, rsize]
            raise ValueError("not committed private memory")
        def forbidden_write(*args):
            writes.append(args)
            raise AssertionError("read-only inspection attempted a write")
        def fake_windows_process(got_pid, got_exe, **kwargs):
            self.assertEqual(got_pid, pid)
            self.assertEqual(kwargs, {"camera_access": True, "writable": False})
            return read, base, RT.SIZE, lambda: None, identity, region_query, forbidden_write

        buf = (C.c_char * NT.CTL_SIZE)()
        view = C.addressof(buf)
        RT.put_u32(view, NT.CTL_OFF_MAGIC, NT.CTL_MAGIC)
        RT.put_u32(view, NT.CTL_OFF_VERSION, NT.CTL_VERSION)
        RT.put_u32(view, NT.CTL_OFF_STATUS, 1)
        RT.put_u32(view, RT.CTL_EXP_ALLOWED, 1)
        qpc = C.c_int64()
        self.assertTrue(C.windll.kernel32.QueryPerformanceCounter(C.byref(qpc)))
        RT.put_u64(view, RT.CTL_LIVE_STRUCT, state)
        RT.put_u64(view, RT.CTL_LIVE_QPC, qpc.value)
        RT.put_u64(view, RT.CTL_LIVE_MODULE, module)
        RT.put_u32(view, RT.CTL_LIVE_DURATION, RT.bits(0.75))
        RT.put_u32(view, RT.CTL_LIVE_REMAINING, RT.bits(0.75))
        RT.put_u32(view, RT.CTL_LIVE_PROGRESS, RT.bits(0.0))
        RT.put_u32(view, RT.CTL_LIVE_ALPHA, RT.bits(0.0))
        RT.put_u64(view, RT.CTL_LIVE_SEQ, 2)
        write_hook_metadata(view, pid, created, base, tramp_base, tramp_size,
                            common_entry, hooks)
        class FakeKernel:
            def UnmapViewOfFile(self, *args):
                return True
            def CloseHandle(self, *args):
                return True
        env = {
            "exe": exe, "base": base, "module": module, "state": state,
            "vtable": vtable, "pid": pid, "created": created, "mem": mem,
            "writes": writes, "view": view, "buf": buf, "view_buf": buf,
            "fake_windows_process": fake_windows_process,
            "fake_open": lambda _pid: (123, view, FakeKernel()),
            "disk_sha": disk_sha, "hooks": hooks,
        }
        return env

    def test_run_inspect_relocated_hooks_and_heap_interpolator(self):
        env = self.make_environment()
        with patch.object(RT, "SHA256", env["disk_sha"]), \
                patch.object(RT, "windows_process", env["fake_windows_process"]), \
                patch.object(NT, "open_or_create_ctl", env["fake_open"]):
            result = RT.run_inspect(env["pid"], env["exe"], mode="inspect")
        self.assertEqual(result["mode"], "inspect")
        self.assertEqual(result["pid"], env["pid"])
        self.assertEqual(result["process_created"], env["created"])
        self.assertEqual(result["module_base"], hex(env["base"]))
        self.assertEqual(result["module"], hex(env["module"]))
        self.assertEqual(result["state_ptr"], hex(env["state"]))
        self.assertEqual(result["vtable"], hex(env["vtable"]))
        self.assertAlmostEqual(result["duration_s"], 0.75)
        self.assertAlmostEqual(result["remaining_s"], 0.75)
        self.assertAlmostEqual(result["progress"], 0.0)
        self.assertAlmostEqual(result["alpha"], 0.0)
        self.assertTrue(result["eligible"])
        self.assertLess(result["telemetry_age_s"], 2.0)
        self.assertFalse(env["writes"])

    def test_run_inspect_rejects_unbacked_heap_and_bad_metadata(self):
        env = self.make_environment(heap_offset=0xF80, region_size=0x1000)
        with patch.object(RT, "SHA256", env["disk_sha"]), \
                patch.object(RT, "windows_process", env["fake_windows_process"]), \
                patch.object(NT, "open_or_create_ctl", env["fake_open"]):
            with self.assertRaisesRegex(ValueError, "committed|memory region"):
                RT.run_inspect(env["pid"], env["exe"], mode="inspect")
        env = self.make_environment()
        # Arbitrary E9 at a hooked site without matching verified metadata fails.
        first = env["hooks"][0]
        corrupt = b"\xe9" + struct.pack("<i", 0x12345) + first["expected"][5:]
        env["mem"].overwrite(first["site_va"], corrupt)
        with patch.object(RT, "SHA256", env["disk_sha"]), \
                patch.object(RT, "windows_process", env["fake_windows_process"]), \
                patch.object(NT, "open_or_create_ctl", env["fake_open"]):
            with self.assertRaises(ValueError):
                RT.run_inspect(env["pid"], env["exe"], mode="inspect")

    def test_read_live_retries_transient_telemetry_race(self):
        f = FakeLive()
        buf, addr = f.view()
        calls = {"n": 0}
        def flaky_read(at, n):
            if at == f.module + RT.MODULE_DURATION and calls["n"] == 0:
                calls["n"] += 1
                return struct.pack("<I", RT.bits(0.5))
            return f.read(at, n)
        out = RT.read_live(addr, flaky_read, f.base)
        self.assertEqual(out["module"], f.module)
        self.assertGreaterEqual(out["snapshot_attempts"], 2)
        self.assertAlmostEqual(out["duration"], 0.75)


if __name__ == "__main__":
    unittest.main(verbosity=2)

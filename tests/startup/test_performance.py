"""Large-dataset performance/correctness tests for the streaming offline analyzer.

These tests build a synthetic capture (~120k ETW JSONL events with the same shape
as a real Wpr -> EtlExtractor capture) and verify that the analyzer completes in
bounded time/memory, records per-stage progress and produces the full bundle.
They do not require the game, elevation or any captured data.
"""
import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from fixture_run import (build_fixture_run, utc_ns_at, qpc_at, IMAGE_BASE, PID, MAIN_TID, WORKER_TID)
from tools.startup.analyze_startup import analyze_run, find_latest_run


def build_large_run(run_dir: Path, cycles: int = 20000, sample_every: int = 5) -> Path:
    build_fixture_run(run_dir, include_etw=False)
    events_path = run_dir / "etw_events.jsonl"
    counts = {}
    n = 0
    base_fields = {"qpc_freq": 10_000_000}
    main_stack = [IMAGE_BASE + 0x1004, IMAGE_BASE + 0x1108]
    worker_stack = [IMAGE_BASE + 0x1104, IMAGE_BASE + 0x1204]

    def j(f, cls, t, **kw):
        nonlocal n
        counts[cls] = counts.get(cls, 0) + 1
        n += 1
        rec = {"cls": cls, "t": round(t * 1000.0, 4), "utc_ns": utc_ns_at(t), "qpc": qpc_at(t),
               "pid": PID, "tid": MAIN_TID, "cpu": 0}
        rec.update(kw)
        f.write(json.dumps(rec, separators=(",", ":")))
        f.write("\n")

    with open(events_path, "w", encoding="utf-8", newline="\n") as f:
        j(f, "process", 0.0, op="start", name="fixture_exe.exe", ppid=100, tid=0)
        j(f, "image", 0.001, name="F:\\fixture\\fixture_exe.exe", addr=IMAGE_BASE, size=0x4000, tid=MAIN_TID)
        j(f, "image", 0.002, name="C:\\Windows\\System32\\ntdll.dll", addr=0x7FF000000000, size=0x200000)
        j(f, "thread", 0.003, op="start", tid=MAIN_TID, win32_start=IMAGE_BASE + 0x1000)
        j(f, "thread", 0.004, op="start", tid=WORKER_TID, win32_start=IMAGE_BASE + 0x1200)
        j(f, "gpu", 1.0, provider="Microsoft-Windows-DXGI", event="Present/Start", fields={"Object": "0x1"})
        j(f, "gpu", 1.001, provider="Microsoft-Windows-DXGI", event="Present/Stop", fields={})
        j(f, "gpu", 1.002, provider="Microsoft-Windows-DxgKrnl", event="QueuePacket/Start", fields={})
        # initial switch-in of the main thread
        j(f, "cswitch", 0.5, old_tid=1, old_pid=4, new_tid=MAIN_TID, new_pid=PID,
          old_state="Running", old_wait_reason="Unknown", stack=[], cpu=0)
        uc = "C:\\Game\\Paks\\pakchunk0.ucas"
        cfg = "C:\\Game\\Config\\GameUserSettings.ini"
        for i in range(cycles):
            # 30000 cycles span ~54 s, inside the fixture's 60 s capture window.
            t = 1.0 + i * 0.0018
            # main blocks in sub_1000, worker runs, main is readied and switched back in
            j(f, "cswitch", t, old_tid=MAIN_TID, old_pid=PID, new_tid=WORKER_TID, new_pid=PID,
              old_state="Wait", old_wait_reason="Executive", stack=main_stack, cpu=0)
            j(f, "ready", t + 0.0005, wake_tid=MAIN_TID, wake_pid=PID, cpu=0, tid=WORKER_TID)
            j(f, "cswitch", t + 0.001, old_tid=WORKER_TID, old_pid=PID, new_tid=MAIN_TID, new_pid=PID,
              old_state="Ready", old_wait_reason="Unknown", stack=[], cpu=0)
            if i % sample_every == 0:
                j(f, "sample", t + 0.0012, tid=MAIN_TID, ip=IMAGE_BASE + 0x1010, count=1,
                  stack=[IMAGE_BASE + 0x1010, IMAGE_BASE + 0x1108, 0x7FF000001234])
                j(f, "sample", t + 0.0013, tid=WORKER_TID, ip=IMAGE_BASE + 0x1100, count=1,
                  stack=[IMAGE_BASE + 0x1100, IMAGE_BASE + 0x1204])
            if i % 40 == 0:
                j(f, "file_create", t + 0.0015, path=uc if i % 80 == 0 else cfg,
                  file_object=100 + (i % 3), options="NonDirectoryFile", disposition="OpenExisting")
                j(f, "file_rw", t + 0.0016, tid=WORKER_TID, op="read", path=uc, file_object=100,
                  file_key=100, offset=(i % 7) * 1048576, size=1048576)
                j(f, "file_rw", t + 0.0017, tid=MAIN_TID, op="read", path=cfg, file_object=101,
                  file_key=101, offset=0, size=1024)
            if i % 100 == 0:
                j(f, "disk", t + 0.0018, op="read", disk=0, path=uc, file_key=100, offset=0,
                  size=1048576, elapsed_ms=3.0 + (i % 5), service_ms=1.0, tid=WORKER_TID)
                j(f, "hardfault", t + 0.0019, path=uc, offset=4096, bytes=65536, elapsed_ms=0.5,
                  vaddr=0x100000, file_key=100)
            if i % 25 == 0:
                j(f, "gpu", t + 0.0020, provider="Microsoft-Windows-DXGI", event="Present/Start", fields={})
                j(f, "gpu", t + 0.0021, provider="Microsoft-Windows-DXGI", event="Present/Stop", fields={})
        j(f, "process", cycles * 0.0018 + 2.0, op="stop", name="fixture_exe.exe", ppid=100, exit_status=0, tid=0)
    meta = {
        "tool": "synthetic-perf-fixture", "target_pid": PID, "events_lost": 0, "event_count": n,
        "has_call_stacks": True, "has_pdb_info": False, "truncated": False,
        "sample_profile_interval_ms": 1.0, "counts": counts, "events_written": n,
        "truncated_classes": [], "errors": [],
        "stack_coverage": {"samples_total": counts.get("sample", 0), "samples_with_stack": counts.get("sample", 0),
                           "sample_stack_fraction": 1.0,
                           "cswitch_total": counts.get("cswitch", 0), "cswitch_with_stack": cycles,
                           "cswitch_stack_fraction": cycles / max(1, counts.get("cswitch", 0)),
                           "max_stack_depth": 3},
    }
    (run_dir / "etw_meta.json").write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    return run_dir


class LargeDatasetPerformanceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.run_dir = Path(cls.tmp.name) / "perf-run"
        t0 = time.perf_counter()
        build_large_run(cls.run_dir, cycles=30000, sample_every=5)
        cls.fixture_build_seconds = time.perf_counter() - t0
        with open(cls.run_dir / "etw_events.jsonl", "rb") as fh:
            cls.events_lines = sum(1 for _ in fh)
        cls.etw_bytes = (cls.run_dir / "etw_events.jsonl").stat().st_size
        cls.summary = analyze_run(cls.run_dir, quiet=True)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_dataset_is_large_enough(self):
        self.assertGreater(self.events_lines, 100000)
        # 20k cycles * 3 cswitch/ready + samples + files + gpu
        self.assertGreater(self.etw_bytes, 8 * 1024 * 1024)

    def test_analysis_completes_within_performance_envelope(self):
        perf = self.summary["analysis_performance"]
        self.assertGreater(perf["peak_rss_mb"], 0)
        # Generous bound for slow CI/local machines; real 2.2M capture target is 120 s.
        self.assertLess(perf["total_seconds"], 90.0)
        self.assertLess(perf["peak_rss_mb"], 2048.0)
        stage_names = [s["stage"] for s in perf["stages"]]
        for required in ("event_ingestion", "process_and_image_mapping", "milestone_correlation",
                         "native_stack_aggregation", "thread_accounting",
                         "wait_dependency_analysis", "file_and_disk_analysis",
                         "critical_path_construction", "report_generation"):
            self.assertIn(required, stage_names, required)
        for st in perf["stages"]:
            self.assertEqual(st["status"], "done")
            self.assertIn("seconds", st)
            self.assertIn("peak_rss_mb", st)
        # The real-capture acceptance target is parameterized in the summary.
        self.assertEqual(perf["target_seconds"], 120)
        self.assertIsInstance(perf["met_120s_target"], bool)

    def test_outputs_bundle_and_progress_are_complete(self):
        for name in ("manifest.json", "milestones.jsonl", "native_hotspots.json", "thread_waits.json",
                     "file_activity.json", "asset_activity.json", "mod_startup.json",
                     "frame_timeline.json", "critical_path.json", "summary.json",
                     "STARTUP_REPORT.md", "analysis_progress.json"):
            self.assertTrue((self.run_dir / name).exists(), name)
        prog = json.loads((self.run_dir / "analysis_progress.json").read_text(encoding="utf-8"))
        self.assertEqual(prog["state"], "completed")
        self.assertTrue(prog["stages"])
        # Bundle
        for name in ("summary.json", "startup_timeline.json", "hotspot_functions.json",
                     "hotspot_stacks.json", "blocking_functions.json", "thread_dependencies.json",
                     "repeated_io.json", "resident_data_candidates.json", "milestone_evidence.json",
                     "reverse_engineering_targets.json", "STARTUP_REPORT.md"):
            self.assertTrue((self.run_dir / "analysis_bundle" / name).exists(), name)

    def test_hotspot_thread_and_file_correctness(self):
        s = self.summary
        self.assertEqual(s["status"], "completed_auto_detected")
        funcs = {f["function_label"]: f for f in s["top_cpu_hotspots"]}
        self.assertIn("fixture_exe.exe!sub_1000", funcs)
        self.assertIn("fixture_exe.exe!sub_1100", funcs)
        self.assertGreater(funcs["fixture_exe.exe!sub_1000"]["exclusive_samples"], 0)
        self.assertEqual(s["milestones"]["S09"]["status"], "resolved")
        self.assertAlmostEqual(s["milestones"]["S09"]["t_ms_from_s00"], 1000.0, delta=2.0)
        ta = s["thread_accounting"]
        self.assertEqual(ta["main_thread_candidate"], MAIN_TID)
        totals = ta["main_thread_totals_ms"]
        # 30000 cycles -> main blocked 0.5 ms each, then ready 0.5 ms before switch-in
        self.assertAlmostEqual(totals["blocked"], 15000.0, delta=300.0)
        self.assertAlmostEqual(sum(totals[k] for k in ("running", "ready", "blocked", "unknown")),
                               s["metrics"]["total_observed_startup_ms"], delta=200.0)
        self.assertGreater(ta["etw_cswitch_events"], 40000)
        self.assertGreaterEqual(ta["wake_dependency_count"], 1)
        td = json.loads((self.run_dir / "analysis_bundle" / "thread_dependencies.json").read_text(encoding="utf-8"))
        self.assertTrue(td["wake_dependencies"])
        self.assertGreaterEqual(td["wake_dependencies"][0]["count"], 1000)
        self.assertEqual(td["wake_dependencies"][0]["waker_tid"], WORKER_TID)
        self.assertEqual(td["wake_dependencies"][0]["waiter_tid"], MAIN_TID)
        fs = s["file_io_summary"]
        self.assertEqual(fs["file_creates"], 30000 // 40)
        self.assertEqual(fs["read_ops"], 2 * (30000 // 40))
        self.assertGreaterEqual(fs["small_read_ops"], 30000 // 80)
        self.assertEqual(fs["hard_faults_count"], 30000 // 100)
        self.assertEqual(s["etw_event_loss"]["events_lost"], 0)
        # No profiler/ETL self-noise should ever appear in disk operations.
        for op in (s.get("top_blockers") or []):
            self.assertNotIn(".etl", str(op.get("label", "")).lower())

    def test_latest_run_selection_and_partial_intermediate_reports(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            r1 = build_fixture_run(root / "r1-old")
            os.utime(r1 / "manifest.json", (time.time() - 100, time.time() - 100))
            r2 = build_fixture_run(root / "r2-new")
            os.utime(r2 / "manifest.json", (time.time(), time.time()))
            latest = find_latest_run(root)
            self.assertEqual(latest, r2)
            # Native hotspots are written atomically as soon as stack aggregation
            # completes (before later stages could fail).
            analyze_run(r1, quiet=True)
            hot = json.loads((r1 / "native_hotspots.json").read_text(encoding="utf-8"))
            self.assertIn("functions", hot)
            self.assertFalse((r1 / "native_hotspots.json.tmp").exists())


if __name__ == "__main__":
    unittest.main()

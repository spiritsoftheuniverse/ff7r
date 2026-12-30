"""Regression tests for thread-lifetime accounting, stack coverage and wait rankings."""
import sys
import unittest
from array import array
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from tools.startup.etw_stream import EtwDataset, build_thread_lifetimes
from tools.startup.etw_analysis import analyze_threads, analyze_samples, ModuleRegistry


PID = 5620
MAIN_TID = 32988
TID_32972 = 32972
BASE_NS = 1_700_000_000_000_000_000
SEC = 1_000_000_000


def ns(sec: float) -> int:
    return BASE_NS + int(sec * SEC)


def make_dataset():
    ds = EtwDataset()
    ds.target_pid = PID
    ds.reason_names = ["Unknown", "Executive", "UserRequest"]
    return ds


def add_cswitch(ds, t, old_tid, old_pid, new_tid, new_pid, state=3, reason=0,
                stack=(), cpu=0):
    off = len(ds.cs_pool)
    ds.cs_pool.extend(stack)
    ds.cs_t.append(ns(t))
    ds.cs_cpu.append(cpu)
    ds.cs_old_tid.append(old_tid)
    ds.cs_old_pid.append(old_pid)
    ds.cs_new_tid.append(new_tid)
    ds.cs_new_pid.append(new_pid)
    ds.cs_state.append(state)
    ds.cs_reason.append(reason)
    ds.cs_off.append(off)
    ds.cs_len.append(len(stack))


def add_thread(ds, t, tid, op):
    ds.threads.append({"t_ns": ns(t), "pid": PID, "tid": tid, "op": op, "name": None,
                       "win32_start": None})


def analyse(ds, end_sec=60.0, main=MAIN_TID):
    ds.cs_sorted = True
    ds.rd_sorted = True
    ds.thread_lifetimes = build_thread_lifetimes(ds.threads, PID)
    # Reason indexes in this synthetic dataset: 0 Unknown, 1 Executive, 2 UserRequest
    return analyze_threads(
        ds, PID, main,
        phases=[("S00->S13", ns(0.0), ns(23.0)), ("S13->S10", ns(23.0), ns(51.0)),
                ("S10->end", ns(51.0), ns(end_sec))],
        start_ns=ns(0.0), end_ns=ns(end_sec), registry=None)


class ThreadLifetimeTests(unittest.TestCase):
    def test_tid_32972_lifetime_is_not_extended_to_capture_end(self):
        """Reproduces the old 52.75 s running interval for a ~1.68 s thread."""
        ds = make_dataset()
        add_thread(ds, 0.1, MAIN_TID, "start")
        add_thread(ds, 0.6136285, TID_32972, "start")
        add_thread(ds, 2.289666, TID_32972, "stop")
        # Main runs from 0.2 s onward; worker 32972 starts running once and is
        # never switched out again before its ThreadStop (the exact shape that
        # previously leaked running time to the capture endpoint).
        add_cswitch(ds, 0.2, 0, 0, MAIN_TID, PID, state=2, cpu=0)
        add_cswitch(ds, 0.613, 0, 0, TID_32972, PID, state=2, cpu=1)
        add_cswitch(ds, 2.30, TID_32972, PID, MAIN_TID, PID, state=3, cpu=0)
        res = analyse(ds, end_sec=60.0)
        by_tid = {}
        for t in res["threads"]:
            by_tid.setdefault(t["tid"], []).append(t)
        self.assertIn(TID_32972, by_tid)
        entry = by_tid[TID_32972][0]
        self.assertTrue(entry["terminated"])
        # Actual lifetime 0.6136 -> 2.2897 s; running must be capped there.
        self.assertAlmostEqual(entry["lifetime_end_ms_from_s00"], 2289.666, delta=1.0)
        self.assertLess(entry["running_ms"], 2000.0)
        self.assertGreater(entry["running_ms"], 1500.0)
        # The old defect reported ~52.75 s (52746 ms) for the same data.
        self.assertNotAlmostEqual(entry["running_ms"], 52746.0, delta=5000.0)
        self.assertNotIn(TID_32972, res["tid_reuse_detected"])

    def test_tid_reuse_is_lifetime_aware(self):
        ds = make_dataset()
        add_thread(ds, 0.1, MAIN_TID, "start")
        add_thread(ds, 1.0, 5002, "start")
        add_thread(ds, 2.0, 5002, "stop")
        add_thread(ds, 10.0, 5002, "start")
        add_thread(ds, 11.0, 5002, "stop")
        add_cswitch(ds, 0.2, 0, 0, MAIN_TID, PID, state=2)
        add_cswitch(ds, 1.1, 0, 0, 5002, PID, state=2, cpu=1)
        add_cswitch(ds, 10.1, 0, 0, 5002, PID, state=2, cpu=1)
        res = analyse(ds, end_sec=60.0)
        entries = [t for t in res["threads"] if t["tid"] == 5002]
        self.assertEqual(len(entries), 2)
        self.assertIn(5002, res["tid_reuse_detected"])
        for e in entries:
            self.assertTrue(e["terminated"])
            self.assertLess(e["running_ms"], 1900.0)
            self.assertGreater(e["running_ms"], 1.0)
            self.assertLessEqual(e["lifetime_end_ms_from_s00"], 11000.0)
        # No lifetime extends past the last ThreadStop to the 60 s endpoint.
        self.assertTrue(all(e["lifetime_end_ms_from_s00"] <= 11000.001 for e in entries))

    def test_wait_intervals_capped_at_thread_stop(self):
        ds = make_dataset()
        add_thread(ds, 0.1, MAIN_TID, "start")
        add_thread(ds, 1.0, 6000, "start")
        add_thread(ds, 2.0, 6000, "stop")
        add_cswitch(ds, 0.2, 0, 0, MAIN_TID, PID, state=2, reason=0)
        # Thread 6000 switches out blocked at 1.5 s with no further event; stop at 2.0 s.
        add_cswitch(ds, 1.5, 6000, PID, MAIN_TID, PID, state=1, reason=1,
                    stack=[0x1111], cpu=0)
        res = analyse(ds, end_sec=60.0)
        waits = [w for w in res["waits"] if w["tid"] == 6000]
        self.assertTrue(waits)
        # Wait must end at the 2.0 s ThreadStop, not at the 60 s endpoint.
        self.assertAlmostEqual(max(w["duration_ms"] for w in waits), 500.0, delta=1.0)

    def test_capture_reconciliation_matches_direct_waits(self):
        ds = make_dataset()
        add_thread(ds, 0.1, MAIN_TID, "start")
        add_cswitch(ds, 0.2, 0, 0, MAIN_TID, PID, state=2, reason=0)
        add_cswitch(ds, 1.0, MAIN_TID, PID, 999, 777, state=1, reason=2, stack=[], cpu=7)
        # ReadyThread (wake_tid) comes from an external thread on cpu 7 at 3.0 s
        ds.rd_t.append(ns(3.0)); ds.rd_cpu.append(7); ds.rd_tid.append(MAIN_TID); ds.rd_pid.append(PID)
        add_cswitch(ds, 3.1, 999, 777, MAIN_TID, PID, state=2, reason=0, cpu=7)
        res = analyse(ds, end_sec=10.0)
        rec = res["wait_phase_reconciliation"]
        self.assertAlmostEqual(rec["delta_ms"], 0.0, delta=1.0)
        self.assertTrue(res["main_thread_waits"])
        self.assertTrue(res["main_thread_wait_reason_ranking"])
        self.assertAlmostEqual(max(w["duration_ms"] for w in res["main_thread_waits"]), 2000.0, delta=1.0)


class StackCoverageTests(unittest.TestCase):
    def test_ip_only_samples_are_not_counted_as_captured_stack_coverage(self):
        ds = make_dataset()
        ds.sample_t.append(ns(1.0))
        ds.sample_tid.append(MAIN_TID)
        ds.sample_weight.append(1.0)
        ds.sample_ip.append(0x140001000)
        ds.sample_off.append(0)
        ds.sample_len.append(1)
        ds.sample_pool.append(0x140001000)
        # Second sample has an IP but no captured stack (fallback record).
        ds.sample_t.append(ns(1.1))
        ds.sample_tid.append(MAIN_TID)
        ds.sample_weight.append(1.0)
        ds.sample_ip.append(0x140001010)
        ds.sample_off.append(1)
        ds.sample_len.append(0)
        ds.sample_sorted = True
        reg = ModuleRegistry([], PID, None, False)
        res = analyze_samples(ds, reg, PID, MAIN_TID,
                              phases=[("all", ns(0.0), ns(10.0))],
                              sample_interval_ms=1.0, process_cpu_ms=2.0)
        self.assertEqual(res["sample_count"], 2)
        self.assertEqual(res["samples_with_stack"], 1)
        self.assertEqual(res["ip_only_fallback_samples"], 1)
        self.assertEqual(res["stack_coverage_fraction"], 0.5)
        self.assertEqual(res["ip_only_fallback_fraction"], 0.5)


if __name__ == "__main__":
    unittest.main()

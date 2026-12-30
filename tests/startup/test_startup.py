import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from fixture_run import build_fixture_run, make_fake_pe, utc_ns_at, IMAGE_BASE, PID, MAIN_TID, WORKER_TID
from tools.startup import schema
from tools.startup.pe import PEFile
from tools.startup.window_observer import _luma_stats, GRID_W, GRID_H
from tools.startup.analyze_startup import analyze_run, parse_ue4ss_log_text, identify_mod_markers
from tools.startup.etw_analysis import ModuleRegistry, analyze_threads, analyze_files
from tools.startup.compare_startup import compare, load_runs


class PeAndClockTests(unittest.TestCase):
    def test_fake_pe_function_bounds(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "fixture.exe"
            make_fake_pe(p)
            pe = PEFile(p)
            self.assertEqual(pe.functions, [(0x1000, 0x1100), (0x1100, 0x1200), (0x1200, 0x1300)])
            self.assertEqual(pe.function_of(0x1010), (0x1000, 0x1100))
            self.assertEqual(pe.function_of(0x1150), (0x1100, 0x1200))
            self.assertIsNone(pe.function_of(0x1301))
            self.assertEqual(pe.size, 0x4000)

    def test_qpc_utc_affine(self):
        clk = schema.QpcToUtc()
        q = schema.qpc_now()
        u = clk.to_utc_ns(q)
        q2 = clk.from_utc_ns(u)
        # round trip within 1 microsecond
        self.assertLess(abs(q2 - q), 10)

    def test_luma_stats_black_and_white(self):
        black = bytes([0, 0, 0, 255] * (GRID_W * GRID_H))
        white = bytes([255, 255, 255, 255] * (GRID_W * GRID_H))
        _, mean, near, diff = _luma_stats(black, None)
        self.assertAlmostEqual(mean, 0.0, places=6)
        self.assertAlmostEqual(near, 100.0, places=3)
        _, mean2, near2, diff2 = _luma_stats(white, black)
        self.assertAlmostEqual(mean2, 255.0, places=2)
        self.assertAlmostEqual(near2, 0.0, places=3)
        self.assertAlmostEqual(diff2, 255.0, places=2)


class FixtureAnalysisTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.run_dir = Path(cls.tmp.name) / "fixture-full"
        build_fixture_run(cls.run_dir)
        cls.summary = analyze_run(cls.run_dir, quiet=True)
        cls.ms = cls.summary["milestones"]
        cls.hot = json.loads((cls.run_dir / "native_hotspots.json").read_text(encoding="utf-8"))
        cls.waits = json.loads((cls.run_dir / "thread_waits.json").read_text(encoding="utf-8"))
        cls.files = json.loads((cls.run_dir / "file_activity.json").read_text(encoding="utf-8"))
        cls.assets = json.loads((cls.run_dir / "asset_activity.json").read_text(encoding="utf-8"))
        cls.mods = json.loads((cls.run_dir / "mod_startup.json").read_text(encoding="utf-8"))
        cls.frames = json.loads((cls.run_dir / "frame_timeline.json").read_text(encoding="utf-8"))
        cls.cp = json.loads((cls.run_dir / "critical_path.json").read_text(encoding="utf-8"))

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_all_required_outputs_exist(self):
        expected = ["manifest.json", "milestones.jsonl", "native_hotspots.json", "thread_waits.json",
                    "file_activity.json", "asset_activity.json", "mod_startup.json", "frame_timeline.json",
                    "critical_path.json", "summary.json", "STARTUP_REPORT.md"]
        for name in expected:
            self.assertTrue((self.run_dir / name).exists(), name)
        bundle = self.run_dir / "analysis_bundle"
        for name in ["summary.json", "startup_timeline.json", "hotspot_functions.json", "hotspot_stacks.json",
                     "blocking_functions.json", "thread_dependencies.json", "repeated_io.json",
                     "resident_data_candidates.json", "milestone_evidence.json",
                     "reverse_engineering_targets.json", "STARTUP_REPORT.md"]:
            self.assertTrue((bundle / name).exists(), name)

    def test_milestone_semantics(self):
        ms = self.ms
        # S00 is process creation, not launcher invocation (-3.0s)
        self.assertEqual(ms["S00"]["status"], "resolved")
        self.assertAlmostEqual(ms["S00"]["t_ms_from_s00"], 0.0, delta=0.01)
        # Launch invocation / probe load are separate observations, not milestones
        self.assertNotAlmostEqual(ms["S04"]["t_ms_from_s00"], 900.0, delta=50.0)
        self.assertNotAlmostEqual(ms["S05"]["t_ms_from_s00"], 920.0, delta=50.0)
        self.assertAlmostEqual(ms["S04"]["t_ms_from_s00"], 800.0, delta=2.0)
        self.assertAlmostEqual(ms["S05"]["t_ms_from_s00"], 2500.0, delta=2.0)
        # Unresolved milestones do not get invented timestamps
        for mid in ("S01", "S02", "S03"):
            self.assertEqual(ms[mid]["status"], "unresolved", mid)
            self.assertIsNone(ms[mid]["time_utc_ns"], mid)
        # Resolved milestone times
        self.assertAlmostEqual(ms["S06"]["t_ms_from_s00"], 3000.0, delta=2.0)
        self.assertAlmostEqual(ms["S07"]["t_ms_from_s00"], 3500.0, delta=2.0)
        self.assertAlmostEqual(ms["S08"]["t_ms_from_s00"], 4000.0, delta=2.0)
        self.assertEqual(ms["S09"]["confidence"], "measured")
        self.assertAlmostEqual(ms["S09"]["t_ms_from_s00"], 1800.0, delta=2.0)
        self.assertEqual(ms["S10"]["status"], "resolved")
        self.assertAlmostEqual(ms["S10"]["t_ms_from_s00"], 15000.0, delta=300.0)
        self.assertAlmostEqual(ms["S11"]["t_ms_from_s00"], 20000.0, delta=2.0)
        self.assertAlmostEqual(ms["S12"]["t_ms_from_s00"], 35000.0, delta=2.0)
        self.assertAlmostEqual(ms["S13"]["t_ms_from_s00"], 40000.0, delta=2.0)
        self.assertEqual(ms["S14"]["status"], "resolved")
        self.assertEqual(ms["S14"]["confidence"], "inferred")
        self.assertGreater(ms["S14"]["t_ms_from_s00"], 43000.0)
        # No user marker in this fixture -> input acceptance unresolved
        self.assertEqual(ms["S15"]["status"], "unresolved")

    def test_black_screen_measurement(self):
        bs = self.summary["metrics"]["black_screen"]
        # window found at 1.2s, first sustained nonblack at ~15.0s
        self.assertAlmostEqual(bs["observed_black_ms"], 13800.0, delta=300.0)
        self.assertEqual(bs["confidence"], "measured")
        self.assertEqual(self.frames["frames_failed"], 0)
        self.assertIsNotNone(self.frames["first_sustained_nonblack_frame_ms"])

    def test_launcher_and_probe_observations_preserved(self):
        lines = [json.loads(l) for l in (self.run_dir / "milestones.jsonl").read_text(encoding="utf-8").splitlines()]
        obs_names = {o.get("name") for o in lines if o.get("record_type") == "observation"}
        self.assertIn("launcher_invoked", obs_names)
        self.assertIn("probe_loaded", obs_names)
        self.assertIn("game_thread_dispatch", obs_names)

    def test_native_hotspot_function_grouping(self):
        funcs = {f["label"]: f for f in self.hot["functions"]}
        self.assertIn("fixture_exe.exe!sub_1000", funcs)
        self.assertIn("fixture_exe.exe!sub_1100", funcs)
        self.assertIn("fixture_exe.exe!sub_1200", funcs)
        f1000 = funcs["fixture_exe.exe!sub_1000"]
        self.assertEqual(f1000["function_rva_hex"], "0x1000")
        self.assertEqual(f1000["function_range"], [0x1000, 0x1100])
        self.assertGreaterEqual(f1000["exclusive_samples"], 10)
        self.assertGreater(f1000["inclusive_samples"], f1000["exclusive_samples"] - 0.01)
        self.assertTrue(f1000["representative_stacks"])
        # caller/callee recorded for sub_1100 (called by sub_1000 samples)
        f1100 = funcs["fixture_exe.exe!sub_1100"]
        self.assertTrue(f1100["common_callers"])
        self.assertGreater(self.hot["stack_coverage"]["stack_coverage_fraction"], 0.9)
        self.assertGreater(self.hot["stack_coverage"]["frame_resolution_fraction"], 0.5)
        # unresolved non-image address retained
        self.assertGreaterEqual(self.hot["stack_coverage"]["frames_total"], 1)

    def test_thread_accounting_and_waits(self):
        th = self.waits
        self.assertTrue(th["available"])
        self.assertEqual(th["main_thread_candidate"], MAIN_TID)
        totals = th["main_thread_totals_ms"]
        # two main-thread blocks: 2.0s and 6.0s
        self.assertAlmostEqual(totals.get("blocked", 0), 8000.0, delta=50.0)
        self.assertAlmostEqual(totals.get("ready", 0), 400.0, delta=50.0)
        self.assertGreater(totals.get("running", 0), 10000.0)
        self.assertTrue(th["blocking_functions"])
        bsum = sum(b["blocked_ms"] for b in th["blocking_functions"])
        # main thread blocked 2000 + 6000 ms; worker thread had a 1000 ms unpaired blocked switch-out
        self.assertAlmostEqual(bsum, 9000.0, delta=50.0)
        # worker thread's unpaired blocked switch-out is explicitly flagged
        flagged = [w for w in th["top_waits"] if w.get("ready_event_unobserved")]
        self.assertTrue(flagged)
        self.assertEqual(flagged[0]["tid"], WORKER_TID)
        deps = json.loads((self.run_dir / "analysis_bundle" / "thread_dependencies.json").read_text(encoding="utf-8"))
        self.assertTrue(deps["wake_dependencies"])
        pairs = {(d["waker_tid"], d["waiter_tid"]) for d in deps["wake_dependencies"]}
        self.assertIn((WORKER_TID, MAIN_TID), pairs)
        # phase accounting exists
        self.assertTrue(th["phase_accounting_main_thread"])

    def test_file_and_asset_activity(self):
        fa = self.files
        self.assertTrue(fa["available"])
        self.assertIn("iostore_ucas", fa["classes"])
        self.assertIn("iostore_utoc", fa["classes"])
        self.assertIn("configuration", fa["classes"])
        uc = fa["classes"]["iostore_ucas"]
        self.assertEqual(uc["read_ops"], 6)  # 4 sequential + 2 repeated
        self.assertGreaterEqual(uc["read_bytes"], 6 * 1048576)
        self.assertTrue(fa["repeated_ranges_top"])
        self.assertEqual(fa["repeated_ranges_top"][0]["count"], 3)
        self.assertGreaterEqual(fa["summary"]["small_read_ops"], 20)
        self.assertEqual(fa["hard_faults"]["count"], 1)
        self.assertTrue(fa["slow_disk_operations"])
        self.assertIn("iostore_ucas", self.assets["classes"])
        self.assertTrue(self.assets["large_reads_before_menu"])

    def test_ue4ss_and_mod_attribution(self):
        m = self.mods
        self.assertTrue(m["ue4ss"]["log_available"])
        # first UE4SS log line (0.8s) -> first Lua mod start (1.6s)
        self.assertAlmostEqual(m["ue4ss"]["signature_and_setup_window_ms"], 800.0, delta=5.0)
        per = {x["mod"]: x for x in m["per_mod"]}
        self.assertIn("ModA", per)
        self.assertIn("ModB", per)
        self.assertIn("FastCombatSwitching", per)
        self.assertAlmostEqual(per["ModA"]["log_gap_ms_upper_bound"], 200.0, delta=5.0)
        self.assertAlmostEqual(per["ModB"]["log_gap_ms_upper_bound"], 200.0, delta=5.0)
        self.assertIn("RebirthStartupProbe", per)
        # FastCombatSwitching native DLL load observed by ETW
        names = [d["name"] for d in m["ue4ss"]["ue4ss_and_mod_dll_image_loads"]]
        self.assertIn("FastCombatSwitching.dll", names)
        self.assertIn("ue4ss.dll", names)
        self.assertAlmostEqual(m["ue4ss"]["ue4ss_first_log_to_game_thread_dispatch_ms"], 1700.0, delta=5.0)

    def test_etw_loss_and_candidates(self):
        s = self.summary
        self.assertEqual(s["etw_event_loss"]["events_lost"], 3)
        self.assertTrue(s["ranked_candidates"])
        cats = {c["category"] for c in s["ranked_candidates"]}
        self.assertIn("thread_blocking", cats)
        self.assertIn("native_cpu", cats)
        self.assertIn("ue4ss_overhead", cats)
        # double counting safeguard metadata present
        self.assertIn("overlap_group", s["ranked_candidates"][0])
        self.assertIn("estimated_total_candidate_savings_note", s)
        # RE bundle has function RVAs, callers, callees, stacks
        re = json.loads((self.run_dir / "analysis_bundle" / "reverse_engineering_targets.json").read_text(encoding="utf-8"))
        targets = {t["label"]: t for t in re["targets"]}
        self.assertIn("fixture_exe.exe!sub_1000", targets)
        t = targets["fixture_exe.exe!sub_1000"]
        self.assertEqual(t["function_rva"], 0x1000)
        self.assertEqual(t["function_range"], [0x1000, 0x1100])
        self.assertTrue(t["representative_stacks"])
        self.assertIsNotNone(t["blocking"])

    def test_critical_path_and_report(self):
        cp = self.cp
        self.assertIn("S00", cp["observed_milestone_chain"])
        self.assertIn("S14", cp["observed_milestone_chain"])
        report = (self.run_dir / "STARTUP_REPORT.md").read_text(encoding="utf-8")
        for phrase in ["What is Rebirth doing during the black screen?", "How much overhead comes from UE4SS",
                       "Candidates for deferral", "fixture_exe.exe!sub_1000", "Evidence quality"]:
            self.assertIn(phrase, report)


class ScenarioVariantTests(unittest.TestCase):
    def test_no_etw_degraded_capture(self):
        with tempfile.TemporaryDirectory() as d:
            rd = build_fixture_run(Path(d) / "no-etw", include_etw=False)
            s = analyze_run(rd, quiet=True)
            self.assertEqual(s["milestones"]["S00"]["confidence"], "inferred")
            self.assertEqual(s["milestones"]["S09"]["status"], "unresolved")
            self.assertEqual(s["milestones"]["S10"]["status"], "resolved")
            self.assertEqual(s["milestones"]["S14"]["status"], "resolved")
            self.assertFalse(s["thread_accounting"]["available"])
            self.assertFalse(s["file_io_summary"])
            hot = json.loads((rd / "native_hotspots.json").read_text(encoding="utf-8"))
            self.assertEqual(hot["source"], "unavailable")
            self.assertIn("reason", hot)
            self.assertTrue(any("ETW events unavailable" in g for g in s["evidence_gaps"]))
            # blockers fall back to UE4SS window but labeled inferred
            kinds = {b["kind"] for b in s["top_blockers"]}
            self.assertIn("ue4ss_log_window", kinds)

    def test_user_observed_menu_marker(self):
        with tempfile.TemporaryDirectory() as d:
            rd = build_fixture_run(Path(d) / "user", include_etw=False, user_observed=True)
            s = analyze_run(rd, quiet=True)
            self.assertEqual(s["milestones"]["S15"]["status"], "resolved")
            self.assertEqual(s["milestones"]["S15"]["confidence"], "user_observed")
            self.assertAlmostEqual(s["milestones"]["S15"]["t_ms_from_s00"], 45000.0, delta=2.0)
            self.assertEqual(s["metrics"]["menu_readiness"]["kind"], "user_observed_menu_readiness")
            self.assertEqual(s["metrics"]["menu_readiness"]["confidence"], "user_observed")

    def test_probe_absent_milestones_unresolved(self):
        with tempfile.TemporaryDirectory() as d:
            rd = build_fixture_run(Path(d) / "no-probe", include_probe=False)
            s = analyze_run(rd, quiet=True)
            for mid in ("S05", "S06", "S07", "S11", "S12", "S13"):
                self.assertEqual(s["milestones"][mid]["status"], "unresolved", mid)
            # S08 can be inferred from first container IO when probe absent
            # (acceptable either way; if resolved it must be inferred from ETW file IO)
            if s["milestones"]["S08"]["status"] == "resolved":
                self.assertEqual(s["milestones"]["S08"]["source"], "etw_file_io")
                self.assertEqual(s["milestones"]["S08"]["confidence"], "inferred")
            self.assertEqual(s["milestones"]["S14"]["status"], "resolved")
            self.assertEqual(s["milestones"]["S15"]["status"], "unresolved")

    def test_window_absent_unresolved(self):
        with tempfile.TemporaryDirectory() as d:
            rd = build_fixture_run(Path(d) / "no-window", include_window=False)
            s = analyze_run(rd, quiet=True)
            for mid in ("S10", "S14"):
                self.assertEqual(s["milestones"][mid]["status"], "unresolved")
            self.assertIsNone(s["metrics"]["black_screen"]["observed_black_ms"])


class CompareTests(unittest.TestCase):
    def test_compare_groups_and_insufficient_flag(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            a = [build_fixture_run(root / f"groupA-{i}") for i in range(3)]
            for i, rd in enumerate(a):
                analyze_run(rd, quiet=True)
            b = build_fixture_run(root / "groupB-0", include_etw=False, include_probe=False)
            analyze_run(b, quiet=True)
            runs = load_runs([str(root)])
            self.assertEqual(len(runs), 4)
            rep = compare(runs, min_runs=3)
            self.assertEqual(rep["run_count"], 4)
            self.assertEqual(len(rep["groups"]), 2)
            for g, gr in rep["groups"].items():
                if "probe=external_plus_ue4ss" in g:
                    self.assertTrue(gr["sufficient_for_conclusion"])
                    self.assertEqual(gr["run_count"], 3)
                    self.assertIsNotNone(gr["total_observed_startup_ms"])
                    self.assertEqual(gr["total_observed_startup_ms"]["spread"], 0)
                    self.assertTrue(gr["top_hotspots_by_frequency"])
                else:
                    self.assertFalse(gr["sufficient_for_conclusion"])
                    self.assertIn("at least 3", gr["warning"])
            self.assertTrue(rep["comparisons"])
            for c in rep["comparisons"]:
                self.assertFalse(c["comparable"])

    def test_log_marker_parser(self):
        tz = __import__("datetime").datetime.now().astimezone().tzinfo
        class D: pass
        from datetime import datetime, timezone
        lines = ["[2026-01-01 10:00:00.0000000] Console created",
                 "[2026-01-01 10:00:01.5000000] Starting Lua mod 'X'",
                 "[2026-01-01 10:00:01.7500000] Starting Lua mod 'Y'",
                 "[2026-01-01 10:00:02.0000000] Mod 'Z' has enabled.txt, starting mod."]
        parsed = parse_ue4ss_log_text("\n".join(lines), tz)
        self.assertEqual(parsed["line_count"], 4)
        mk = identify_mod_markers(parsed["events"])
        self.assertEqual([m["mod"] for m in mk["markers"]["mod_starts"]], ["X", "Y", "Z"])
        self.assertEqual(mk["per_mod_from_log"]["X"]["next_mod_start_ms"], 250.0)


if __name__ == "__main__":
    unittest.main()

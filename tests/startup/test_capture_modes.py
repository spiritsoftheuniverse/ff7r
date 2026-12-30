"""Tests for diagnostic capture component isolation and identity validation."""
import sys
import tempfile
import json
import unittest
from argparse import Namespace
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from tools.startup.run_capture import (resolve_capture_components, build_parser, collect_identity_checks,
                                       augment_identity_with_etw, classify_launch_relationship,
                                       validate_launch_relationship, AmbiguousTargetError)
from tools.startup import schema


def args_for(**kw):
    base = dict(
        no_etw=False, no_window_observe=False, window_auto_stop=False,
        probe_configuration="auto", capture_mode="full", manual_launch=False,
        process_interval_ms=100, thread_interval_ms=250, window_interval_ms=250,
    )
    base.update(kw)
    return Namespace(**base)


class CaptureModeTests(unittest.TestCase):
    def test_full_mode_enables_all_components(self):
        c = resolve_capture_components(args_for())
        self.assertEqual(c["mode"], "full")
        self.assertTrue(c["etw"] and c["process_sampler"] and c["window_observer"] and c["probe"])

    def test_etw_only_disables_all_observers_and_requires_manual_marker(self):
        c = resolve_capture_components(args_for(capture_mode="etw_only"))
        self.assertTrue(c["etw"])
        self.assertFalse(c["process_sampler"])
        self.assertFalse(c["window_observer"])
        self.assertFalse(c["probe"])
        self.assertTrue(c["manual_readiness_required"])

    def test_etw_process_sampler_component_only(self):
        c = resolve_capture_components(args_for(capture_mode="etw_process_sampler"))
        self.assertTrue(c["process_sampler"])
        self.assertFalse(c["window_observer"])
        self.assertFalse(c["probe"])
        self.assertTrue(c["manual_readiness_required"])

    def test_etw_window_observer_component_only(self):
        c = resolve_capture_components(args_for(capture_mode="etw_window_observer"))
        self.assertFalse(c["process_sampler"])
        self.assertTrue(c["window_observer"])
        self.assertFalse(c["probe"])
        self.assertTrue(c["manual_readiness_required"])
        c2 = resolve_capture_components(args_for(capture_mode="etw_window_observer", window_auto_stop=True))
        self.assertFalse(c2["manual_readiness_required"])
        self.assertTrue(c2["window_auto_stop"])

    def test_etw_probe_component_only(self):
        c = resolve_capture_components(args_for(capture_mode="etw_probe"))
        self.assertFalse(c["process_sampler"])
        self.assertFalse(c["window_observer"])
        self.assertTrue(c["probe"])
        self.assertFalse(c["manual_readiness_required"])

    def test_non_full_modes_reject_no_etw(self):
        with self.assertRaises(ValueError):
            resolve_capture_components(args_for(capture_mode="etw_only", no_etw=True))

    def test_parser_accepts_capture_mode(self):
        p = build_parser()
        ns = p.parse_args(["--capture-mode", "etw_only"])
        self.assertEqual(ns.capture_mode, "etw_only")


class ManualLaunchModeTests(unittest.TestCase):
    def test_parser_defaults_to_steam_launch_and_accepts_manual(self):
        p = build_parser()
        ns = p.parse_args([])
        self.assertEqual(ns.launch_mode, "steam")
        self.assertFalse(ns.manual_launch)
        ns2 = p.parse_args(["--capture-mode", "etw_only", "--manual-launch"])
        self.assertEqual(ns2.capture_mode, "etw_only")
        self.assertTrue(ns2.manual_launch)

    def test_manual_launch_forces_manual_readiness_even_with_window_auto_stop(self):
        c = resolve_capture_components(args_for(capture_mode="etw_window_observer",
                                                manual_launch=True, window_auto_stop=True))
        self.assertTrue(c["manual_readiness_required"])
        self.assertFalse(c["window_auto_stop"])
        self.assertTrue(c["manual_launch"])

    def test_manual_launch_etw_only_components(self):
        c = resolve_capture_components(args_for(capture_mode="etw_only", manual_launch=True))
        self.assertTrue(c["etw"])
        self.assertFalse(c["process_sampler"])
        self.assertFalse(c["window_observer"])
        self.assertFalse(c["probe"])
        self.assertTrue(c["manual_readiness_required"])
        self.assertTrue(c["manual_launch"])

    def test_manual_launch_etw_probe_still_requires_user_marker(self):
        c = resolve_capture_components(args_for(capture_mode="etw_probe", manual_launch=True))
        self.assertTrue(c["probe"])
        self.assertTrue(c["manual_readiness_required"])


class LaunchRelationshipTests(unittest.TestCase):
    EXE = r"C:\Steam\steamapps\common\FF7R\ff7rebirth_.exe"

    def snapshot(self, include_duplicate=False, include_steam=True):
        rows = [
            {"pid": 400, "ppid": 300, "name": "ff7rebirth_.exe", "image_path": self.EXE},
            {"pid": 300, "ppid": 200 if include_steam else 0, "name": "ff7rebirth.exe",
             "image_path": r"C:\Steam\steamapps\common\FF7R\ff7rebirth.exe"},
        ]
        if include_steam:
            rows.append({"pid": 200, "ppid": 0, "name": "steam.exe",
                         "image_path": r"C:\Program Files\Steam\steam.exe"})
        if include_duplicate:
            rows.append({"pid": 401, "ppid": 777, "name": "ff7rebirth_.exe", "image_path": self.EXE})
        return rows

    def test_steam_launcher_and_gameplay_child_are_legitimate(self):
        rel = classify_launch_relationship(400, self.EXE, "manual_launch", self.snapshot())
        self.assertTrue(rel["gameplay_image_path_matches_expected"])
        self.assertTrue(rel["steam_lineage_verified"])
        self.assertTrue(rel["launcher_relationship_resolved"])
        self.assertEqual(rel["launcher_process"]["pid"], 300)
        self.assertEqual([a["pid"] for a in rel["steam_ancestors"]], [200])
        self.assertFalse(rel["duplicate_gameplay_instance_detected"])
        validate_launch_relationship(rel, "manual_launch")

    def test_duplicate_gameplay_instance_refused_while_launcher_is_not_duplicate(self):
        rel_ok = classify_launch_relationship(400, self.EXE, "manual_launch", self.snapshot())
        self.assertEqual(rel_ok["duplicate_gameplay_instances"], [])
        rel_bad = classify_launch_relationship(400, self.EXE, "manual_launch",
                                               self.snapshot(include_duplicate=True))
        self.assertTrue(rel_bad["duplicate_gameplay_instance_detected"])
        self.assertEqual([d["pid"] for d in rel_bad["duplicate_gameplay_instances"]], [401])
        with self.assertRaises(AmbiguousTargetError):
            validate_launch_relationship(rel_bad, "manual_launch")

    def test_manual_launch_requires_steam_lineage(self):
        rel = classify_launch_relationship(400, self.EXE, "manual_launch",
                                           self.snapshot(include_steam=False))
        self.assertFalse(rel["steam_lineage_verified"])
        with self.assertRaises(AmbiguousTargetError):
            validate_launch_relationship(rel, "manual_launch")

    def test_wrong_gameplay_image_path_refused(self):
        rel = classify_launch_relationship(400, r"C:\Other\ff7rebirth_.exe", "manual_launch", self.snapshot())
        self.assertFalse(rel["gameplay_image_path_matches_expected"])
        with self.assertRaises(AmbiguousTargetError):
            validate_launch_relationship(rel, "manual_launch")


class IdentityValidationTests(unittest.TestCase):
    def test_inconsistent_sampler_identity_flags_source(self):
        with tempfile.TemporaryDirectory() as d:
            rd = Path(d)
            manifest = {"process": {"pid": 100, "creation_time_utc_ns": 12345}}
            manifest["capture"] = {}
            (rd / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")

            class FakeSampler:
                pid = 999
                creation_utc_ns = 12345
                samples = 1

            comp = {"mode": "etw_process_sampler"}
            ident = collect_identity_checks(rd, manifest, comp, FakeSampler(), None, False)
            self.assertFalse(ident["consistent"])
            self.assertIn("process_sampler", ident["inconsistent_sources"])

    def test_etw_other_instance_is_ambiguous(self):
        with tempfile.TemporaryDirectory() as d:
            rd = Path(d)
            manifest = {
                "executable": {"path": r"C:\Game\ff7rebirth_.exe"},
                "process": {"pid": 100, "creation_time_utc_ns": 1000},
            }
            (rd / "etw_meta.json").write_text(json.dumps({"tool": "x", "target_pid": 100}), encoding="utf-8")
            (rd / "launcher_timestamps.jsonl").write_text(
                json.dumps({"name": "stop_triggered", "utc_ns": 5000}) + "\n", encoding="utf-8")
            events = [
                {"cls": "process", "pid": 100, "op": "start", "name": "ff7rebirth_.exe", "utc_ns": 1000},
                {"cls": "process", "pid": 200, "op": "stop", "name": "ff7rebirth_.exe", "utc_ns": 2000},
            ]
            with open(rd / "etw_events.jsonl", "w", encoding="utf-8") as f:
                for e in events:
                    f.write(json.dumps(e) + "\n")
            ident = {"active_sources": [], "inconsistent_sources": [], "consistent": True, "ambiguous": False}
            out = augment_identity_with_etw(ident, rd, manifest)
            self.assertTrue(out["ambiguous"])
            self.assertTrue(out["etw"]["other_rebirth_instances"])
            self.assertFalse(out["consistent"])


if __name__ == "__main__":
    unittest.main()

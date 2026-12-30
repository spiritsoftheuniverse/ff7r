"""Regression tests for ETW abort, probe isolation, stale-write audit and manual sequencing."""
import hashlib
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from tools.startup import run_capture as rc


class WprFailureAbortTests(unittest.TestCase):
    def test_wpr_profile_failure_prints_full_error_and_aborts(self):
        with tempfile.TemporaryDirectory() as d:
            run_dir = Path(d) / "run"
            run_dir.mkdir()
            manifest = {"capture": {"wpr": {}}}
            clock = mock.Mock()
            clock.to_utc_ns.return_value = 123
            full_err = ("\n\r\n\tThe profiles are already running.\r\r\n\r\n"
                        "\tProfile Id: \r\n\t\r\n\tError code: 0xc5583001\r\n")
            calls = []

            def fake_run_cmd(cmd, timeout=120):
                calls.append(cmd)
                if cmd[:2] == ["wpr", "-start"]:
                    return 1, "", full_err
                if cmd[:2] == ["wpr", "-profiledetails"]:
                    return 0, "profile valid", ""
                if cmd[:2] == ["logman", "query"]:
                    return 0, "Data Collector Set Type Status\n", ""
                return 0, "", ""

            messages = []
            with mock.patch.object(rc, "wpr_profile_valid", return_value=(True, "profile valid")), \
                 mock.patch.object(rc, "wpr_recording", return_value=(False, "WPR is not recording")), \
                 mock.patch.object(rc, "inspect_etw_sessions", return_value={
                     "query_returncode": 0, "session_count": 0,
                     "residual_rebirthstartup_sessions": [], "sessions": [], "query_error": None}), \
                 mock.patch.object(rc, "run_cmd", side_effect=fake_run_cmd), \
                 mock.patch.object(rc.fp, "is_admin", return_value=True):
                res = rc.start_wpr_for_capture(run_dir, "20261230-142523-9d1607", manifest, clock,
                                               ts=lambda *a, **k: None, say_fn=messages.append)
            self.assertTrue(res["abort"])
            self.assertFalse(res["started"])
            self.assertEqual(res["reason"], "wpr_start_failed")
            wpr = manifest["capture"]["wpr"]
            self.assertFalse(wpr["started"])
            self.assertIn("The profiles are already running.", wpr["start_error_full"])
            self.assertIn("0xc5583001", wpr["start_error_full"])
            printed = "\n".join(str(m) for m in messages)
            self.assertIn("The profiles are already running.", printed)
            self.assertIn("0xc5583001", printed)
            self.assertIn("WPR OUTPUT BEGIN", printed)
            self.assertIn("WPR OUTPUT END", printed)
            self.assertFalse(any("WPR collection started" in str(m) for m in messages))

    def test_wpr_profile_uses_unique_collector_names_per_run(self):
        with tempfile.TemporaryDirectory() as d:
            d1 = Path(d) / "r1"; d1.mkdir()
            d2 = Path(d) / "r2"; d2.mkdir()
            p1, n1 = rc.generate_runtime_wprp(d1, "20261230-142523-9d1607")
            p2, n2 = rc.generate_runtime_wprp(d2, "20261230-142600-abc123")
            self.assertNotEqual(n1, n2)
            t1 = p1.read_text(encoding="utf-8")
            t2 = p2.read_text(encoding="utf-8")
            self.assertIn(n1, t1)
            self.assertIn(n2, t2)
            self.assertIn("RebirthStartup Kernel Logger", t1)
            self.assertIn("RebirthStartup Event Collector", t1)
            self.assertNotEqual(t1, t2)

    def test_logman_session_parser_identifies_own_residual_sessions(self):
        text = (
            "Data Collector Set                      Type                          Status\n"
            "-------------------------------------------------------------------------------\n"
            "Eventlog-Security                       Trace                         Running \n"
            "Steam Event Tracing                     Trace                         Running \n"
            "RebirthStartup Event Collector abc      Trace                         Running \n"
        )
        sessions = rc.parse_logman_sessions(text)
        self.assertEqual([s["name"] for s in sessions],
                         ["Eventlog-Security", "Steam Event Tracing", "RebirthStartup Event Collector abc"])
        own = [s for s in sessions if s["name"].lower().startswith("rebirthstartup")]
        self.assertEqual(len(own), 1)
        self.assertEqual(own[0]["name"], "RebirthStartup Event Collector abc")


class ProbeIsolationTests(unittest.TestCase):
    def make_ue4ss(self, root: Path):
        mods = root / "Mods"
        probe = mods / "RebirthStartupProbe"
        (probe / "Scripts").mkdir(parents=True)
        (probe / "Native").mkdir()
        (probe / ".startup-probe-owner").write_text(rc.PROBE_OWNER_MARKER, encoding="utf-8")
        (probe / "enabled.txt").write_bytes(b"")
        (probe / "Scripts" / "local_config.lua").write_text(
            'return { capture_dir = "F:/old/captures/startup/20261230-012826-624692" }\n', encoding="utf-8")
        (probe / "Scripts" / "main.lua").write_text("-- probe\n", encoding="utf-8")
        mods_txt = ("CheatManagerEnablerMod : 1\nActorDumperMod : 0\n"
                    "RebirthStartupProbe : 1\nFastCombatSwitching : 1\n"
                    "Keybinds : 1\n")
        (mods / "mods.txt").write_text(mods_txt, encoding="utf-8")
        mods_json = [
            {"mod_name": "FastCombatSwitching", "mod_enabled": True},
            {"mod_name": "RebirthStartupProbe", "mod_enabled": True},
            {"mod_name": "ActorDumperMod", "mod_enabled": False},
        ]
        (mods / "mods.json").write_text(json.dumps(mods_json, indent=4) + "\n", encoding="utf-8")
        return mods, probe

    def hashes(self, mods: Path, probe: Path):
        files = [mods / "mods.txt", mods / "mods.json", probe / "enabled.txt",
                 probe / "Scripts" / "local_config.lua"]
        return {str(p): hashlib.sha256(p.read_bytes()).hexdigest() for p in files}

    def test_isolation_disables_all_mechanisms_and_restores_exactly(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d) / "ue4ss"
            run_dir = Path(d) / "run"
            run_dir.mkdir()
            mods, probe = self.make_ue4ss(root)
            before = self.hashes(mods, probe)
            iso = rc.isolate_owned_probe(root, run_dir)
            self.assertTrue(iso["active"])
            self.assertTrue(probe.is_dir())
            self.assertFalse((probe / "enabled.txt").exists())
            self.assertFalse((probe / "Scripts" / "local_config.lua").exists())
            mt = (mods / "mods.txt").read_text(encoding="utf-8")
            self.assertIn("RebirthStartupProbe : 0", mt)
            self.assertIn("FastCombatSwitching : 1", mt)
            self.assertIn("CheatManagerEnablerMod : 1", mt)
            mj = json.loads((mods / "mods.json").read_text(encoding="utf-8"))
            bym = {x["mod_name"]: x["mod_enabled"] for x in mj}
            self.assertFalse(bym["RebirthStartupProbe"])
            self.assertTrue(bym["FastCombatSwitching"])
            self.assertFalse(bym["ActorDumperMod"])
            self.assertTrue((run_dir / "probe_isolation_backup").is_dir())
            restored = rc.restore_probe_isolation(iso)
            self.assertTrue(restored["restored"], restored)
            self.assertFalse(iso["active"])
            self.assertEqual(self.hashes(mods, probe), before)
            self.assertTrue((probe / "enabled.txt").exists())
            self.assertTrue((probe / "Scripts" / "local_config.lua").exists())

    def test_log_verification_detects_probe_execution_and_stale_capture_dir(self):
        bad_log = (
            "[2026-12-30 14:25:45.9684485] Starting Lua mod 'RebirthStartupProbe'\n"
            "[2026-12-30 14:25:46.0265040] [Lua] [RebirthStartupProbe] startup probe active "
            "(capture=F:/dev/ff7r/captures/startup/20261230-012826-624692, poll=500ms)\n"
        )
        v = rc.verify_probe_log(bad_log, "20261230-142523-9d1607")
        self.assertTrue(v["probe_executed"])
        self.assertTrue(v["stale_capture_write_evidence"])
        self.assertFalse(v["isolated"])
        self.assertIn("20261230-012826-624692", v["stale_capture_dir_references"])
        clean_log = (
            "[2026-12-30 14:25:27.0000000] Console created\n"
            "[2026-12-30 14:25:38.0000000] Mod 'RebirthStartupProbe' disabled in mods.txt.\n"
            "[2026-12-30 14:25:39.0000000] Starting Lua mod 'FastCombatSwitching'\n"
        )
        v2 = rc.verify_probe_log(clean_log, "20261230-142523-9d1607")
        self.assertFalse(v2["probe_executed"])
        self.assertFalse(v2["stale_capture_write_evidence"])
        self.assertTrue(v2["isolated"])

    def test_stale_capture_dir_snapshot_audit_detects_changes(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d) / "captures"
            old_run = root / "20261230-012826-624692"
            new_run = root / "20261230-142523-9d1607"
            old_run.mkdir(parents=True)
            new_run.mkdir()
            f = old_run / "probe_events.jsonl"
            f.write_text("old\n", encoding="utf-8")
            before = rc.snapshot_other_capture_dirs(root, new_run)
            f.write_text("stale write\n", encoding="utf-8")
            after = rc.snapshot_other_capture_dirs(root, new_run)
            diff = rc.diff_capture_snapshots(before, after)
            self.assertFalse(diff["clean"])
            self.assertIn(str(f), diff["changed"])


class ManualSequencingTests(unittest.TestCase):
    def test_premature_gameplay_creation_is_rejected(self):
        ready = 1_798_640_732_435_000_000
        creation = 1_798_640_726_765_000_000  # 5.67 s before READY TO LAUNCH (failed run)
        with self.assertRaises(rc.PrematureLaunchError):
            rc.check_creation_after_ready(creation, ready)
        # Within tick resolution is tolerated; after ready is accepted.
        rc.check_creation_after_ready(ready + 10_000_000, ready)
        rc.check_creation_after_ready(ready - 20_000_000, ready)

    def test_ready_to_launch_and_creation_check_are_wired_in_source(self):
        src = (ROOT / "tools" / "startup" / "run_capture.py").read_text(encoding="utf-8")
        # Prompt appears after WPR start call and before wait; message includes exact phrase.
        i_etw = src.index('start_wpr_for_capture(run_dir, run_id, manifest, clock')
        i_ready = src.index('say("READY TO LAUNCH")')
        i_launch_msg = src.index('Launch FINAL FANTASY VII REBIRTH from your Steam library now.')
        i_wait = src.index('Waiting for the Steam-launched Rebirth gameplay process')
        self.assertLess(i_etw, i_ready)
        self.assertLess(i_ready, i_launch_msg)
        self.assertLess(i_launch_msg, i_wait)
        self.assertIn("check_creation_after_ready(creation_ns, ready_to_launch_ns)", src)


if __name__ == "__main__":
    unittest.main()

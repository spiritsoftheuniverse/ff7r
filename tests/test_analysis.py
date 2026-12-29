import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from analyze_capture import load_capture, summarize
from compare_captures import compare


class AnalysisTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "capture.jsonl"

    def write(self, events, dropped=0, footer=True):
        rows = [{"kind": "header", "schema": 1, "data": {"profile": "test"}}]
        rows.extend(dict(r, seq=i+1) for i, r in enumerate(events))
        if footer:
            rows.append({"kind": "footer", "data": {"retained": len(events), "dropped": dropped,
                                                    "attempted": len(events)+dropped}})
        self.path.write_text("".join(json.dumps(r)+"\n" for r in rows), encoding="utf-8")

    def test_summary_and_comparison(self):
        self.write([
            {"kind":"hook","data":{"path":"/Script/Foo:Bar","phase":"first"}},
            {"kind":"sample","data":{"requested_class":"Camera","object":"camera","fields":{"X":1},"missing":["FOV"]}},
            {"kind":"marker","data":{"index":1}},
            {"kind":"sample","data":{"requested_class":"Camera","object":"camera","fields":{"X":5},"missing":[]}},
        ], dropped=2)
        result = summarize(self.path)
        self.assertEqual(result["samples"]["Camera: camera"]["numeric"]["X"]["max"], 5)
        self.assertEqual(result["field_changes"]["Camera: camera / X"], 1)
        self.assertEqual(result["markers"][0]["nearby_hooks"][0]["seq"], 1)
        self.assertEqual(result["footer"]["dropped"], 2)
        self.assertEqual(compare(self.path, self.path)["hook_counts"]["/Script/Foo:Bar [first]"]["delta"], 0)

    def test_truncated(self):
        self.write([], footer=False)
        with self.assertRaises(ValueError):
            load_capture(self.path)

    def test_mock_exports_if_supplied(self):
        directory = os.getenv("UNREALPROBE_TEST_CAPTURES")
        if not directory:
            self.skipTest("run mock_probe.lua and set UNREALPROBE_TEST_CAPTURES")
        root = Path(directory)
        d = summarize(next(root.glob("discovery_*.jsonl")))
        self.assertEqual(d["class_count"], 0)
        self.assertFalse(d["discovery"][0]["native_member_iteration"])
        self.assertEqual(d["discovery"][0]["objects"], 5)
        self.assertEqual(d["sdk_plan"][0]["rows"], 4)
        self.assertEqual(len([o for o in d["objects"] if o["role"] == "camera_component"]), 2)
        self.assertTrue(any(p["path"] == "SwitchInterpolationSpeed" and p["value"] == 9 and p["source"] == "sdk" for p in d["field_probes"]))
        self.assertTrue(any(p["path"] == "FieldOfView" and p["value"] == 75 for p in d["field_probes"]))
        self.assertEqual(d["data_summary"][0]["plan_rows"], 10)
        self.assertEqual(d["data_summary"][0]["values_recorded"], 3)
        self.assertEqual(d["data_summary"][0]["legacy_scalar_rows_ignored"], 1)
        self.assertEqual(d["data_summary"][0]["storage_probes"], 2)
        self.assertEqual(d["data_storage"][0]["status"], "declared_only")
        self.assertEqual(d["data_storage"][1]["value"], 42)
        self.assertEqual(d["data_accessors"][0]["status"], "identity_verified_not_called")
        self.assertFalse(d["data_accessors"][0]["called"])
        self.assertEqual(d["data_maps"][0]["status"], "unsupported_map_binding")
        self.assertEqual(d["data_tables"][0]["status"], "names_only")
        self.assertEqual(d["data_tables"][0]["row_names"], ["PartyA"])
        self.assertTrue(any(v["values"].get("bOverrideFollowSpeed") is False for v in d["data_values"]))
        self.assertEqual([v["values"]["NoCameraInterpolationChangeLeader"] for v in d["data_values"] if v["struct"] == "FEndDataTablePartyEntry"], [0, 1])
        captures = [summarize(p) for p in root.glob("capture_*.jsonl")]
        c = next(c for c in captures if c["metadata"]["sample_mode"] == "transition")
        empty = next(c for c in captures if c["metadata"]["sample_mode"] == "empty")
        self.assertNotIn("sample", empty["event_counts"])
        self.assertEqual(next(r["data"]["reason"] for r in load_capture(empty["file"])[1] if r["kind"] == "recording_stop"), "duration_or_capacity")
        self.assertEqual(c["metadata"]["sample_interval_ms"], 16)
        self.assertEqual(len(c["pawn_switches"]), 1)
        self.assertEqual(len([m for m in c["markers"] if m["data"]["label"] == "pawn_change"]), 1)
        self.assertNotIn("data_value", c["event_counts"])
        self.assertEqual(len(c["leader_instances"]), 2)
        self.assertEqual(c["leader_instances"][1]["marker_index"], 2)
        self.assertEqual(c["leader_instances"][1]["address"], "0x30000")
        self.assertEqual(c["leader_instances"][1]["fields"]["CameraLeapTimeScale"]["value"], 1.5)
        self.assertEqual(len(c["leader_scans"]), 4)
        self.assertEqual(c["leader_instances"][1]["capture_id"], c["metadata"]["capture_id"])
        self.assertNotIn("leader_scan", empty["event_counts"])
        self.assertEqual(c["samples"]["EndPlayerCameraManager: EndPlayerCameraManager /Game/Test.Camera"]["numeric"]["MainCameraActor.RootComponent.RelativeLocation.X"]["max"], 5)
        self.assertEqual(c["event_counts"]["hook"], 2)
        self.assertEqual(c["event_counts"]["marker"], 2)
        self.assertEqual(c["samples"]["EndPlayerCameraManager: EndPlayerCameraManager /Game/Test.Camera"]["numeric"]
                         ["CameraCachePrivate.POV.Location.X"]["max"], 10)
        self.assertNotIn("SwitchInterpolationSpeed", c["samples"]["EndPlayerCameraManager: EndPlayerCameraManager /Game/Test.Camera"]["numeric"])
        self.assertEqual(load_capture(root / "bounded.jsonl")[2]["dropped"], 1)
        self.assertEqual(load_capture(root / "deferred.jsonl")[2]["dropped"], 2)


if __name__ == "__main__":
    unittest.main()

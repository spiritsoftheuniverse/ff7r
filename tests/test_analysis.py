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
        self.assertEqual(d["class_count"], 1)
        self.assertEqual(d["discovery"][0]["objects"], 1)
        c = summarize(next(root.glob("capture_*.jsonl")))
        self.assertEqual(c["event_counts"]["hook"], 2)
        self.assertEqual(c["event_counts"]["marker"], 1)
        self.assertEqual(c["samples"]["PlayerCameraManager: PlayerCameraManager /Game/Test.Camera"]["numeric"]
                         ["CameraCachePrivate.POV.Location.X"]["max"], 10)
        self.assertEqual(load_capture(root / "bounded.jsonl")[2]["dropped"], 1)


if __name__ == "__main__":
    unittest.main()

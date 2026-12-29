import sys
import tempfile
import unittest
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from native_probe_specs import PROFILES, FLAG_TRIGGER, FLAG_START_INVOCATION
from native_trace import write_config, parse_config

class UnifiedTests(unittest.TestCase):
    def test_unique_unconditional_sites(self):
        specs = PROFILES["unified"]
        self.assertEqual(len(specs), 24)
        self.assertEqual(len({p["rva"] for p in specs}), 24)
        self.assertFalse(any(p["flags"] & FLAG_TRIGGER for p in specs))
        self.assertEqual([p["name"] for p in specs if p["flags"] & FLAG_START_INVOCATION],
                         ["transition_func_entry"])
        for a, b in zip(sorted(specs, key=lambda p: p["rva"]), sorted(specs, key=lambda p: p["rva"])[1:]):
            self.assertLessEqual(a["rva"] + a["steal_len"], b["rva"])
    def test_roundtrip_no_experiment(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "config.txt"
            write_config(p, Path(d) / "native.jsonl", 65536, PROFILES["unified"], profile="unified")
            cfg = parse_config(p)
            self.assertEqual(cfg["profile"], "unified")
            self.assertEqual(len(cfg["probes"]), 24)
            self.assertFalse(cfg.get("allow_experiment", False))
            self.assertNotIn("allow_experiment=1", p.read_text())

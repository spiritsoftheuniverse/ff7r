"""Source/package contracts; the portable C++ test exercises the actual policy."""
import pathlib
import re
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from native_probe_specs import PHASE_B_PROBES

class FastSwitchContract(unittest.TestCase):
    def test_native_sites_match_verified_recorder(self):
        source = (ROOT / "fast_switch/fast_switch.cpp").read_text()
        names = ("entry_rva", "pre_init_rva", "post_init_rva")
        sites = (0x1384A40, 0x1384F42, 0x1384F47)
        for name, rva in zip(names, sites):
            spec = next(p for p in PHASE_B_PROBES if p["rva"] == rva)
            match = re.search(r"\{camera_switch::"+name+r",KIND_([A-Z]+),(\d+),([^,]+),\{([^}]+)\}\}", source)
            self.assertIsNotNone(match)
            kind, length, target, raw = match.groups()
            self.assertEqual(kind.lower(), spec["kind"])
            self.assertEqual(int(length), spec["steal_len"])
            self.assertEqual(int(target, 0), spec.get("target_rva", 0))
            self.assertEqual(bytes(int(b, 16) for b in raw.split(",")).hex(), spec["expected"])
        self.assertIn("#define MAX_PROBES 3", source)
        self.assertNotIn("TraceEvent", source)
        self.assertNotIn("CreateFileMapping", source)

    def test_auto_start_no_capture(self):
        source = (ROOT / "FastCombatSwitching/Scripts/main.lua").read_text()
        self.assertIn("ExecuteInGameThread(function()", source)
        self.assertIn("FastCombatSwitchingStart", source)
        self.assertIn("UnrealProbe conflict", source)
        self.assertNotIn("RegisterKeyBind", source)
        self.assertNotIn("capture_dir", source)
        self.assertIn("speed = 4", (ROOT / "FastCombatSwitching/Scripts/config.lua").read_text())

    def test_conflict_and_package_contract(self):
        deploy = (ROOT / "DEPLOY_FAST_SWITCH.ps1").read_text()
        for token in ("Get-FileHash", "Get-Process", "UnrealProbe", "Assert-Owned", "PACK_FAST_SWITCH.ps1"):
            self.assertIn(token, deploy)
        self.assertIn("FastCombatSwitching conflicts", (ROOT / "DEPLOY.ps1").read_text())
        pack = (ROOT / "PACK_FAST_SWITCH.ps1").read_text()
        for token in ("FastCombatSwitching.dll", "enabled.txt", "config.lua", "Compress-Archive", "fast-switch-owner.txt"):
            self.assertIn(token, pack)

if __name__ == "__main__":
    unittest.main()

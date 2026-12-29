"""Synthetic byte/manifest tests; not a real asset parser or in-game test."""
import copy
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from camera_leap_verify import verify, sha, PACKAGE, FIELD, PARSER, RELATIVE


class CameraLeapTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.original = root / RELATIVE.name
        self.original.write_bytes(b"abc\x02def")
        self.sdk = root / "sdk.json"
        props = [FIELD, "CameraMoveFollow", "CameraAttackFollow", "CameraLengthBattle", "DifficultyType"]
        self.sdk.write_text(json.dumps({"data_discovery": {"target_declarations": {
            "FEndDataTableCommonSaveDataConfig": {"properties": [{"name": p, "type": "uint8"} for p in props]}}}}))
        self.stage = root / "stage"
        self.patched = self.stage / "content" / RELATIVE
        self.patched.parent.mkdir(parents=True)
        self.patched.write_bytes(b"abc\x01def")
        rows = {"Default": {p: 2 for p in props}, "E3": {p: 3 for p in props}}
        original_hash, patched_hash, sdk_hash = map(lambda p: sha(p.read_bytes()), (self.original, self.patched, self.sdk))
        first = dict(package=PACKAGE, parser=PARSER, asset_sha256=original_hash, sdk_sha256=sdk_hash, rows=rows)
        second = copy.deepcopy(first)
        second["asset_sha256"] = patched_hash
        second["rows"]["Default"][FIELD] = 1
        self.m = dict(package=PACKAGE, parser=PARSER, field=FIELD, row="Default", old_value=2, new_value=1,
                      original_sha256=original_hash, patched_sha256=patched_hash, sdk_sha256=sdk_hash,
                      changed_offset=3, changed_bytes=1, original=first, patched=second)

    def run_verify(self):
        (self.stage / "patch.json").write_text(json.dumps(self.m))
        return verify(self.original, self.sdk, self.stage)

    def test_good(self):
        self.assertEqual(self.run_verify()["new"], 1)
        self.assertEqual(self.original.read_bytes(), b"abc\x02def")

    def test_second_byte_rejected_even_with_updated_hash(self):
        self.patched.write_bytes(b"abc\x01deX")
        h = sha(self.patched.read_bytes())
        self.m["patched_sha256"] = self.m["patched"]["asset_sha256"] = h
        with self.assertRaisesRegex(ValueError, "one-byte"):
            self.run_verify()

    def test_changed_other_row_rejected(self):
        self.m["patched"]["rows"]["E3"][FIELD] = 1
        with self.assertRaisesRegex(ValueError, "row delta"):
            self.run_verify()

    def test_stale_sdk_rejected(self):
        self.sdk.write_text("{}")
        with self.assertRaisesRegex(ValueError, "hash"):
            self.run_verify()

    def test_wrong_original_rejected(self):
        self.original.write_bytes(b"abc\x03def")
        with self.assertRaisesRegex(ValueError, "hash"):
            self.run_verify()

    def test_extra_payload_rejected(self):
        (self.patched.parent / "other.uasset").write_bytes(b"x")
        with self.assertRaisesRegex(ValueError, "exactly"):
            self.run_verify()

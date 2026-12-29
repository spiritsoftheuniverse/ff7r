"""Generated frozen-image fixtures; optional private real-asset regression."""
import json
import os
from pathlib import Path
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from camera_leap_asset import PACKAGE, FIELD, RELATIVE, decode, patch, write_new
from camera_leap_verify import verify

COLS = ["CameraMoveFollow", FIELD, "DifficultyType", "CameraLengthBattle", "CameraAttackFollow"]
SDK = json.dumps({"data_discovery": {"target_declarations": {
    "FEndDataTableCommonSaveDataConfig": {"properties": [
        {"name": p, "type": "uint8"} for p in reversed(COLS)]}}}}).encode()


def fixture(unversioned=True):
    names = [PACKAGE, "CommonSaveDataConfig", "None", "Default", "E3"] + COLS
    name_bytes = b"".join(struct.pack(">H", len(n)) + n.encode() for n in names)
    hash_at = (64 + len(name_bytes) + 7) & ~7
    export_at = hash_at + (len(names)+1)*8
    bundles = export_at + 72
    graph = bundles + 24
    start = graph + 8
    prefix = struct.pack("<HI", 0x100, 0) if unversioned else struct.pack("<III", 2, 0, 0)
    image = bytearray(272)
    def arr(at, target, count, capacity=None):
        struct.pack_into("<qii", image, at, (target-at)*2+1, count, count if capacity is None else capacity)
    arr(0, 96, 2)
    arr(16, 140, 2)
    struct.pack_into("<ii", image, 32, -1, 0)
    arr(40, 144, 4, 0)
    arr(56, 176, len(COLS))
    arr(72, 248, 2)
    image[140] = 3
    struct.pack_into("<4i", image, 144, -1, 0, -1, 1)
    reloc = []
    for i in range(2):
        at = 96+i*20
        struct.pack_into("<iiI", image, at+8, i, -1, 1+i*2)
        reloc.append((3+i, at))
    for i in range(len(COLS)):
        at = 176+i*12
        struct.pack_into("<i", image, at+8, 2)
        reloc.append((5+i, at))
    image[248:258] = bytes([7,3,9,8,1,6,5,4,3,2])
    payload = (prefix + struct.pack("<IIHH", len(image), 65536, 16, 7) + b"\0"*7 +
               image + struct.pack("<iii", 0, 0, len(reloc)) +
               b"".join(struct.pack("<IIII", idx, 0, 1, at) for idx, at in reloc))
    data = bytearray(start)
    struct.pack_into("<16I", data, 0, 0, 0, 0, 0, 0x2000 if unversioned else 0,
                     start+32, 64, len(name_bytes), hash_at, (len(names)+1)*8,
                     export_at, export_at, bundles, graph, 8, 0)
    data[64:64+len(name_bytes)] = name_bytes
    struct.pack_into("<QQII", data, export_at, start+32, len(payload), 1, 0)
    return bytes(data)+payload, start, start+len(prefix)+19


class AssetTest(unittest.TestCase):
    def test_both_prefixes_and_serialized_order(self):
        for mode in (True, False):
            data, _, base = fixture(mode)
            report, offsets = decode(data, SDK)
            self.assertEqual(report["property_header"], "empty_unversioned" if mode else "empty_tagged")
            self.assertEqual(report["rows"]["Default"][FIELD], 3)
            self.assertEqual(report["rows"]["E3"][FIELD], 5)
            self.assertEqual(offsets["Default", FIELD], base+249)

    def test_reject_nonempty_prefixes(self):
        for mode in (True, False):
            data, start, _ = fixture(mode)
            bad = bytearray(data)
            bad[start] = 1
            with self.assertRaisesRegex(ValueError, "nonempty"):
                decode(bad, SDK)

    def test_reject_bad_pointer_type_and_hash(self):
        data, _, base = fixture()
        for at, fmt, value, message in (
            (base+72, "<q", 1, "outside"),
            (base+184, "<i", 3, "ByteProperty"),
            (base+144, "<i", 0, "hash chain"),
        ):
            bad = bytearray(data)
            struct.pack_into(fmt, bad, at, value)
            with self.assertRaisesRegex(ValueError, message):
                decode(bad, SDK)

    def test_reject_sdk_mismatch(self):
        data, _, _ = fixture()
        with self.assertRaisesRegex(ValueError, "SDK"):
            decode(data, SDK.replace(b"uint8", b"float"))

    def stage_trial(self, data, sdk_bytes, row="Default"):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            src, sdk, inspection, stage = (root / n for n in ("original.uasset", "sdk.json", "inspection.json", "stage"))
            src.write_bytes(data)
            sdk.write_bytes(sdk_bytes)
            report, offsets = decode(data, sdk_bytes)
            old = report["rows"][row][FIELD]
            write_new(inspection, report)
            with self.assertRaisesRegex(ValueError, "original byte"):
                patch(src, sdk, inspection, row, old+1, 1, stage)
            patch(src, sdk, inspection, row, old, 1, stage)
            result = verify(src, sdk, stage)
            self.assertEqual(result["changed_offset"], offsets[row, FIELD])
            self.assertEqual(src.read_bytes(), data)
            modified = (stage / "content" / RELATIVE).read_bytes()
            self.assertEqual([i for i,(a,b) in enumerate(zip(data, modified)) if a != b], [offsets[row, FIELD]])
            manifest = stage / "patch.json"
            m = json.loads(manifest.read_text())
            m["original"]["rows"]["Default"]["CameraMoveFollow"] ^= 1
            m["patched"]["rows"]["Default"]["CameraMoveFollow"] ^= 1
            manifest.write_text(json.dumps(m))
            with self.assertRaisesRegex(ValueError, "reparse"):
                verify(src, sdk, stage)

    def test_patch_reparse(self):
        self.stage_trial(fixture()[0], SDK)

    def test_stale_inspection(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            src, sdk, report = root/"src", root/"sdk", root/"report"
            src.write_bytes(fixture()[0])
            sdk.write_bytes(SDK)
            write_new(report, {})
            with self.assertRaisesRegex(ValueError, "stale"):
                patch(src, sdk, report, "Default", 3, 1, root/"stage")

    @unittest.skipUnless(os.getenv("UNREALPROBE_TEST_ASSET") and os.getenv("UNREALPROBE_TEST_SDK"),
                         "private asset/SDK not provided")
    def test_actual_uploaded_asset(self):
        data = Path(os.environ["UNREALPROBE_TEST_ASSET"]).read_bytes()
        sdk = Path(os.environ["UNREALPROBE_TEST_SDK"]).read_bytes()
        report, offsets = decode(data, sdk)
        self.assertEqual(report["property_header"], "empty_unversioned")
        self.assertEqual({r: f[FIELD] for r,f in report["rows"].items()},
                         dict.fromkeys(["Default","E3","PlayableDemo","MediaDemo","Expansion1","Expansion2","Expansion3"],3))
        self.assertEqual(offsets["Default", FIELD], 0x92b)
        self.stage_trial(data, sdk)

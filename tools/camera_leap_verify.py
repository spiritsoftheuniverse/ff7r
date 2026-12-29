"""Independently check a CameraLeap test stage before packing (no writes)."""
import argparse
import copy
from camera_leap_asset import PARSER as FROZEN_PARSER, decode
import hashlib
import json
from pathlib import Path

PACKAGE = "/Game/DataObject/Resident/CommonSaveDataConfig"
FIELD = "CameraLeapTime"
PARSER = "FF7R2.DataObject.API/1.2.1"
RELATIVE = Path("End/Content/DataObject/Resident/CommonSaveDataConfig.uasset")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def verify(original, sdk, stage):
    """Require matching source/SDK hashes, one changed byte and exact parsed row delta."""
    original, sdk, stage = map(Path, (original, sdk, stage))
    content = stage / "content"
    patched = content / RELATIVE
    require({p.relative_to(content) for p in content.rglob("*") if p.is_file()} == {RELATIVE},
            "stage must contain exactly the target asset")
    require(not any(p.is_symlink() for p in content.rglob("*")), "symlink in stage")
    m = json.loads((stage / "patch.json").read_text(encoding="utf-8-sig"))
    require((m["package"], m["field"]) == (PACKAGE, FIELD) and m["parser"] in (PARSER, FROZEN_PARSER), "wrong target or parser")
    require(m["parser"] == FROZEN_PARSER or original.name == RELATIVE.name, "wrong source filename")
    before, after, sdk_bytes = original.read_bytes(), patched.read_bytes(), sdk.read_bytes()
    require(0 < len(before) <= 16 * 1024 * 1024 and len(before) == len(after), "asset size mismatch")
    require(sha(before) == m["original_sha256"] and sha(after) == m["patched_sha256"] and
            sha(sdk_bytes) == m["sdk_sha256"], "asset or SDK hash mismatch")
    old, new, row = m["old_value"], m["new_value"], m["row"]
    require(type(old) is int and type(new) is int and 0 <= old <= 255 and 0 <= new <= 255 and old != new,
            "invalid test byte")
    offset = m["changed_offset"]
    require(type(offset) is int and 0 <= offset < len(before) and m["changed_bytes"] == 1 and
            before[offset] == old and after[offset] == new and
            before[:offset] == after[:offset] and before[offset+1:] == after[offset+1:], "not a one-byte delta")
    declarations = json.loads(sdk_bytes)["data_discovery"]["target_declarations"]["FEndDataTableCommonSaveDataConfig"]["properties"]
    schema = {p["name"] for p in declarations}
    require(len(schema) == len(declarations) and all(p["type"] == "uint8" for p in declarations) and
            {FIELD, "CameraMoveFollow", "CameraAttackFollow", "CameraLengthBattle", "DifficultyType"} <= schema,
            "wrong SDK schema")
    for side, digest in (("original", sha(before)), ("patched", sha(after))):
        s = m[side]
        require((s["package"], s["parser"], s["asset_sha256"], s["sdk_sha256"]) ==
                (PACKAGE, m["parser"], digest, sha(sdk_bytes)), "inspection provenance mismatch")
        require("Default" in s["rows"] and all(set(fields) == schema and
                all(type(v) is int and 0 <= v <= 255 for v in fields.values()) for fields in s["rows"].values()),
                "invalid parsed rows")
    if m["parser"] == FROZEN_PARSER:
        first, first_offsets = decode(before, sdk_bytes)
        second, second_offsets = decode(after, sdk_bytes)
        require(first == m["original"] and second == m["patched"] and
                first_offsets == second_offsets and first_offsets.get((row, FIELD)) == offset,
                "serialized reparse mismatch")
    expected = copy.deepcopy(m["original"]["rows"])
    require(row in expected and expected[row][FIELD] == old, "original row mismatch")
    expected[row][FIELD] = new
    require(expected == m["patched"]["rows"], "unexpected parsed row delta")
    return {"row": row, "field": FIELD, "old": old, "new": new, "changed_offset": offset,
            "original_sha256": sha(before), "patched_sha256": sha(after)}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("original", type=Path)
    p.add_argument("sdk", type=Path)
    p.add_argument("stage", type=Path)
    args = p.parse_args()
    try:
        print(json.dumps(verify(args.original, args.sdk, args.stage), indent=2))
    except (OSError, ValueError, KeyError, TypeError) as exc:
        p.exit(1, f"Rejected: {exc}\n")


if __name__ == "__main__":
    main()

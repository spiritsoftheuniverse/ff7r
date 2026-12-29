"""Strict, offline decoder for the all-byte CommonSaveDataConfig frozen image.

Supports the empty legacy tagged-property terminator and the empty unversioned
property fragment. Nonempty property streams, GUIDs and other frozen layouts
are deliberately rejected. See CAMERA_LEAP.md for source references.
"""
import argparse
import copy
import hashlib
import json
from pathlib import Path
import shutil
import struct
import tempfile

PACKAGE = "/Game/DataObject/Resident/CommonSaveDataConfig"
FIELD = "CameraLeapTime"
PARSER = "UnrealProbe/FrozenByteRows-v1"
RELATIVE = Path("End/Content/DataObject/Resident/CommonSaveDataConfig.uasset")
FLAG_UNVERSIONED = 0x2000
BYTE_PROPERTY = 2
MAX_BYTES = 16 * 1024 * 1024


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def schema_from_sdk(data):
    props = json.loads(data)["data_discovery"]["target_declarations"]["FEndDataTableCommonSaveDataConfig"]["properties"]
    schema = {p["name"] for p in props}
    require(len(schema) == len(props) and all(p["type"] == "uint8" for p in props)
            and {FIELD, "CameraMoveFollow", "CameraAttackFollow", "CameraLengthBattle", "DifficultyType"} <= schema,
            "SDK must declare unique all-uint8 CommonSaveDataConfig fields")
    return schema


def decode(data, sdk_bytes):
    """Return inspection and a derived (row, field) -> absolute byte location map."""
    require(64 <= len(data) <= MAX_BYTES, "invalid asset size")

    def unpack(fmt, at, limit=len(data)):
        n = struct.calcsize(fmt)
        require(0 <= at <= limit - n <= len(data) - n, "truncated structure")
        return struct.unpack_from(fmt, data, at)

    # UE4 IoStore FPackageSummary (two FMappedNames, flags and header ranges).
    (package_idx, package_number, _, _, flags, cooked_header, name_start, name_size,
     hash_start, hash_size, imports, exports, bundles, graph, graph_size, _) = unpack("<16I", 0)
    name_end = name_start + name_size
    export_start = graph + graph_size
    require(64 <= name_start < name_end <= hash_start <= hash_start + hash_size == imports
            <= exports <= bundles <= graph <= export_start < len(data),
            "invalid IoStore package sections")
    require(hash_size >= 8 and hash_size % 8 == 0 and (exports-imports) % 8 == 0,
            "invalid name hash or import map size")
    require(bundles - exports == 72, "expected one UE4 export map entry")
    names = []
    pos = name_start
    while pos < name_end:
        packed, = unpack(">H", pos, name_end)
        pos += 2
        wide, size = packed & 0x8000, packed & 0x7fff
        size *= 2 if wide else 1
        require(size > 0 and pos + size <= name_end, "invalid serialized name")
        names.append(data[pos:pos+size].decode("utf-16-le" if wide else "ascii"))
        pos += size
    require(len(names) == hash_size // 8 - 1, "name/hash count mismatch")

    def fname(index, number):
        require(index < len(names) and number == 0, "unsupported or invalid mapped name")
        return names[index]

    require(fname(package_idx, package_number) == PACKAGE, "wrong internal package identity")
    serial_offset, serial_size, object_idx, object_number = unpack("<QQII", exports, bundles)
    require(fname(object_idx, object_number) == "CommonSaveDataConfig",
            "wrong export identity")
    require(serial_offset == cooked_header and export_start + serial_size == len(data),
            "export serial range mismatch")

    # UObject serialization: an empty unversioned header is a terminal
    # FFragment with no skips, zero mask or values (0x0100).
    pos = export_start
    if flags & FLAG_UNVERSIONED:
        fragment, = unpack("<H", pos)
        require(fragment == 0x0100, "nonempty/unsupported unversioned property header")
        pos += 2
        property_header = "empty_unversioned"
    else:
        idx, number = unpack("<II", pos)
        require(fname(idx, number) == "None", "nonempty/unsupported tagged property header")
        pos += 8
        property_header = "empty_tagged"
    guid, = unpack("<I", pos)
    require(guid == 0, "unsupported export GUID")
    pos += 4

    # FrozenObject header: length, secondary size, format word, padding length.
    frozen_size, _, _, padding = unpack("<IIHH", pos)
    base = pos + 12 + padding
    end = base + frozen_size
    require(padding <= 64 and base + 88 <= end <= len(data)-12,
            "invalid frozen image bounds")
    # Name relocation tables immediately after the image. This scalar table
    # needs only minimal FNames; reject other versions rather than guess sizes.
    vtables, script_names, minimal = unpack("<iii", end)
    require(vtables == script_names == 0 and 0 < minimal <= 4096,
            "unsupported frozen relocation tables")
    pos = end + 12
    name_at = {}
    for _ in range(minimal):
        idx, number, count = unpack("<III", pos)
        pos += 12
        name = fname(idx, number)
        require(0 < count <= (len(data)-pos)//4, "invalid relocation count")
        for _ in range(count):
            offset, = unpack("<I", pos)
            pos += 4
            require(offset <= frozen_size-8 and offset not in name_at,
                    "invalid or duplicate name relocation")
            name_at[offset] = name
    require(len(data)-pos <= 7 and not any(data[pos:]), "unexpected export tail")

    # TMemoryImagePtr is signed relative offset shifted left one, low bit
    # indicates frozen pointer; FArray header is pointer, Num, Max.
    spans = []

    def span(start, size, label):
        require(base+88 <= start <= end-size, f"{label} outside frozen image")
        require(all(start+size <= a or start >= b for a,b in spans), "overlapping frozen arrays")
        spans.append((start, start+size))

    def array(header, stride, label, zero_max=False, bit_array=False):
        ptr, count, capacity = unpack("<qii", header, base+88)
        require(ptr & 1 and 0 < count <= 4096 and
                (capacity == count or (zero_max and capacity == 0)),
                f"unsupported {label} array header")
        start = header + (ptr >> 1)
        span(start, (count+7)//8 if bit_array else count*stride, label)
        return start, count

    # Sparse key header is 40 bytes including bit allocation and free-list.
    keys, nkeys = array(base, 20, "keys")
    bits, nbits = array(base+16, 1, "allocation flags", bit_array=True)
    first_free, num_free = unpack("<ii", base+32, base+88)
    require(nbits == nkeys and first_free == -1 and num_free == 0 and
            all(data[bits+i//8] & (1 << (i%8)) for i in range(nkeys)),
            "unsupported sparse key allocation")
    buckets, nbuckets = array(base+40, 4, "hash buckets", zero_max=True)
    props, nprops = array(base+56, 12, "property descriptors")
    schema = schema_from_sdk(sdk_bytes)
    require(nprops == len(schema), "serialized property count differs from SDK")
    entries, nentries = array(base+72, nprops, "row entries")
    require(nentries == nkeys, "key/entry count mismatch")

    def relocated_name(at):
        require(at-base in name_at, "missing name relocation")
        return name_at[at-base]

    columns = []
    for i in range(nprops):
        at = props + i*12
        kind, = unpack("<i", at+8, end)
        name = relocated_name(at)
        require(kind == BYTE_PROPERTY and not name.endswith("_Array"), "not a scalar ByteProperty")
        columns.append(name)
    require(len(set(columns)) == nprops and set(columns) == schema,
            "serialized fields differ from SDK schema")

    row_names, links, priorities = [], [], []
    for i in range(nkeys):
        at = keys+i*20
        index, link, priority = unpack("<iiI", at+8, end)
        require(index == i and -1 <= link < nkeys and priority < nbuckets,
                "unsupported row key indexing")
        row_names.append(relocated_name(at))
        links.append(link)
        priorities.append(priority)
    require(len(set(row_names)) == nkeys and "Default" in row_names, "invalid row names")
    # Confirm row keys are reachable exactly once from the serialized hash
    # buckets and have matching bucket priorities.
    reached = set()
    for bucket in range(nbuckets):
        index, = unpack("<i", buckets+bucket*4, end)
        while index != -1:
            require(0 <= index < nkeys and index not in reached and priorities[index] == bucket,
                    "invalid row hash chain")
            reached.add(index)
            index = links[index]
    require(len(reached) == nkeys, "unreachable row key")
    require(set(name_at) == {keys+i*20-base for i in range(nkeys)} |
            {props+i*12-base for i in range(nprops)}, "unexpected frozen name relocation")

    offsets = {(row, field): entries+i*nprops+j for i,row in enumerate(row_names)
               for j,field in enumerate(columns)}
    rows = {row: {field: data[offsets[row,field]] for field in columns} for row in row_names}
    return {"package": PACKAGE, "parser": PARSER, "asset_sha256": sha(data),
            "sdk_sha256": sha(sdk_bytes), "property_header": property_header,
            "rows": rows}, offsets


def read_inputs(asset, sdk):
    require(asset.stat().st_size <= MAX_BYTES, "asset too large")
    return asset.read_bytes(), sdk.read_bytes()


def write_new(path, obj):
    with path.open("x", encoding="utf-8") as f:
        json.dump(obj, f, indent=2, sort_keys=True)
        f.write("\n")


def patch(asset, sdk, approval_file, row, old, new, stage):
    require(0 <= old <= 255 and 0 <= new <= 255 and old != new, "invalid trial byte")
    before, sdk_bytes = read_inputs(asset, sdk)
    original, offsets = decode(before, sdk_bytes)
    require(json.loads(approval_file.read_text(encoding="utf-8-sig")) == original,
            "inspection stale or from different parser; inspect again")
    require(row in original["rows"] and original["rows"][row][FIELD] == old,
            "row or original byte mismatch")
    require(not stage.exists(), "stage already exists")
    offset = offsets[row, FIELD]
    after = before[:offset] + bytes([new]) + before[offset+1:]
    reopened, after_offsets = decode(after, sdk_bytes)
    expected = copy.deepcopy(original["rows"])
    expected[row][FIELD] = new
    require(after_offsets == offsets and reopened["rows"] == expected and
            sum(a != b for a,b in zip(before,after)) == 1 and len(before) == len(after),
            "reparsed asset changed beyond approved field")
    require(asset.read_bytes() == before and sdk.read_bytes() == sdk_bytes, "source changed")
    stage.parent.mkdir(parents=True, exist_ok=True)
    temp = Path(tempfile.mkdtemp(prefix=".camera-leap-", dir=stage.parent))
    try:
        output = temp / "content" / RELATIVE
        output.parent.mkdir(parents=True)
        output.write_bytes(after)
        write_new(temp / "patch.json", {
            "package": PACKAGE, "parser": PARSER, "field": FIELD, "row": row,
            "old_value": old, "new_value": new, "original_sha256": sha(before),
            "patched_sha256": sha(after), "sdk_sha256": sha(sdk_bytes),
            "changed_offset": offset, "changed_bytes": 1, "original": original,
            "patched": reopened,
        })
        require(not stage.exists(), "stage already exists")
        temp.rename(stage)
    finally:
        if temp.exists():
            shutil.rmtree(temp)
    return stage


def main():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="command", required=True)
    inspect = sub.add_parser("inspect")
    edit = sub.add_parser("patch")
    for parser in (inspect, edit):
        parser.add_argument("asset", type=Path)
        parser.add_argument("sdk", type=Path)
        parser.add_argument("inspection", type=Path)
    edit.add_argument("row")
    edit.add_argument("old", type=int)
    edit.add_argument("new", type=int)
    edit.add_argument("stage", type=Path)
    args = p.parse_args()
    try:
        if args.command == "inspect":
            report, offsets = decode(*read_inputs(args.asset,args.sdk))
            write_new(args.inspection, report)
            for row, fields in report["rows"].items():
                print(f"{row}: {FIELD}={fields[FIELD]} (file offset 0x{offsets[row,FIELD]:X})")
        else:
            print(patch(args.asset,args.sdk,args.inspection,args.row,args.old,args.new,args.stage))
    except (OSError, ValueError, KeyError, TypeError, struct.error) as exc:
        p.exit(1, f"Rejected: {exc}\n")


if __name__ == "__main__":
    main()

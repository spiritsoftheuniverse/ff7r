"""Build a bounded, data-only runtime plan from generated headers and UObject dump."""
import re

TARGETS = {
    "FEndDataTablePartyEntry": ("NoCameraInterpolationChangeLeader",),
    "FEndCameraOverrideParam": ("bOverrideFollowSpeed", "OverrideFollowSpeed"),
    "FEndDataTableCommonSaveDataConfig": ("CameraLeapTime", "CameraMoveFollow", "CameraAttackFollow", "CameraLengthBattle"),
    "FEndDataTableCameraSetting": ("BlendInTime", "BlendInType", "BlendOutTime", "BlendOutType", "SpaceOffsetRunSpeed", "SpaceOffsetDashSpeed"),
    "FEndDataTableCameraModule": ("BlendInTime", "BlendInType", "BlendOutTime", "BlendOutType", "ParamFlag0"),
}
NAME = re.compile(r"partyentry|cameraoverride|commonsavedataconfig|camerasetting|cameramodule", re.I)
IDENT = re.compile(r"^[A-Za-z_]\w*$", re.ASCII)


def build(classes, dump, lines, dump_re, short):
    """Plan exact loaded identities and SDK-typed field/array paths, never offsets."""
    declarations = {k: v[0] for k, v in classes.items() if len(v) == 1}
    def typed_paths(cls, prefix="", depth=0, seen=()):
        if depth > 3 or cls["name"] in seen:
            return
        for p in cls["properties"]:
            if not IDENT.fullmatch(p["name"]):
                continue
            typ = p["type"].replace("struct ", "").strip()
            path = prefix + p["name"]
            if typ in TARGETS:
                yield (path, typ, "struct")
            elif typ.startswith("TArray<") and typ.endswith(">") and typ[7:-1].strip() in TARGETS:
                yield (path, typ[7:-1].strip(), "array")
            elif typ.startswith("TMap<"):
                for target in TARGETS:
                    if re.search(r"\b" + re.escape(target) + r"\b", typ):
                        yield (path, target, "map")
            elif typ in declarations and declarations[typ]["kind"] == "struct":
                yield from typed_paths(declarations[typ], path + ".", depth+1, seen+(cls["name"],))
        base = declarations.get(cls["base"])
        if base:
            yield from typed_paths(base, prefix, depth+1, seen+(cls["name"],))

    owners = {}
    for cls in declarations.values():
        if cls["kind"] != "class":
            continue
        paths = sorted(set(typed_paths(cls)))
        # A reflected object may directly expose one of the target scalar names.
        names = {p["name"] for p in cls["properties"] if p["scalar"]}
        for target, fields in TARGETS.items():
            for field in fields:
                if field in names:
                    paths.append((field, target, "scalar"))
        if paths or NAME.search(cls["name"]):
            owners[short(cls["name"])] = sorted(set(paths))
    target_fields = {field for fields in TARGETS.values() for field in fields}
    accessors = []
    for cls in declarations.values():
        for f in cls["functions"]:
            if NAME.search(f["name"]) or any(t in f["signature"] for t in TARGETS) or any(field in f["name"] for field in target_fields):
                accessors.append({"owner": cls["name"], "file": cls["file"], **f})
    accessor_names = {(short(f["owner"]), f["name"]) for f in accessors}
    accessor_paths = set()
    objects, table_candidates = [], []
    names_api = False
    names_signature = any(
        f["name"] == "GetDataTableRowNames" and "TArray<FName>" in f["signature"] and
        "UDataTable" in f["signature"] and "&" in f["signature"]
        for c in classes.get("UDataTableFunctionLibrary", []) for f in c["functions"])

    if dump:
        for line in lines(dump):
            m = dump_re.match(line)
            if not m:
                continue
            _, kind, path = m.groups()
            if kind == "Function":
                if path == "/Script/Engine.DataTableFunctionLibrary:GetDataTableRowNames":
                    names_api = True
                owner, _, fn = path.partition(":")
                if (owner.rsplit(".", 1)[-1], fn) in accessor_names:
                    accessor_paths.add(path)
            if not path.startswith(("/Game/", "/Engine/")) or "Default__" in path or "\t" in path:
                continue
            if kind in owners:
                objects.append((kind, path))
            if kind in ("DataTable", "CompositeDataTable") and NAME.search(path):
                table_candidates.append((kind, path))
    # Exact class + path and bounded work at F6. Prefer explicit SDK-typed owners.
    objects = sorted(set(objects), key=lambda x: (not bool(owners[x[0]]), x))
    table_candidates = sorted(set(table_candidates))
    selected = objects[:32]
    tables = table_candidates[:16]
    plan = []
    for kind, path in selected:
        plan.append(("data_object", kind, path, "-"))
        for field, target, mode in owners[kind][:12]:
            plan.append(("data_" + mode, kind, field, target))
    for kind, path in tables:
        plan.append(("data_table", kind, path, "-"))
    # De-duplicate schema rows shared by several instances; keep table lookups.
    plan = [row for row in dict.fromkeys(plan) if len(row[2])<=512]
    if names_api and names_signature:
        plan.insert(0, ("data_api", "DataTableFunctionLibrary", "GetDataTableRowNames", "-"))
    # Preserve identity rows before truncating schema rows.
    plan.sort(key=lambda x: (x[0] not in ("data_object", "data_table", "data_api"),))
    return {"targets": TARGETS, "target_declarations": {t: declarations[t] for t in TARGETS if t in declarations},
            "accessor_candidates": accessors, "loaded_accessor_paths": sorted(accessor_paths),
            "declared_owners": owners,
            "loaded_object_candidates": objects, "loaded_table_candidates": table_candidates,
            "row_names_function_in_dump": names_api, "row_names_signature_verified": names_signature, "plan_rows": min(128, len(plan)),
            "plan_truncated": len(plan)>128 or len(objects)>32 or len(table_candidates)>16}, plan[:128]

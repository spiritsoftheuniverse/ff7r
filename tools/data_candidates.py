"""Build a bounded data-only plan using exact type ownership and dump identities."""
import re
from collections import defaultdict, deque

TARGETS = {
    "FEndDataTablePartyEntry": ("NoCameraInterpolationChangeLeader",),
    "FEndCameraOverrideParam": ("bOverrideFollowSpeed", "OverrideFollowSpeed", "bOverrideFOV", "OverrideFOV", "bAddDistance", "AddDistance", "bAddAimHeight", "AddAimHeight", "bOverrideRotation", "bOverrideAimOffsetY", "OverrideAimOffsetY"),
    "FEndDataTableCommonSaveDataConfig": ("CameraLeapTime", "CameraMoveFollow", "CameraAttackFollow", "CameraLengthBattle"),
    "FEndDataTableCameraSetting": ("BlendInTime", "BlendInType", "BlendOutTime", "BlendOutType", "SpaceOffsetRunSpeed", "SpaceOffsetDashSpeed"),
    "FEndDataTableBattleCharaCameraModuleID": ("CameraModuleID",),
    "FEndDataTableCameraModule": ("BlendInTime", "BlendInType", "BlendOutTime", "BlendOutType", "ParamFlag0"),
}
PRIORITY = ("EndDataObjectPartyEntry", "EndDataObjectCameraSetting", "EndDataObjectCameraModule",
            "EndDataObjectBattleCharaCameraModuleID", "EndDataObjectCommonSaveDataConfig")
OVERRIDES = ("EndAnimNotifyStateOverrideCameraParams", "EndAnimNotifyStateStealCamera")
NAME = re.compile(r"partyentry|cameraoverride|commonsavedataconfig|camerasetting|cameramodule", re.I)
IDENT = re.compile(r"^[A-Za-z_]\w*$", re.ASCII)
PC = re.compile(r"/Game/Motion/Player/(PC[^/]+)/", re.I)


def representative(paths, limit):
    """Prefer battle assets and distribute slots across player folders."""
    buckets = defaultdict(deque)
    for path in sorted(paths, key=lambda p: ("/battle" not in p.lower(), p)):
        match = PC.search(path)
        buckets[match[1] if match else "<other>"].append(path)
    chosen = []
    for battle_only in (True, False):
        keys = sorted(buckets, key=lambda k: (k == "<other>", k))
        while len(chosen) < limit:
            progress = False
            for key in keys:
                q = buckets[key]
                if q and (not battle_only or (key != "<other>" and "/battle" in q[0].lower())):
                    chosen.append(q.popleft())
                    progress = True
                    if len(chosen) >= limit:
                        break
            if not progress:
                break
    return chosen


def build(classes, dump, lines, dump_re, short):
    """Plan exact loaded identities and SDK-typed field/array paths, never offsets."""
    declarations = {k: v[0] for k, v in classes.items() if len(v) == 1}

    def chain(name):
        result, seen = [], set()
        while name and name in declarations and name not in seen:
            seen.add(name)
            cls = declarations[name]
            result.append(cls)
            name = cls["base"]
        return result, name

    def typed_paths(cls, prefix="", depth=0, seen=()):
        if depth > 3 or cls["name"] in seen:
            return
        # Inheritance does not consume nested-property depth.
        inheritance, _ = chain(cls["name"])
        fields_seen = set()
        for owner in inheritance:
            for p in owner["properties"]:
                if not IDENT.fullmatch(p["name"]) or p["name"] in fields_seen:
                    continue
                fields_seen.add(p["name"])
                typ = re.sub(r"\bstruct\s+", "", p["type"]).strip()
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

    owners = {kind: [] for kind in PRIORITY}
    storage = {}
    for cls in declarations.values():
        if cls["kind"] != "class":
            continue
        kind = short(cls["name"])
        paths = sorted(set(typed_paths(cls)))
        if paths:
            owners[kind] = paths
        if kind in PRIORITY:
            inheritance, unresolved = chain(cls["name"])
            storage[kind] = {"chain": inheritance, "unresolved_base": unresolved,
                             "status": "incomplete_chain" if unresolved else "declared"}
    for kind in PRIORITY:
        storage.setdefault(kind, {"chain": [], "unresolved_base": None, "status": "missing_or_ambiguous_header"})

    # Candidate != safe to call. Include owner-name matches (especially accessor
    # structs, Blueprint libraries and base API), not just method-name matches.
    relevant_owners = {c["name"] for s in storage.values() for c in s["chain"]
                       if short(c["name"]).startswith("EndDataObject")}
    # Generic blend field names are not accessor evidence either.
    target_fields = {"NoCameraInterpolationChangeLeader", "OverrideFollowSpeed", "CameraLeapTime",
                     "CameraMoveFollow", "CameraAttackFollow", "CameraLengthBattle", "CameraModuleID"}
    accessor_types = re.compile(r"\bF(?:"+"|".join(PRIORITY)+r")Accessor\b")
    accessors = []
    accessor_declarations = {}
    for cls in declarations.values():
        owner_related = (cls["name"] in relevant_owners or
                         ("DataObject" in cls["name"] and NAME.search(cls["name"])) or
                         bool(re.fullmatch(r"EndDataObject(?:Base|API|Blueprint(?:FunctionLibrary)?|Accessor(?:Base)?|FunctionLibrary|Manager|Subsystem)", short(cls["name"]))))
        if owner_related:
            inheritance, unresolved = chain(cls["name"])
            accessor_declarations[cls["name"]] = {"chain": inheritance, "unresolved_base": unresolved}
        for f in cls["functions"]:
            if owner_related or any(re.search(r"\b"+t+r"\b", f["signature"]) for t in TARGETS) or accessor_types.search(f["signature"]) or any(field in f["name"] for field in target_fields):
                getter = f["name"].startswith(("Get", "Find", "Is", "Has"))
                accessors.append({"owner": cls["name"], "file": cls["file"], **f,
                                  "getter_candidate": getter, "runtime_call_allowed": False})
    accessor_names = {(short(f["owner"]), f["name"]): f for f in accessors}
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
            if not path.startswith(("/Game/", "/Engine/")) or "Default__" in path or "\t" in path or len(path)>512:
                continue
            if kind in owners:
                objects.append((kind, path))
            if kind in ("DataTable", "CompositeDataTable") and NAME.search(path):
                table_candidates.append((kind, path))

    objects = sorted(set(objects))
    table_candidates = sorted(set(table_candidates))
    grouped = defaultdict(list)
    for kind, path in objects:
        grouped[kind].append(path)
    selected = []
    # Reserve one resident object per priority class before any animation.
    for kind in PRIORITY:
        paths = sorted(grouped[kind], key=lambda p: (not p.startswith("/Game/DataObject/Resident/"), p))
        if paths:
            selected.append((kind, paths[0]))
    pools = {}
    for kind in OVERRIDES:
        pools[kind] = deque(representative(grouped[kind], 8))
    for kind in sorted(grouped):
        if kind not in PRIORITY and kind not in OVERRIDES:
            pools[kind] = deque(representative(grouped[kind], 4))
    # Overrides get their own reserved quota before all other typed owners.
    for group in (OVERRIDES, tuple(k for k in pools if k not in OVERRIDES)):
        while len(selected)<32 and any(pools[k] for k in group):
            for kind in group:
                if pools[kind] and len(selected)<32:
                    selected.append((kind, pools[kind].popleft()))

    tables = table_candidates[:8]
    plan = [("data_object", kind, path, "-") for kind, path in selected]
    plan += [("data_table", kind, path, "-") for kind, path in tables]
    if names_api and names_signature:
        plan.insert(0, ("data_api", "DataTableFunctionLibrary", "GetDataTableRowNames", "-"))
    selected_kinds = list(dict.fromkeys(kind for kind, _ in selected))
    # All selected owners receive their first typed field before extra schema.
    schemas = {k: sorted(owners[k], key=lambda p: (p[0] != "OverrideParameters", p))[:4] for k in selected_kinds}
    for i in range(4):
        for kind in selected_kinds:
            if i < len(schemas[kind]):
                field, target, mode = schemas[kind][i]
                plan.append(("data_"+mode, kind, field, target))

    # Report declared inherited storage independently of typed row reads.
    # Only unambiguous primitive fields are read; containers are metadata only.
    storage_rows = []
    for kind in PRIORITY:
        if kind not in selected_kinds:
            continue
        fields, seen_names = [], set()
        for cls in storage[kind]["chain"]:
            if not short(cls["name"]).startswith("EndDataObject"):
                continue
            for p in cls["properties"]:
                if p["name"] in seen_names or not IDENT.fullmatch(p["name"]):
                    continue
                seen_names.add(p["name"])
                fields.append((cls, p))
        fields.sort(key=lambda item: (not bool(re.search(r"row|data|entry|table|map|camera", item[1]["name"], re.I)),))
        for cls, p in fields[:8]:
            tag = "data_read" if p["scalar"] and "[" not in p["declaration"] else "data_storage"
            storage_rows.append((tag, kind, p["name"], cls["name"]+"|"+p["type"]))
    # Neighboring blend values belong to the notify class, not either table row.
    for kind in OVERRIDES:
        if kind not in selected_kinds:
            continue
        cls = next((c for c in declarations.values() if short(c["name"]) == kind), None)
        if cls:
            for p in cls["properties"]:
                if p["name"] in ("BlendInTime", "BlendOutTime") and p["scalar"] and "[" not in p["declaration"]:
                    storage_rows.append(("data_blend", kind, p["name"], cls["name"]+"|"+p["type"]))
    # Reserve capacity for storage and accessor evidence by bounding schema.
    identity_count = len(selected)+len(tables)+int(names_api and names_signature)
    schema_omitted = max(0, len(plan)-identity_count-32) + sum(max(0,len(owners[k])-4) for k in selected_kinds)
    plan = plan[:identity_count] + plan[identity_count:identity_count+32] + storage_rows[:44]
    getter_paths = []
    for path in sorted(accessor_paths):
        owner, _, fn = path.partition(":")
        f = accessor_names[(owner.rsplit(".", 1)[-1], fn)]
        if f["getter_candidate"] and path.startswith("/Script/") and len(path)<=512:
            getter_paths.append(path)
    # Spread accessor identity checks across declaring classes.
    by_owner = defaultdict(deque)
    for path in getter_paths:
        by_owner[path.partition(":")[0]].append(path)
    def accessor_rank(owner):
        for i, kind in enumerate(PRIORITY):
            if kind in owner:
                return (i, owner)
        return (len(PRIORITY), owner)
    checks = []
    while len(checks)<16 and any(by_owner.values()):
        for owner in sorted(by_owner, key=accessor_rank):
            if by_owner[owner] and len(checks)<16:
                checks.append(by_owner[owner].popleft())
    checks = checks[:max(0,128-len(plan))]
    plan += [("data_accessor", "Function", path, "-") for path in checks]
    plan = [row for row in dict.fromkeys(plan) if all(len(col)<=512 and "\t" not in col and "\n" not in col for col in row)]
    return {"targets": TARGETS, "target_declarations": {t: declarations[t] for t in TARGETS if t in declarations},
            "accessor_candidates": accessors, "accessor_declarations": accessor_declarations, "loaded_accessor_paths": sorted(accessor_paths),
            "accessor_identity_checks": checks, "priority_storage": storage,
            "declared_owners": owners, "selected_objects": selected,
            "loaded_object_candidates": objects, "loaded_table_candidates": table_candidates,
            "row_names_function_in_dump": names_api, "row_names_signature_verified": names_signature, "plan_rows": min(128, len(plan)),
            "schema_rows_omitted": schema_omitted,
            "plan_truncated": schema_omitted>0 or len(plan)>128 or len(objects)>len(selected) or len(table_candidates)>len(tables)}, plan[:128]

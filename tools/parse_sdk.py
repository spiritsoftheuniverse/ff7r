"""Offline parser for UE4SS c0a8d4c CXXHeaderDump and UObject dump.
No game access, native addresses, or executable Lua output.
"""
from data_candidates import build as build_data_candidates
import argparse
import json
import re
from pathlib import Path

ACTOR = "/Game/Level/Game/EndGame.EndGame:PersistentLevel.EndCameraActor"
DECL = re.compile(r"^(class|struct)\s+(\w+)(?:\s*:\s*public\s+(\w+))?\s*\{?\s*$")
PROP = re.compile(r"^(.+?)\s+([A-Za-z_]\w*)(?:\s*:\s*\d+|\s*\[[^]]+\])?\s*;$")
FUNC = re.compile(r"^.+?\s+([A-Za-z_]\w*)\s*\(.*\)\s*;$")
DUMP = re.compile(r"^\s*\[([0-9A-Fa-f]+)\]\s+(\S+)\s+(.+?)(?=\s+\[[a-z]+:|$)")
TERMS = re.compile(r"blend|interp|lerp|damp|smooth|speed|lag|transition|switch|camera|fov|viewtarget|rotation|location|offset|arm", re.I)
PRIMITIVE = re.compile(r"^(?:bool|float|double|(?:u?int(?:8|16|32|64)(?:_t)?)|(?:unsigned )?(?:char|short|int|long(?: long)?))$")
ROLES = {"EndPlayerCameraManager": "manager", "EndPlayerControllerBP_C": "controller",
         "CameraActor": "camera_actor", "CameraComponent": "camera_component",
         "SceneComponent": "camera_component", "SpringArmComponent": "camera_component"}


def lines(path):
    with path.open("rb") as f:
        bom = f.read(4)
    encoding = "utf-16" if bom.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig"
    with path.open(encoding=encoding, errors="replace") as f:
        yield from f


def short(name):
    return name[1:] if len(name) > 1 and name[0] in "AUF" and name[1].isupper() else name


def parse_headers(root):
    classes = {}
    for path in sorted(root.rglob("*.hpp")):
        current = None
        for no, raw in enumerate(lines(path), 1):
            line = raw.split("//", 1)[0].strip()
            m = DECL.fullmatch(line)
            if m:
                kind, name, base = m.groups()
                current = {"name": name, "kind": kind, "base": base,
                           "file": path.relative_to(root).as_posix(), "line": no,
                           "properties": [], "functions": []}
                classes.setdefault(name, []).append(current)
                continue
            if not current:
                continue
            if line == "};":
                current = None
                continue
            m = FUNC.fullmatch(line)
            if m:
                current["functions"].append({"name": m[1], "signature": line, "line": no})
                continue
            m = PROP.fullmatch(line)
            if m and not m[2].startswith("padding_"):
                current["properties"].append({"name": m[2], "type": m[1], "declaration": line,
                                              "line": no, "scalar": bool(PRIMITIVE.fullmatch(m[1]))})
    return classes


def parse_objects(path, owners=None):
    # Keep only class/function/property and exact actor descendants; no dump addresses in output.
    if not path:
        return [], [], []
    objects, funcs, props = [], [], []
    for raw in lines(path):
        m = DUMP.match(raw)
        if not m:
            continue
        _, kind, name = m.groups()
        if name == ACTOR or name.startswith(ACTOR + "."):
            if name == ACTOR or "Component" in kind:
                objects.append({"class": kind, "path": name})
        if not owners or name.split(":", 1)[0].rsplit(".", 1)[-1] not in owners or not TERMS.search(name.split(":", 1)[-1]):
            continue
        if kind == "Function":
            funcs.append(name)
        elif kind.endswith("Property"):
            # Owner path, not raw memory address; useful for function parameters.
            props.append({"type": kind, "path": name})
    return objects, funcs, props


def analyze(sdk, dump=None):
    classes = parse_headers(sdk)
    objects, _, _ = parse_objects(dump)
    roots = dict(ROLES)
    for obj in objects:
        if obj["path"] != ACTOR:
            roots[obj["class"]] = "camera_component"
    report = {"format": "ue4ss-c0a8d4c", "actor_path": ACTOR, "header_class_count": sum(map(len, classes.values())),
              "actor_objects": objects, "targets": {}, "warnings": [], "function_paths": [], "dump_properties": []}
    plan = []
    for obj in objects:
        if obj["path"] != ACTOR:
            plan.append(("object", "camera_component", obj["class"], obj["path"]))
    selected_owners = set()
    for root, role in roots.items():
        matches = [name for name in classes if short(name) == root or name == root]
        if len(matches) != 1 or len(classes[matches[0]]) != 1:
            report["warnings"].append(f"{root}: missing or ambiguous SDK class ({matches})")
            continue
        name = matches[0]
        chain, seen, candidates, funcs = [], set(), [], []
        while name and name not in seen:
            seen.add(name)
            options = classes.get(name, [])
            if len(options) != 1:
                report["warnings"].append(f"{root}: unresolved or ambiguous base {name}")
                break
            cls = options[0]
            chain.append(cls)
            selected_owners.add(short(name))
            for p in cls["properties"]:
                if TERMS.search(p["name"]):
                    candidates.append(dict(p, owner=name))
            for f in cls["functions"]:
                if TERMS.search(f["name"]):
                    funcs.append(dict(f, owner=name))
            name = cls["base"]
        report["targets"][root] = {"role": role, "chain": chain, "candidate_properties": candidates,
                                   "candidate_functions": funcs}
        names = set()
        for p in candidates:
            if p["scalar"] and p["name"] not in names:
                names.add(p["name"])
                if len(names) <= 16:
                    plan.append(("field", role, root, p["name"]))
    _, functions, properties = parse_objects(dump, selected_owners)
    def relevant(path):
        owner = path.split(":", 1)[0].rsplit(".", 1)[-1]
        return owner in selected_owners and bool(TERMS.search(path.split(":", 1)[-1]))
    report["function_paths"] = sorted(set(p for p in functions if relevant(p)))
    report["dump_properties"] = [p for p in properties if relevant(p["path"])]
    # Offline only: search game-specific declarations beyond the runtime roots.
    game_candidates = []
    camera_term = re.compile(r"camera|viewtarget|view_target", re.I)
    motion_term = re.compile(r"blend|interp|lerp|damp|smooth|speed|lag|transition|switch|follow", re.I)
    for declarations in classes.values():
        for cls in declarations:
            if not Path(cls["file"]).name.lower().startswith("end"):
                continue
            members = cls["properties"] + cls["functions"]
            camera_class = bool(camera_term.search(cls["name"]))
            hits = [x for x in members if camera_term.search(x["name"]) or
                    (camera_class and motion_term.search(x["name"]))]
            if hits:
                game_candidates.append({"name": cls["name"], "file": cls["file"],
                                        "line": cls["line"], "members": hits})
    report["game_camera_candidates"] = game_candidates
    report["plan_rows"] = min(len(plan), 128)
    if len(plan) > 128:
        report["warnings"].append("Runtime plan truncated to 128 rows; full candidates remain in JSON.")
    data_report, data_plan = build_data_candidates(classes, dump, lines, DUMP, short)
    report["data_discovery"] = data_report
    combined = plan[:128] + data_plan
    # Runtime and deployment both impose a 64 KiB limit. Reserve header bytes.
    size = 64
    bounded = []
    for row in combined:
        size += len(("\t".join(row) + "\n").encode("utf-8"))
        if size > 65536:
            report["warnings"].append("Combined SDK plan reached 64 KiB; remaining rows omitted.")
            report["data_discovery"]["plan_truncated"] = True
            break
        bounded.append(row)
    report["data_discovery"]["plan_rows"] = sum(row[0].startswith("data_") for row in bounded)
    return report, bounded


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sdk", type=Path, required=True)
    parser.add_argument("--objects", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--plan", type=Path, required=True)
    args = parser.parse_args()
    if not args.sdk.is_dir() or not any(args.sdk.rglob("*.hpp")):
        parser.error("--sdk must contain UE4SS generated .hpp files")
    if args.objects and not args.objects.is_file():
        parser.error("--objects must be an existing object dump")
    report, plan = analyze(args.sdk, args.objects)
    for p in (args.out, args.plan):
        p.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    args.plan.write_text("# UnrealProbe SDK plan v1 (data only)\n" +
                         "".join("\t".join(row) + "\n" for row in plan), encoding="utf-8")
    print(f"{report['header_class_count']} class/struct declarations; {len(report['targets'])} targets; {len(plan)} plan rows")
    print(f"Report: {args.out}\nPlan: {args.plan}")


if __name__ == "__main__":
    main()

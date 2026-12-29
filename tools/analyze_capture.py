"""Validate and summarize UnrealProbe JSONL captures (Python 3.10+, stdlib only)."""
import argparse
from collections import Counter
import json
import math
from pathlib import Path


def load_capture(path):
    rows = []
    with Path(path).open(encoding="utf-8") as f:
        for number, line in enumerate(f, 1):
            try:
                if len(line) > 1024 * 1024:
                    raise ValueError("oversized line")
                row = json.loads(line)
                if not isinstance(row, dict) or not isinstance(row.get("data"), dict):
                    raise ValueError("expected object with data object")
                rows.append(row)
            except (ValueError, TypeError) as e:
                raise ValueError(f"{path}:{number}: {e}") from e
    if len(rows) < 2 or rows[0].get("kind") != "header" or rows[0].get("schema") != 1:
        raise ValueError("missing or unsupported header")
    if rows[-1].get("kind") != "footer":
        raise ValueError("missing footer (capture incomplete)")
    events = rows[1:-1]
    seqs = [r.get("seq") for r in events]
    if any(type(s) is not int or s < 1 for s in seqs) or seqs != sorted(set(seqs)):
        raise ValueError("invalid event sequence")
    footer = rows[-1]["data"]
    retained, dropped, attempted = (footer.get(k) for k in ("retained", "dropped", "attempted"))
    if any(type(x) is not int or x < 0 for x in (retained, dropped, attempted)):
        raise ValueError("invalid footer counters")
    if retained != len(events) or attempted != retained + dropped or (seqs and seqs[-1] > attempted):
        raise ValueError("footer counters do not match event stream")
    return rows[0]["data"], events, footer


def summarize(path, window=20):
    meta, events, footer = load_capture(path)
    kinds, hooks, classes, missing, transitions = (Counter() for _ in range(5))
    markers, candidates, samples = [], {}, {}
    last = {}
    pawn_switches = []
    last_pawn = {}
    for i, row in enumerate(events):
        kind, d = row["kind"], row["data"]
        kinds[kind] += 1
        if kind == "hook":
            hooks[f'{d.get("path")} [{d.get("phase")}]'] += 1
        elif kind == "class":
            classes[d.get("name", "?")] += 1
            candidates[d.get("name", "?")] = {
                "functions": d.get("functions", []), "properties": d.get("properties", []),
                "super": d.get("super"), "functions_available": d.get("functions_available"),
                "properties_available": d.get("properties_available"),
                "property_error": d.get("property_error"), "function_error": d.get("function_error"),
                "properties_capped": d.get("properties_capped"), "functions_capped": d.get("functions_capped"),
            }
        elif kind == "sample":
            cls, obj = d.get("requested_class"), d.get("object")
            label = f"{cls}: {obj or '(unresolved)'}"
            if obj is None:
                missing[f"{cls}: instance"] += 1
            for field in d.get("missing", []):
                missing[f"{cls}: {field}"] += 1
            pawn = d.get("fields", {}).get("Pawn")
            if obj and isinstance(pawn, str):
                previous = last_pawn.get(label)
                if previous is not None and pawn != previous:
                    pawn_switches.append({"seq": row["seq"], "sample_index": d.get("sample_index"),
                                          "lua_clock_s": row.get("lua_clock_s"), "from": previous, "to": pawn})
                last_pawn[label] = pawn
            elif "Pawn" in d.get("missing", []) or obj is None:
                last_pawn.pop(label, None)
            bucket = samples.setdefault(label, {"count": 0, "numeric": {}})
            bucket["count"] += 1
            for field, value in d.get("fields", {}).items():
                key = (label, field)
                if key in last and last[key] != value:
                    transitions[f"{label} / {field}"] += 1
                last[key] = value
                if type(value) in (int, float) and math.isfinite(value):
                    stat = bucket["numeric"].setdefault(field, {"first": value, "min": value, "max": value})
                    stat["last"] = value
                    stat["min"], stat["max"] = min(stat["min"], value), max(stat["max"], value)
        elif kind == "marker":
            nearby = events[max(0, i-window):i] + events[i+1:i+1+window]
            markers.append({"seq": row["seq"], "data": d, "nearby_hooks": [
                {"seq": x["seq"], **x["data"]} for x in nearby if x["kind"] == "hook"
            ], "nearby_samples": [
                {"seq": x["seq"], "lua_clock_s": x.get("lua_clock_s"), **x["data"]}
                for x in nearby if x["kind"] == "sample"
            ]})
    return {"file": str(path), "metadata": meta, "footer": footer, "event_counts": dict(kinds),
            "hook_counts": dict(hooks), "class_count": len(classes), "classes": candidates,
            "samples": samples, "missing_fields": dict(missing), "field_changes": dict(transitions),
            "markers": markers, "pawn_switches": pawn_switches,
            "leader_instances": [r["data"] for r in events if r["kind"] == "leader_instance"],
            "leader_scans": [r["data"] for r in events if r["kind"] == "leader_scan"],
            "leader_status": [r["data"] for r in events if r["kind"] == "leader_status"],
            "interpolation_candidates": [r["data"] for r in events if r["kind"] == "interpolation_candidate"],
            "objects": [r["data"] for r in events if r["kind"] == "object"],
            "link_probes": [r["data"] for r in events if r["kind"] == "link_probe"],
            "sdk_plan": [r["data"] for r in events if r["kind"] == "sdk_plan"],
            "data_objects": [r["data"] for r in events if r["kind"] == "data_object"],
            "data_values": [r["data"] for r in events if r["kind"] == "data_value"],
            "data_arrays": [r["data"] for r in events if r["kind"] == "data_array"],
            "data_maps": [r["data"] for r in events if r["kind"] == "data_map"],
            "data_tables": [r["data"] for r in events if r["kind"] == "data_table"],
            "data_storage": [r["data"] for r in events if r["kind"] == "data_storage"],
            "data_accessors": [r["data"] for r in events if r["kind"] == "data_accessor"],
            "data_summary": [r["data"] for r in events if r["kind"] == "data_summary"],
            "field_probes": [r["data"] for r in events if r["kind"] == "field_probe"],
            "property_probes": [r["data"] for r in events if r["kind"] == "property_probe"],
            "function_probes": [r["data"] for r in events if r["kind"] == "function_probe"],
            "discovery": [r["data"] for r in events if r["kind"] == "discovery_summary"]}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("capture", type=Path)
    p.add_argument("--window", type=int, default=20, help="events either side of each marker (not milliseconds)")
    p.add_argument("--out", type=Path)
    args = p.parse_args()
    if not 0 <= args.window <= 200:
        p.error("--window must be 0..200")
    try:
        result = json.dumps(summarize(args.capture, args.window), indent=2, ensure_ascii=False)
        if args.out:
            args.out.write_text(result + "\n", encoding="utf-8")
        else:
            print(result)
    except (OSError, ValueError) as e:
        p.exit(1, f"{e}\n")


if __name__ == "__main__":
    main()

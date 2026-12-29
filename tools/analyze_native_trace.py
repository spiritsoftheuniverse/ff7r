"""Analyze native execution tracer JSONL traces and UnrealProbe captures.

Compares execution counts, thread IDs, register snapshots and outputs across
stationary / switching / movement scenarios, and correlates events with the
UnrealProbe pawn-change markers. Standard library only (Python 3.10+).
"""
import argparse
from collections import Counter, defaultdict
import json
import math
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
try:
    from analyze_capture import load_capture, summarize as summarize_capture
except Exception:  # pragma: no cover
    load_capture = summarize_capture = None

FILETIME_UNIX_EPOCH = 116444736000000000
SIGNAL_FIELDS = ("rcx", "rdx", "r8", "r9", "rax", "xmm0_bits", "xmm1_bits",
                 "xmm2_bits", "xmm3_bits", "stack_top")


def ft_to_unix(ft):
    return (ft - FILETIME_UNIX_EPOCH) / 1e7


def bits_to_float(bits):
    try:
        value = struct.unpack("<f", struct.pack("<I", bits & 0xFFFFFFFF))[0]
    except Exception:
        return None
    if not math.isfinite(value):
        return None
    return round(value, 7)


def parse_hex(v):
    if isinstance(v, int):
        return v
    if isinstance(v, str) and v.startswith("0x"):
        try:
            return int(v, 16)
        except ValueError:
            return None
    return None


def load_native_trace(path):
    rows = []
    with Path(path).open(encoding="utf-8") as f:
        for number, line in enumerate(f, 1):
            try:
                row = json.loads(line)
            except ValueError as exc:
                raise ValueError(f"{path}:{number}: invalid JSON: {exc}") from exc
            if not isinstance(row, dict):
                raise ValueError(f"{path}:{number}: expected object")
            rows.append(row)
    if len(rows) < 2 or rows[0].get("kind") != "header" or rows[-1].get("kind") != "footer":
        raise ValueError(f"{path}: missing header or footer")
    header, footer = rows[0], rows[-1]
    if header.get("schema") != "unrealprobe-native-trace-v1":
        raise ValueError(f"{path}: unsupported trace schema")
    events = [r for r in rows if r.get("kind") == "event"]
    summaries = [r for r in rows if r.get("kind") == "summary"]
    if footer.get("events_written") != len(events):
        raise ValueError(f"{path}: footer event count does not match events ({footer.get('events_written')} vs {len(events)})")
    freq = header.get("qpc_freq")
    if not isinstance(freq, (int, float)) or freq <= 0:
        raise ValueError(f"{path}: invalid qpc_freq")
    start_unix = ft_to_unix(header["start_utc_ft"])
    start_qpc = header["start_qpc"]
    for e in events:
        e["unix"] = start_unix + (e["qpc"] - start_qpc) / freq
    return {"path": str(path), "header": header, "footer": footer,
            "events": events, "summaries": summaries,
            "duration_s": (footer["end_qpc"] - header["start_qpc"]) / freq}


def summarize_trace(trace, marker_times=()):
    header, footer, events, summaries = (trace["header"], trace["footer"],
                                         trace["events"], trace["summaries"])
    probe_meta = {p["id"]: p for p in header.get("probes", [])}
    probes = {}
    by_probe = defaultdict(list)
    for e in events:
        by_probe[e["probe"]].append(e)
    for pid, meta in probe_meta.items():
        group = by_probe.get(pid, [])
        threads = Counter(e["tid"] for e in group)
        fields = {}
        transitions = Counter()
        previous = {}
        for field in SIGNAL_FIELDS:
            values = []
            for e in group:
                raw = e.get(field)
                if field.startswith("xmm"):
                    v = parse_hex(raw)
                    if v is not None:
                        values.append(f"{bits_to_float(v)}|{raw}")
                elif raw is not None:
                    values.append(raw)
            if not values:
                continue
            counts = Counter(values)
            distinct = len(counts)
            top = [{"value": v, "count": c} for v, c in counts.most_common(6)]
            changes = 0
            last = None
            for v in values:
                if last is not None and v != last:
                    changes += 1
                last = v
            fields[field] = {"distinct": distinct, "changes": changes,
                             "top": top, "first": values[0], "last": values[-1]}
        # Marker-window correlation uses UnrealProbe's coarse unix_s markers.
        in_window = 0
        windows = []
        for mark in marker_times:
            lo, hi = mark["unix_s"] - 0.25, mark["unix_s"] + 1.25
            hit = [e for e in group if lo <= e["unix"] <= hi]
            if hit:
                in_window += len(hit)
                windows.append({"label": mark.get("label"), "index": mark.get("index"),
                                "unix_s": mark["unix_s"], "count": len(hit),
                                "first_seq": hit[0]["seq"], "last_seq": hit[-1]["seq"]})
        summary = next((s for s in summaries if s.get("probe") == pid), None)
        probes[meta["name"]] = {
            "id": pid, "rva": meta.get("rva"), "kind": meta.get("kind"),
            "events": len(group),
            "events_per_second": round(len(group) / trace["duration_s"], 3) if trace["duration_s"] > 0 else None,
            "threads": dict(threads),
            "summary_total": summary.get("total") if summary else None,
            "summary_threads": summary.get("threads") if summary else None,
            "fields": fields,
            "marker_window_events": in_window,
            "marker_windows": windows,
        }
    return {"path": trace["path"], "schema": header.get("schema"),
            "pid": header.get("pid"), "module_base": header.get("module_base"),
            "duration_s": round(trace["duration_s"], 4),
            "events": len(events), "attempted": footer.get("attempted"),
            "dropped_capacity": footer.get("events_dropped_capacity"),
            "thread_count": footer.get("thread_count"),
            "probes": probes}


def load_markers(capture_path):
    if load_capture is None or capture_path is None:
        return [], []
    meta, events, footer = load_capture(capture_path)
    markers = []
    pawn_switches = []
    last_pawn = None
    for row in events:
        kind, d = row.get("kind"), row.get("data", {})
        if kind == "marker":
            markers.append({"label": d.get("label"), "index": d.get("index"),
                            "unix_s": row.get("unix_s")})
        elif kind == "sample":
            pawn = d.get("fields", {}).get("Pawn")
            if isinstance(pawn, str):
                if last_pawn is not None and pawn != last_pawn:
                    pawn_switches.append({"unix_s": row.get("unix_s"), "from": last_pawn, "to": pawn,
                                          "sample_index": d.get("sample_index")})
                last_pawn = pawn
    return markers, pawn_switches


def compare(summaries):
    names = list(summaries.keys())
    probe_names = sorted({p for s in summaries.values() for p in s["probes"]})
    comparison = {}
    for p in probe_names:
        row = {"scenarios": {}}
        for scen in names:
            item = summaries[scen]["probes"].get(p)
            if not item:
                row["scenarios"][scen] = None
                continue
            row["scenarios"][scen] = {
                "events": item["events"],
                "events_per_second": item["events_per_second"],
                "threads": len(item["threads"]),
                "marker_window_events": item["marker_window_events"],
                "field_changes": {k: v["changes"] for k, v in item["fields"].items()},
                "distinct": {k: v["distinct"] for k, v in item["fields"].items()},
            }
        # Which fields change more in switching than in baseline+movement?
        if "switching" in summaries and "baseline" in summaries:
            sw, bl = summaries["switching"]["probes"].get(p), summaries["baseline"]["probes"].get(p)
            if sw and bl:
                changed = []
                for field in SIGNAL_FIELDS:
                    a, b = sw["fields"].get(field), bl["fields"].get(field)
                    if not a or not b:
                        continue
                    if a["changes"] > b["changes"] or a["distinct"] > b["distinct"]:
                        changed.append(field)
                row["switch_sensitive_fields"] = changed
        comparison[p] = row
    return comparison


def analyze(traces, captures, out=None):
    """traces: dict[scenario] -> trace path; captures: dict[scenario] -> UnrealProbe capture path."""
    summaries = {}
    marker_info = {}
    for scen, path in traces.items():
        markers, switches = load_markers(captures.get(scen))
        marker_info[scen] = {"markers": markers, "pawn_switches": switches}
        trace = load_native_trace(path)
        summaries[scen] = summarize_trace(trace, markers)
    result = {"scenarios": summaries, "markers": marker_info,
              "comparison": compare(summaries)}
    if out:
        Path(out).write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return result


def parse(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--trace", action="append", default=[], metavar="SCENARIO=PATH",
                   help="native trace JSONL (repeat for multiple scenarios)")
    p.add_argument("--capture", action="append", default=[], metavar="SCENARIO=PATH",
                   help="matching UnrealProbe capture JSONL")
    p.add_argument("--out", type=Path)
    return p.parse_args(argv)


def main(argv=None):
    a = parse(argv)
    traces = {}
    for item in a.trace:
        if "=" not in item:
            raise SystemExit("--trace expects SCENARIO=PATH")
        name, path = item.split("=", 1)
        traces[name] = Path(path)
    captures = {}
    for item in a.capture:
        if "=" not in item:
            raise SystemExit("--capture expects SCENARIO=PATH")
        name, path = item.split("=", 1)
        captures[name] = Path(path)
    try:
        result = analyze(traces, captures, a.out)
    except (OSError, ValueError, KeyError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    if not a.out:
        print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())

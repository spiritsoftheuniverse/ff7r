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


def decode_transition_snapshot(hex_bytes, snap_off):
    """Decode the known Phase B transition structure offsets from a snapshot."""
    off = parse_hex(snap_off) if isinstance(snap_off, str) else snap_off
    if not isinstance(hex_bytes, str) or off != 0x90:
        return None
    try:
        raw = bytes.fromhex(hex_bytes)
    except ValueError:
        return None
    if len(raw) < 0x20:
        return None
    vals = {"flag_90": raw[0]}
    for i, off in enumerate((0x94, 0x98, 0x9c, 0xa0, 0xa4, 0xa8)):
        vals[f"f_{off:02x}"] = struct.unpack_from("<f", raw, off - 0x90)[0]
    vals["flag_ac"] = raw[0x1c]
    vals["flag_ad"] = raw[0x1d]
    vals["flag_ae"] = raw[0x1e]
    return vals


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
    inputs = [r for r in rows if r.get("kind") == "input"]
    if "input_events" in footer and footer["input_events"] != len(inputs):
        raise ValueError(f"{path}: input count mismatch")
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
            "events": events, "summaries": summaries, "inputs": inputs,
            "duration_s": (footer["end_qpc"] - header["start_qpc"]) / freq}


def summarize_trace(trace, marker_times=()):
    header, footer, events, summaries = (trace["header"], trace["footer"],
                                         trace["events"], trace["summaries"])
    probe_meta = {p["id"]: p for p in header.get("probes", [])}
    start_unix = ft_to_unix(header["start_utc_ft"])
    start_qpc = header["start_qpc"]
    qpc_freq = header["qpc_freq"]

    def marker_time(mark):
        nc = mark.get("native_clock")
        if isinstance(nc, dict) and isinstance(nc.get("qpc"), (int, float)):
            return start_unix + (nc["qpc"] - start_qpc) / qpc_freq, "native_clock_qpc"
        return mark.get("unix_s"), "unix_s_fallback"

    transition_events = []
    invocations = {}
    for e in events:
        if "snapshot" not in e:
            continue
        snap = decode_transition_snapshot(e.get("snapshot"), e.get("snap_off"))
        if snap is None:
            continue
        key = (e.get("tid"), e.get("invocation"))
        item = {"seq": e.get("seq"), "probe": e.get("probe"), "name": e.get("name"),
                "tid": e.get("tid"), "invocation": e.get("invocation"),
                "struct_ptr": e.get("struct_ptr"), "qpc": e.get("qpc"),
                "unix": e.get("unix"), **snap}
        transition_events.append(item)
        slot = invocations.setdefault(key, {"tid": e.get("tid"),
                                            "invocation": e.get("invocation"),
                                            "struct_ptr": e.get("struct_ptr"), "events": []})
        slot["events"].append(item)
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
            mtime, source = marker_time(mark)
            if mtime is None:
                continue
            # Native clock markers get a tight high-resolution window; coarse
            # fallback markers retain the original conservative window.
            if source == "native_clock_qpc":
                lo, hi = mtime - 0.25, mtime + 2.0
            else:
                lo, hi = mtime - 0.25, mtime + 1.25
            hit = [e for e in group if lo <= e["unix"] <= hi]
            if hit:
                in_window += len(hit)
                windows.append({"label": mark.get("label"), "index": mark.get("index"),
                                "unix_s": mark.get("unix_s"), "marker_unix": mtime,
                                "clock_source": source, "count": len(hit),
                                "first_seq": hit[0]["seq"], "last_seq": hit[-1]["seq"],
                                "first_delta_ms": round((hit[0]["unix"] - mtime) * 1000.0, 3),
                                "last_delta_ms": round((hit[-1]["unix"] - mtime) * 1000.0, 3)})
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
    triggered = bool(footer.get("triggered"))
    trigger_qpc = footer.get("trigger_qpc") or 0
    trigger_seq = footer.get("trigger_seq") or 0
    input_events = []
    for e in events:
        name = e.get("name", "")
        if not name.startswith("set_leader_"):
            continue
        rcx = parse_hex(e.get("rcx")) or 0
        rdx = parse_hex(e.get("rdx")) or 0
        r8 = parse_hex(e.get("r8")) or 0
        r9 = parse_hex(e.get("r9")) or 0
        item = {"seq": e.get("seq"), "probe": e.get("probe"), "name": name,
                "tid": e.get("tid"), "invocation": e.get("invocation"),
                "qpc": e.get("qpc"), "unix": e.get("unix"),
                "delta_ms": round((e.get("qpc", 0) - trigger_qpc) * 1000.0 / qpc_freq, 4)
                if triggered and trigger_qpc else None,
                "rcx": e.get("rcx"), "rdx": e.get("rdx"),
                "r8": e.get("r8"), "r9": e.get("r9")}
        if name in ("set_leader_wrapper_call_native", "set_leader_native_entry"):
            item["requested_leader"] = rcx & 0xFF
            item["bIsInputTrigered"] = bool(rdx & 0xFF)
            item["bForce"] = bool(r8 & 0xFF)
        elif name == "set_leader_core_call":
            item["party_singleton"] = e.get("rcx")
            item["requested_actor"] = e.get("rdx")
            item["bIsInputTrigered"] = bool(r8 & 0xFF)
            item["bForce"] = bool(r9 & 0xFF)
            snap = decode_transition_snapshot(e.get("snapshot"), e.get("snap_off"))
            # Here snapshot offset is 0x150 (not the transition 0x90 layout).
            off = parse_hex(e.get("snap_off")) if isinstance(e.get("snap_off"), str) else e.get("snap_off")
            if off == 0x150 and isinstance(e.get("snapshot"), str):
                try:
                    raw = bytes.fromhex(e["snapshot"])
                    if raw:
                        item["original_leader"] = raw[0]
                        item["party_150_hex"] = e["snapshot"]
                except ValueError:
                    pass
        elif name == "set_leader_ufunction_entry":
            item["ufunction_context"] = e.get("rcx")
            item["fframe_ptr"] = e.get("rdx")
            item["result_ptr"] = e.get("r8")
        input_events.append(item)

    leader_sequences = {}
    for item in input_events:
        key = (item.get("tid"), item.get("invocation"))
        seq = leader_sequences.setdefault(key, {"tid": item.get("tid"),
                                                "invocation": item.get("invocation"),
                                                "events": []})
        seq["events"].append(item)
    for seq in leader_sequences.values():
        seq["events"].sort(key=lambda x: x.get("qpc") or 0)
        by_name = defaultdict(list)
        for ev in seq["events"]:
            by_name[ev["name"]].append(ev)
        native = (by_name.get("set_leader_native_entry") or by_name.get("set_leader_wrapper_call_native") or [None])[0]
        if native:
            seq["requested_leader"] = native.get("requested_leader")
            seq["bIsInputTrigered"] = native.get("bIsInputTrigered")
            seq["bForce"] = native.get("bForce")
            seq["dispatch_qpc"] = native.get("qpc")
            seq["dispatch_unix"] = native.get("unix")
            seq["dispatch_delta_ms"] = native.get("delta_ms")
        core = (by_name.get("set_leader_core_call") or [None])[0]
        if core:
            seq["original_leader"] = core.get("original_leader")
            seq["requested_actor"] = core.get("requested_actor")
            seq["core_delta_ms"] = core.get("delta_ms")
        # Camera anchors inside the same invocation/thread.
        cam_names = ("transition_func_entry", "transition_pre_init", "transition_post_init",
                     "transition_param_94_read", "transition_param_a0_read",
                     "transition_fma_z_result", "transition_fma_vec_result")
        cam_events = []
        for ev in events:
            if ev.get("name") in cam_names and ev.get("tid") == seq["tid"] and ev.get("invocation") == seq["invocation"]:
                cam_events.append({"name": ev.get("name"), "qpc": ev.get("qpc"),
                                   "unix": ev.get("unix"),
                                   "delta_ms": round((ev.get("qpc", 0) - trigger_qpc) * 1000.0 / qpc_freq, 4)
                                   if triggered and trigger_qpc else None})
        cam_events.sort(key=lambda x: x.get("qpc") or 0)
        seq["camera_events"] = cam_events
        if cam_events and native:
            seq["camera_init_delta_ms_from_dispatch"] = round(
                (cam_events[0]["qpc"] - native["qpc"]) * 1000.0 / qpc_freq, 4)
            seq["camera_last_delta_ms_from_dispatch"] = round(
                (cam_events[-1]["qpc"] - native["qpc"]) * 1000.0 / qpc_freq, 4)

    transition_pairs = []
    for slot in invocations.values():
        pre = next((x for x in slot["events"] if x["name"] == "transition_pre_init"), None)
        post = next((x for x in slot["events"] if x["name"] == "transition_post_init"), None)
        if not (pre and post):
            continue
        deltas = {}
        for key in ("flag_90", "f_94", "f_98", "f_9c", "f_a0", "f_a4", "f_a8",
                    "flag_ac", "flag_ad", "flag_ae"):
            if isinstance(pre.get(key), (int, float)) and isinstance(post.get(key), (int, float)):
                deltas[key] = round(post[key] - pre[key], 7)
        transition_pairs.append({
            "tid": slot["tid"], "invocation": slot["invocation"],
            "struct_ptr": slot["struct_ptr"], "pre_seq": pre["seq"], "post_seq": post["seq"],
            "pre_unix": pre["unix"], "post_unix": post["unix"],
            "duration_ms": round((post["unix"] - pre["unix"]) * 1000.0, 4),
            "pre": pre, "post": post, "delta": deltas,
        })
    return {"path": trace["path"], "schema": header.get("schema"),
            "pid": header.get("pid"), "module_base": header.get("module_base"),
            "profile": header.get("profile"),
            "duration_s": round(trace["duration_s"], 4),
            "events": len(events), "attempted": footer.get("attempted"),
            "dropped_capacity": footer.get("events_dropped_capacity"),
            "triggered": triggered, "trigger_qpc": trigger_qpc,
            "trigger_seq": trigger_seq,
            "trigger_probe": footer.get("trigger_probe"),
            "pre_trigger_capacity": footer.get("pre_trigger_capacity"),
            "pre_trigger_events_kept": footer.get("pre_trigger_events_kept"),
            "pre_trigger_dropped": footer.get("pre_trigger_dropped"),
            "input_events": input_events,
            "leader_sequences": list(leader_sequences.values()),
            "thread_count": footer.get("thread_count"),
            "transition_events": transition_events,
            "transition_invocations": list(invocations.values()),
            "transition_pairs": transition_pairs,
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
                            "unix_s": row.get("unix_s"),
                            "native_clock": d.get("native_clock")})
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

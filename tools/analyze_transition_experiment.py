"""Correlate Phase B native transition traces with UnrealProbe camera captures.

Reports per-switch transition duration, camera convergence/settling time,
overshoot and the measured camera trajectory using shared QPC markers.
Standard library only.
"""
import argparse
from collections import defaultdict
import json
import math
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
try:
    from analyze_capture import load_capture
except Exception:  # pragma: no cover
    load_capture = None

FILETIME_UNIX_EPOCH = 116444736000000000


def f32(bits):
    return struct.unpack("<f", struct.pack("<I", int(bits, 16) & 0xFFFFFFFF))[0]


def decode_snapshot(row):
    raw = row.get("snapshot")
    off = row.get("snap_off")
    if not raw or off not in ("0x90", 0x90):
        return None
    b = bytes.fromhex(raw)
    if len(b) < 0x20:
        return None
    vals = {"flag_90": b[0]}
    for x in (0x94, 0x98, 0x9C, 0xA0, 0xA4, 0xA8):
        vals[f"f_{x:02x}"] = struct.unpack_from("<f", b, x - 0x90)[0]
    vals["flag_ac"], vals["flag_ad"], vals["flag_ae"] = b[0x1C], b[0x1D], b[0x1E]
    return vals


def alpha_from_sin(sin_value):
    """sin_value = -cos(2*pi*alpha); return a in [0, 0.5] (ambiguous side)."""
    x = max(-1.0, min(1.0, -sin_value))
    return math.acos(x) / (2.0 * math.pi)


def parse_trace(path):
    rows = [json.loads(line) for line in Path(path).read_text(encoding="utf-8").splitlines() if line.strip()]
    header, footer = rows[0], rows[-1]
    events = [r for r in rows if r.get("kind") == "event"]
    return header, events, footer


def extract_transitions(events, header):
    freq = header["qpc_freq"]
    invocations = []
    current = None
    for e in events:
        if e.get("name") != "transition_func_entry":
            continue
        if current is None or e.get("invocation") != current["id"] or e.get("tid") != current["tid"]:
            current = {"id": e.get("invocation"), "tid": e.get("tid"),
                       "struct_ptr": e.get("struct_ptr"), "events": []}
            invocations.append(current)
        current["events"].append(e)
    # Map all events into their invocation.
    by_inv = defaultdict(list)
    for e in events:
        by_inv[(e.get("tid"), e.get("invocation"))].append(e)
    starts = []
    for inv in invocations:
        snap = decode_snapshot(inv["events"][0])
        if snap is not None and snap["flag_90"] == 0:
            starts.append(inv)
    transitions = []
    for idx, start in enumerate(starts):
        start_seq = start["events"][0]["seq"]
        end_seq = starts[idx + 1]["events"][0]["seq"] if idx + 1 < len(starts) else 1 << 60
        group = [inv for inv in invocations if start_seq <= inv["events"][0]["seq"] < end_seq]
        if not group:
            continue
        samples = []
        for inv in group:
            evs = by_inv[(inv["tid"], inv["id"])]
            entry = next((e for e in evs if e.get("name") == "transition_func_entry"), None)
            p94 = next((e for e in evs if e.get("name") == "transition_param_94_read"), None)
            zres = next((e for e in evs if e.get("name") == "transition_fma_z_result"), None)
            vres = next((e for e in evs if e.get("name") == "transition_fma_vec_result"), None)
            if not entry or not p94:
                continue
            samples.append({
                "qpc": entry["qpc"], "qpc_rel_ms": (entry["qpc"] - group[0]["events"][0]["qpc"]) / freq * 1000,
                "sin": f32(p94["xmm0_bits"]),
                "f_94": f32(zres["xmm2_bits"]) if zres else None,
                "f_a0_vec": f32(vres["xmm0_bits"]) if vres else None,
                "snapshot": decode_snapshot(p94),
            })
        if not samples:
            continue
        # Unwrap the sin ambiguity into the monotonic 0->1 alpha progress.
        alphas = []
        past_mid = False
        prev_a = 0.0
        for s in samples:
            a = alpha_from_sin(s["sin"])
            if not past_mid and a < prev_a - 0.0005 and prev_a > 0.30:
                past_mid = True
            progress = 1.0 - a if past_mid else a
            alphas.append(progress)
            prev_a = a
        dts = [samples[i + 1]["qpc"] - samples[i]["qpc"] for i in range(len(samples) - 1)]
        median_dt = sorted(dts)[len(dts) // 2] if dts else 0
        active_ms = (samples[-1]["qpc"] - samples[0]["qpc"]) / freq * 1000
        duration_ms = active_ms + (median_dt / freq * 1000 if dts else 0.0)
        transitions.append({
            "index": idx + 1, "tid": group[0]["tid"], "struct_ptr": group[0]["struct_ptr"],
            "start_qpc": samples[0]["qpc"],
            "active_span_ms": round(active_ms, 2),
            "duration_estimate_ms": round(duration_ms, 2),
            "invocations": len(samples),
            "alpha_start": round(alphas[0], 4), "alpha_end": round(alphas[-1], 4),
            "f_94_final": samples[-1]["f_94"], "f_a0_vec_final": samples[-1]["f_a0_vec"],
            "alpha_trajectory": [{"t_ms": round(s["qpc_rel_ms"], 2), "alpha": round(a, 5)}
                                 for s, a in zip(samples, alphas)],
        })
    return transitions


def extract_capture(path):
    meta, events, footer = load_capture(path)
    camera_samples = []
    markers = []
    last_pawn = None
    for row in events:
        kind, d = row["kind"], row["data"]
        if kind == "sample" and d.get("requested_class") == "EndPlayerCameraManager":
            fields = d.get("fields", {})
            try:
                pos = [float(fields[f"CameraCachePrivate.POV.Location.{a}"]) for a in "XYZ"]
                rot = [float(fields[f"CameraCachePrivate.POV.Rotation.{a}"]) for a in ("Pitch", "Yaw", "Roll")]
            except (KeyError, TypeError, ValueError):
                continue
            if all(math.isfinite(v) for v in pos + rot):
                camera_samples.append({"sample_index": d.get("sample_index"), "pos": pos, "rot": rot,
                                       "seq": row.get("seq")})
        elif kind == "marker" and d.get("label") == "pawn_change":
            markers.append({"seq": row.get("seq"), "sample_index": d.get("sample_index"),
                            "from": d.get("from"), "to": d.get("to"),
                            "native_clock": d.get("native_clock")})
        if kind == "sample" and d.get("requested_class") == "EndPlayerControllerBP_C":
            pawn = d.get("fields", {}).get("Pawn")
            if isinstance(pawn, str):
                last_pawn = pawn
    camera_samples.sort(key=lambda x: (x["sample_index"] if isinstance(x["sample_index"], int) else -1))
    markers.sort(key=lambda x: x["seq"])
    return meta, camera_samples, markers


def dist(a, b):
    return math.sqrt(sum((x - y) ** 2 for x, y in zip(a, b)))


def camera_metrics(samples, marker, next_marker, interval_ms, qpc_freq):
    si = marker.get("sample_index")
    if not isinstance(si, int):
        return None
    end_si = next_marker.get("sample_index") if isinstance(next_marker, dict) else None
    window = []
    for s in samples:
        idx = s.get("sample_index")
        if not isinstance(idx, int) or idx < si:
            continue
        if isinstance(end_si, int) and idx >= end_si:
            break
        if idx - si > int((2.5 / (interval_ms / 1000.0))):
            break
        t_ms = (idx - si) * interval_ms
        window.append((t_ms, s["pos"]))
    if len(window) < 4:
        return None
    start, final = window[0][1], window[-1][1]
    total = dist(start, final)
    if total < 1e-3:
        return {"samples": len(window), "camera_distance": 0.0,
                "settling_ms": None, "overshoot_ratio": 0.0,
                "trajectory": [{"t_ms": t, "pos": p} for t, p in window]}
    direction = [(final[i] - start[i]) / total for i in range(3)]
    dists = [dist(p, final) for _, p in window]
    threshold = max(0.5, total * 0.01)
    settling = None
    for i in range(len(window)):
        if dists[i] <= threshold and all(d <= threshold for d in dists[i:]):
            settling = window[i][0]
            break
    max_proj = max(sum((p[k] - start[k]) * direction[k] for k in range(3)) for _, p in window)
    overshoot = max(0.0, max_proj - total)
    # Keep trajectory bounded while preserving shape.
    step = max(1, len(window) // 40)
    traj = [{"t_ms": window[i][0], "pos": [round(v, 3) for v in window[i][1]]}
            for i in list(range(0, len(window), step)) + [len(window) - 1]]
    return {"samples": len(window), "camera_distance": round(total, 3),
            "settling_ms": settling, "settling_threshold": round(threshold, 3),
            "overshoot_distance": round(overshoot, 3),
            "overshoot_ratio": round(overshoot / total, 5),
            "final_pos": [round(v, 3) for v in final],
            "trajectory": traj}


def analyze(trace_path, capture_path=None):
    header, events, footer = parse_trace(trace_path)
    transitions = extract_transitions(events, header)
    result = {"trace": str(trace_path), "pid": header.get("pid"),
              "profile": header.get("profile"), "events": footer.get("events_written"),
              "dropped": footer.get("events_dropped_capacity"),
              "transition_count": len(transitions), "transitions": transitions}
    if capture_path:
        meta, samples, markers = extract_capture(capture_path)
        interval_ms = meta.get("interval_ms") or meta.get("sample_interval_ms") or 16
        freq = header["qpc_freq"]
        switches = []
        for i, m in enumerate(markers):
            nc = m.get("native_clock") or {}
            qpc = nc.get("qpc")
            matched = None
            if isinstance(qpc, (int, float)):
                candidates = [t for t in transitions if t["index"] not in [x.get("transition_index") for x in switches]]
                if candidates:
                    best = min(candidates, key=lambda t: abs(t["start_qpc"] - qpc))
                    if abs(best["start_qpc"] - qpc) / freq <= 0.75:
                        matched = best
            cm = camera_metrics(samples, m, markers[i + 1] if i + 1 < len(markers) else None,
                                interval_ms, freq)
            switches.append({"index": i + 1, "from": m.get("from"), "to": m.get("to"),
                             "qpc": qpc, "sample_index": m.get("sample_index"),
                             "transition_index": matched["index"] if matched else None,
                             "pawn_to_transition_ms": round((matched["start_qpc"] - qpc) / freq * 1000, 2) if matched and isinstance(qpc, (int, float)) else None,
                             "transition_duration_ms": matched["duration_estimate_ms"] if matched else None,
                             "camera": cm})
        result["capture"] = str(capture_path)
        result["switches"] = switches
        # Equivalent switches at similar camera travel distances can be compared by grouping.
        groups = []
        for sw in switches:
            if not sw.get("camera"):
                continue
            d = sw["camera"]["camera_distance"]
            groups.append({"switch": sw["index"], "from": sw["from"], "to": sw["to"],
                           "camera_distance": d,
                           "transition_duration_ms": sw.get("transition_duration_ms"),
                           "settling_ms": sw["camera"].get("settling_ms"),
                           "overshoot_ratio": sw["camera"].get("overshoot_ratio")})
        result["comparison"] = groups
    return result


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--trace", type=Path, required=True)
    p.add_argument("--capture", type=Path)
    p.add_argument("--out", type=Path)
    a = p.parse_args(argv)
    try:
        res = analyze(a.trace, a.capture)
        text = json.dumps(res, indent=2, sort_keys=True) + "\n"
        if a.out:
            a.out.write_text(text, encoding="utf-8")
        else:
            print(text, end="")
        return 0
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())

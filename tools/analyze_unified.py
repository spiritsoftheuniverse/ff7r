"""Read a matching F8 capture pair, correlate input, camera and pawn events offline."""
import argparse
from collections import Counter
import json
from pathlib import Path
from analyze_native_trace import load_native_trace, summarize_trace, load_markers
from analyze_capture import load_capture

def report(capture, native):
    meta, rows, footer = load_capture(capture)
    trace = load_native_trace(native)
    h = trace["header"]
    if h.get("profile") != "unified":
        raise ValueError("not a unified capture")
    if Path(native).stem != "native_" + meta["capture_id"]:
        raise ValueError("capture IDs do not match")
    markers, _ = load_markers(capture)
    valid = lambda c: (isinstance(c, dict) and c.get("pid") == h["pid"]
                       and c.get("qpc_freq") == h["qpc_freq"]
                       and h["start_qpc"] <= c.get("qpc", 0) <= trace["footer"]["end_qpc"])
    synced = [m for m in markers if valid(m.get("native_clock"))]
    freq = h["qpc_freq"]
    edges, prior = [], {}
    for event in sorted(trace["inputs"], key=lambda i: i["qpc"]):
        pad, buttons = event["pad"], event["buttons"]
        previous = prior.get(pad)
        prior[pad] = buttons if event["connected"] else None
        if previous is None or not event["connected"]:
            continue
        for name, mask in (("left", 4), ("right", 8)):
            if (buttons & mask) and not (previous & mask):
                edges.append({"direction": name, "pad": pad, "qpc": event["qpc"]})
    switches = []
    for m in synced:
        if m["label"] != "pawn_change":
            continue
        q = m["native_clock"]["qpc"]
        near = [i for i in edges if 0 <= q-i["qpc"] <= freq]
        hits = Counter(e["name"] for e in trace["events"]
                       if q-freq//4 <= e["qpc"] <= q+freq*2)
        switches.append({"marker": m, "preceding_dpad_presses": near,
                         "native_hits_minus_250ms_plus_2s": dict(hits)})
    samples = sum(r.get("kind") == "sample" for r in rows)
    synced_samples = sum(r.get("kind") == "sample" and valid(r.get("data", {}).get("native_clock")) for r in rows)
    return {"capture_id": meta["capture_id"], "pid": h["pid"], "samples": samples,
            "synchronized_samples": synced_samples, "lua_footer": footer,
            "native_footer": trace["footer"], "dpad_press_edges": edges,
            "switches": switches, "unmatched_markers": len(markers)-len(synced),
            "raw_candidate_snapshots": sum("unverified_candidate_hex" in e for e in trace["events"]),
            "native_analysis": summarize_trace(trace, synced),
            "note": "Temporal correlation is not proof of causality; XInput polling can miss short presses; candidate bytes are not verified fields."}

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("capture", type=Path)
    p.add_argument("--out", type=Path)
    a = p.parse_args()
    native = a.capture.with_name(a.capture.name.replace("capture_", "native_", 1))
    result = report(a.capture, native)
    out = a.out or a.capture.with_name(a.capture.stem + "_report.json")
    out.write_text(json.dumps(result, indent=2, allow_nan=False) + "\n", encoding="utf-8")
    print(out)

if __name__ == "__main__":
    main()

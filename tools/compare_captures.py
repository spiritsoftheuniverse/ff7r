"""Compare hook counts and sampled numeric ranges. Does not infer real-time latency."""
import argparse
import json
from pathlib import Path
from analyze_capture import summarize


def compare(a, b):
    left, right = summarize(a), summarize(b)
    ca, cb = left["hook_counts"], right["hook_counts"]
    return {"a": str(a), "b": str(b), "profile_a": left["metadata"].get("profile"),
            "profile_b": right["metadata"].get("profile"),
            "footer_a": left["footer"], "footer_b": right["footer"],
            "hook_counts": {k: {"a": ca.get(k, 0), "b": cb.get(k, 0),
                                "delta": cb.get(k, 0)-ca.get(k, 0)} for k in sorted(ca.keys() | cb.keys())},
            "samples_a": left["samples"], "samples_b": right["samples"],
            "markers_a": left["markers"], "markers_b": right["markers"],
            "missing_a": left["missing_fields"], "missing_b": right["missing_fields"]}


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("a", type=Path)
    p.add_argument("b", type=Path)
    p.add_argument("--out", type=Path)
    args = p.parse_args()
    try:
        result = json.dumps(compare(args.a, args.b), indent=2, ensure_ascii=False)
        if args.out:
            args.out.write_text(result + "\n", encoding="utf-8")
        else:
            print(result)
    except (OSError, ValueError) as e:
        p.exit(1, f"{e}\n")

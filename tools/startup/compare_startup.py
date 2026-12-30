"""Compare multiple RebirthStartupProbe runs across startup scenarios.

Scenario dimensions (never conflated):
  * installed mod configuration (actual, detected)
  * cache condition (requested label; unknown unless recorded)
  * probe configuration (effective: external_only vs external_plus_ue4ss)

Median/min/max are reported per group; groups with fewer than --min-runs (default 3)
are flagged as insufficient for performance conclusions.
"""
from __future__ import annotations

import argparse
import json
import random
import statistics
from collections import Counter, defaultdict
from pathlib import Path

from .schema import read_json
from .analyze_startup import analyze_run


def load_runs(paths: list[str]) -> list[Path]:
    runs = []
    for p in paths:
        p = Path(p)
        if not p.exists():
            continue
        if (p / "manifest.json").exists():
            runs.append(p.resolve())
        elif p.is_dir():
            for c in sorted(p.iterdir()):
                if c.is_dir() and (c / "manifest.json").exists() and (c / "summary.json").exists():
                    runs.append(c.resolve())
    seen = set()
    out = []
    for r in runs:
        if r not in seen:
            seen.add(r)
            out.append(r)
    return out


def extract(run_dir: Path) -> dict:
    summary = read_json(run_dir / "summary.json")
    if not isinstance(summary, dict) or "metrics" not in summary:
        summary = analyze_run(run_dir, quiet=True)
    manifest = read_json(run_dir / "manifest.json", {}) or {}
    actual = (summary.get("installed_configuration_actual") or {})
    req = summary.get("scenario_requested") or (manifest.get("scenario") or {}).get("requested") or {}
    dims = {
        "mod_configuration_actual": actual.get("classification") or "unknown",
        "cache_condition_requested": req.get("cache_condition") or "unknown",
        "probe_configuration_effective": actual.get("probe_configuration_effective") or "unknown",
    }
    ms = summary.get("milestones") or {}
    milestones = {k: (v.get("t_ms_from_s00") if v.get("status") == "resolved" else None) for k, v in ms.items()}
    metrics = summary.get("metrics") or {}
    black = (metrics.get("black_screen") or {}).get("observed_black_ms")
    ready = (metrics.get("menu_readiness") or {}).get("time_from_process_creation_ms")
    mo = summary.get("mod_overhead") or {}
    file_summary = summary.get("file_io_summary") or {}
    etw_loss = summary.get("etw_event_loss") or {}
    hs = summary.get("top_cpu_hotspots") or []
    blockers = summary.get("top_blockers") or []
    return {
        "run_id": summary.get("run_id") or run_dir.name,
        "run_dir": str(run_dir),
        "status": summary.get("status"),
        "dimensions": dims,
        "total_observed_startup_ms": metrics.get("total_observed_startup_ms"),
        "black_screen_ms": black,
        "menu_readiness_ms": ready,
        "milestones_ms": milestones,
        "phase_durations_ms": {k: v.get("duration_ms") for k, v in (metrics.get("phase_durations_ms") or {}).items()},
        "ue4ss_window_ms": mo.get("ue4ss_first_log_to_game_thread_dispatch_ms"),
        "ue4ss_signature_window_ms": mo.get("ue4ss_signature_and_setup_window_ms"),
        "mod_gaps_ms": {m.get("mod"): m.get("log_gap_ms_upper_bound") for m in (mo.get("per_mod") or [])},
        "file_read_bytes": file_summary.get("read_bytes"),
        "file_read_ops": file_summary.get("read_ops"),
        "file_creates": file_summary.get("file_creates"),
        "slow_disk_ms_top": [b.get("duration_ms") for b in blockers if b.get("kind") == "etw_diskio"][:5],
        "blockers": [{"label": b.get("label"), "kind": b.get("kind"), "duration_ms": b.get("duration_ms")} for b in blockers[:10]],
        "top_hotspots": [{"label": h.get("function_label"), "rva": h.get("function_rva"),
                          "inclusive_pct": h.get("inclusive_pct"), "exclusive_pct": h.get("exclusive_pct")} for h in hs[:15]],
        "etw_events_lost": etw_loss.get("events_lost"),
        "events_lost_known": etw_loss.get("events_lost") is not None,
        "etw_available": bool((summary.get("artifacts") or {}).get("etw_events")),
        "unresolved_count": len(summary.get("unresolved") or []),
        "evidence_gaps": summary.get("evidence_gaps") or [],
        "installed_configuration_actual": actual,
    }


def stats(vals):
    v = [x for x in vals if isinstance(x, (int, float))]
    if not v:
        return None
    return {"n": len(v), "median": round(statistics.median(v), 3), "min": round(min(v), 3),
            "max": round(max(v), 3), "spread": round(max(v) - min(v), 3)}


def group_key(r):
    d = r["dimensions"]
    return f"mods={d['mod_configuration_actual']}|cache={d['cache_condition_requested']}|probe={d['probe_configuration_effective']}"


def compare(run_dirs: list[Path], min_runs: int = 3, baseline_id: str | None = None):
    runs = [extract(r) for r in run_dirs]
    groups = defaultdict(list)
    for r in runs:
        groups[group_key(r)].append(r)
    group_reports = {}
    for g, rs in sorted(groups.items()):
        milestones = {}
        all_ms = sorted({k for r in rs for k in (r["milestones_ms"] or {})})
        for mid in all_ms:
            s = stats([(r["milestones_ms"] or {}).get(mid) for r in rs])
            if s:
                milestones[mid] = s
        phases = {}
        all_ph = sorted({k for r in rs for k in (r["phase_durations_ms"] or {})})
        for ph in all_ph:
            s = stats([(r["phase_durations_ms"] or {}).get(ph) for r in rs])
            if s:
                phases[ph] = s
        mod_gaps = {}
        for r in rs:
            for mod, gap in (r.get("mod_gaps_ms") or {}).items():
                if gap is not None:
                    mod_gaps.setdefault(mod, []).append(gap)
        hotspots = Counter()
        hotspot_pct = defaultdict(list)
        for r in rs:
            for h in r.get("top_hotspots") or []:
                hotspots[h["label"]] += 1
                if h.get("inclusive_pct") is not None:
                    hotspot_pct[h["label"]].append(h["inclusive_pct"])
        group_reports[g] = {
            "group_key": g,
            "dimensions": rs[0]["dimensions"],
            "run_count": len(rs),
            "sufficient_for_conclusion": len(rs) >= min_runs,
            "warning": (None if len(rs) >= min_runs else
                        f"only {len(rs)} run(s); at least {min_runs} comparable runs required before drawing conclusions"),
            "run_ids": [r["run_id"] for r in rs],
            "runs_with_etw": sum(1 for r in rs if r["etw_available"]),
            "total_observed_startup_ms": stats([r["total_observed_startup_ms"] for r in rs]),
            "black_screen_ms": stats([r["black_screen_ms"] for r in rs]),
            "menu_readiness_ms": stats([r["menu_readiness_ms"] for r in rs]),
            "ue4ss_window_ms": stats([r["ue4ss_window_ms"] for r in rs]),
            "ue4ss_signature_window_ms": stats([r["ue4ss_signature_window_ms"] for r in rs]),
            "file_read_bytes": stats([r["file_read_bytes"] for r in rs]),
            "file_read_ops": stats([r["file_read_ops"] for r in rs]),
            "events_lost_values": [r["etw_events_lost"] for r in rs],
            "milestones_ms": milestones,
            "phase_durations_ms": phases,
            "mod_gaps_ms": {m: stats(v) for m, v in sorted(mod_gaps.items())},
            "top_hotspots_by_frequency": [{"label": l, "appearances": c,
                                           "median_inclusive_pct": round(statistics.median(hotspot_pct[l]), 3) if hotspot_pct[l] else None}
                                          for l, c in hotspots.most_common(20)],
            "unresolved_counts": [r["unresolved_count"] for r in rs],
        }
    # Comparisons between groups (baseline: explicit id's group or first group)
    base_group = None
    if baseline_id:
        for g, gr in group_reports.items():
            if baseline_id in gr["run_ids"]:
                base_group = g
                break
    if base_group is None and group_reports:
        base_group = sorted(group_reports, key=lambda g: (not group_reports[g]["sufficient_for_conclusion"], g))[0]
    deltas = []
    if base_group:
        b = group_reports[base_group]
        for g, gr in group_reports.items():
            if g == base_group:
                continue
            d = {"baseline_group": base_group, "comparison_group": g,
                 "comparable": bool(b["sufficient_for_conclusion"] and gr["sufficient_for_conclusion"]),
                 "warning": (None if b["sufficient_for_conclusion"] and gr["sufficient_for_conclusion"] else
                             "insufficient runs in baseline or comparison group; deltas are descriptive only"),
                 "metrics": {}}
            for metric in ("total_observed_startup_ms", "black_screen_ms", "menu_readiness_ms",
                           "ue4ss_window_ms", "ue4ss_signature_window_ms", "file_read_bytes", "file_read_ops"):
                bs, cs = b.get(metric), gr.get(metric)
                if bs and cs:
                    d["metrics"][metric] = {"baseline_median": bs["median"], "comparison_median": cs["median"],
                                            "delta_ms_or_units": round(cs["median"] - bs["median"], 3),
                                            "delta_pct": round(100.0 * (cs["median"] - bs["median"]) / bs["median"], 2)
                                            if bs["median"] else None}
            for mid in sorted(set(b["milestones_ms"]) | set(gr["milestones_ms"])):
                bs, cs = b["milestones_ms"].get(mid), gr["milestones_ms"].get(mid)
                if bs and cs:
                    d["metrics"].setdefault("milestones_delta_ms", {})[mid] = {
                        "baseline_median": bs["median"], "comparison_median": cs["median"],
                        "delta_ms": round(cs["median"] - bs["median"], 3)}
            deltas.append(d)
    report = {
        "schema_version": 1,
        "run_count": len(runs),
        "min_runs_for_conclusion": min_runs,
        "groups": group_reports,
        "baseline_group": base_group,
        "comparisons": deltas,
        "runs": runs,
        "notes": [
            "Groups use detected mod configuration, requested cache condition and effective probe configuration",
            "Scenario labels are recorded, never trusted over actual installed configuration",
            "Candidates/deltas require at least min_runs comparable runs; insufficient groups are flagged",
            "No caches, saves, config or mods are modified by comparison",
        ],
    }
    return report


def render_markdown(report: dict) -> str:
    L = ["# RebirthStartupProbe — Comparison Report", ""]
    L.append(f"- Runs compared: {report['run_count']} (minimum per group for conclusions: {report['min_runs_for_conclusion']})")
    L.append(f"- Baseline group: `{report['baseline_group']}`")
    L.append("")
    L.append("## Scenario groups")
    L.append("")
    L.append("| Group | Runs | ETW runs | Sufficient | Total startup median | Black median | Readiness median | UE4SS window median |")
    L.append("|---|---:|---:|---|---:|---:|---:|---:|")
    for g, gr in report["groups"].items():
        def med(k):
            s = gr.get(k)
            return "n/a" if not s else f"{s['median']} ms ({s['min']}–{s['max']})"
        L.append(f"| `{g}` | {gr['run_count']} | {gr['runs_with_etw']} | {gr['sufficient_for_conclusion']} | "
                 f"{med('total_observed_startup_ms')} | {med('black_screen_ms')} | {med('menu_readiness_ms')} | {med('ue4ss_window_ms')} |")
    for g, gr in report["groups"].items():
        if gr.get("warning"):
            L.append(f"- `{g}`: **{gr['warning']}**")
    L.append("")
    L.append("## Milestone medians by group (ms from S00)")
    L.append("")
    for g, gr in report["groups"].items():
        L.append(f"### `{g}`")
        L.append("")
        if gr["milestones_ms"]:
            L.append("| Milestone | Median | Min | Max | n |")
            L.append("|---|---:|---:|---:|---:|")
            for mid, s in gr["milestones_ms"].items():
                L.append(f"| {mid} | {s['median']} | {s['min']} | {s['max']} | {s['n']} |")
        else:
            L.append("- no resolved milestones")
        L.append("")
    L.append("## Comparisons vs baseline")
    L.append("")
    if not report["comparisons"]:
        L.append("- no second group available")
    for c in report["comparisons"]:
        L.append(f"### `{c['baseline_group']}` -> `{c['comparison_group']}`")
        L.append(f"- comparable: {c['comparable']}" + (f" ({c['warning']})" if c.get("warning") else ""))
        for k, v in c["metrics"].items():
            if k == "milestones_delta_ms":
                for mid, dv in v.items():
                    L.append(f"  - {mid}: {dv['baseline_median']} -> {dv['comparison_median']} ms (Δ {dv['delta_ms']} ms)")
            else:
                L.append(f"  - {k}: {v['baseline_median']} -> {v['comparison_median']} (Δ {v['delta_ms_or_units']}, {v['delta_pct']}%)")
        L.append("")
    L.append("## Notes")
    for n in report["notes"]:
        L.append(f"- {n}")
    L.append("")
    return "\n".join(L)


def main(argv=None):
    p = argparse.ArgumentParser(description="Compare RebirthStartupProbe capture runs")
    p.add_argument("--runs", nargs="+", required=True, help="run directories or parent directories containing runs")
    p.add_argument("--out", default=None, help="output directory (default: <first run parent>/comparisons/<timestamp>)")
    p.add_argument("--min-runs", type=int, default=3)
    p.add_argument("--baseline", default=None, help="run id to use as baseline group")
    a = p.parse_args(argv)
    run_dirs = load_runs(a.runs)
    if not run_dirs:
        print("no runs found")
        return 2
    report = compare(run_dirs, min_runs=a.min_runs, baseline_id=a.baseline)
    if a.out:
        out = Path(a.out)
    else:
        out = run_dirs[0].parent / "comparisons" / ("compare-" + "".join(random.choice("0123456789abcdef") for _ in range(6)))
    out.mkdir(parents=True, exist_ok=True)
    (out / "comparison.json").write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    (out / "COMPARISON_REPORT.md").write_text(render_markdown(report), encoding="utf-8")
    print(f"Compared {report['run_count']} runs in {len(report['groups'])} group(s)")
    for g, gr in report["groups"].items():
        print(f"  {g}: n={gr['run_count']} sufficient={gr['sufficient_for_conclusion']}")
    print(f"Output: {out / 'COMPARISON_REPORT.md'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

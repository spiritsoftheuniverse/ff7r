"""External startup capture orchestrator for FF7 Rebirth.

Run through STARTUP_CAPTURE.ps1.  This module:
  1. records pre-launch state (fingerprint, mod inventory, environment),
  2. optionally refreshes the owned UE4SS milestone probe for this run,
  3. starts WPR (only if elevated, no unrelated session is active, profile validates),
  4. launches the game, samples process/thread counters and the game window,
  5. waits for probe-reported menu-object stability, a user-observed marker, or timeout,
  6. stops only the WPR session it started, extracts the ETL offline, and analyzes.

The orchestrator never modifies installed mods, caches, saves or config, never
cancels an unrelated WPR recording, and preserves partial output on failure.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import math
import os
import re
import shutil
import subprocess
import sys
import threading
import time
import traceback
from pathlib import Path

from .schema import (RUN_FILES, PROBE_VERSION, QPC_FREQ, QpcToUtc, append_jsonl, atomic_write_json,
                     empty_manifest, new_run_id, qpc_now, read_json, read_jsonl, utc_ns_to_iso)
from . import fingerprint as fp
from .process_sampler import (ProcessSampler, find_game_processes, process_creation_utc_ns, list_processes,
                              process_image_path, process_alive, describe_process)
from .window_observer import WindowObserver
from . import etw_extract

ROOT = Path(__file__).resolve().parents[2]
WPRP = Path(__file__).resolve().parent / "rebirth_startup.wprp"
DEFAULT_EXE = fp.DEFAULT_EXE
DEFAULT_STEAM_URI = fp.DEFAULT_STEAM_URI
WPR_PROFILE = "RebirthStartup"

STOP_TEXT = {
    "probe_menu_object_stable": "UE4SS probe reported stable menu object",
    "probe_menu_object_stable_and_screen_stable": "UE4SS probe reported stable menu object and window pixels are stable/non-black",
    "probe_menu_object_stable_window_unavailable": "UE4SS probe reported stable menu object; no valid window capture available",
    "user_observed": "manual completion marker (user-observed menu readiness)",
    "timeout": "capture timeout reached",
    "process_exit": "game process exited",
    "window_stable_nonblack": "window observer reported stable non-black frames",
    "probe_error": "probe reported an error",
    "ambiguous_instance": "another Rebirth instance was observed; refusing ambiguous capture",
    "premature_launch": "gameplay process was created before ETW/collectors were ready; refusing premature launch",
    "etw_unavailable": "required ETW collection could not be started; capture aborted before game launch",
}

CAPTURE_MODES = ("full", "etw_only", "etw_process_sampler", "etw_window_observer", "etw_probe")
PROBE_MOD_NAME = "RebirthStartupProbe"
PROBE_OWNER_MARKER = "spiritsoftheuniverse/ff7r:RebirthStartupProbe:v1"


class AmbiguousTargetError(RuntimeError):
    """Raised when the target process identity cannot be established uniquely."""


class PrematureLaunchError(RuntimeError):
    """Raised when a gameplay process predates the READY TO LAUNCH / ETW-ready timestamp."""


class ProbeIsolationError(RuntimeError):
    """Raised when the owned probe cannot be safely isolated or restored."""


def resolve_capture_components(args) -> dict:
    """Map a diagnostic capture mode to independently enabled collector components."""
    mode = getattr(args, "capture_mode", None) or "full"
    manual_launch = bool(getattr(args, "manual_launch", False))
    if mode not in CAPTURE_MODES:
        raise ValueError(f"unknown capture mode: {mode}")
    if mode == "full":
        return {
            "mode": mode,
            "etw": not bool(args.no_etw),
            "process_sampler": True,
            "window_observer": not bool(args.no_window_observe),
            "probe": args.probe_configuration in ("auto", "ue4ss"),
            "window_auto_stop": bool(args.window_auto_stop) and not manual_launch,
            "manual_readiness_required": (args.probe_configuration == "external_only") or manual_launch,
            "manual_launch": manual_launch,
        }
    if args.no_etw:
        raise ValueError("capture modes other than 'full' require ETW; remove --no-etw")
    window_observer = mode in ("etw_window_observer",) and not bool(args.no_window_observe)
    manual_required = mode in ("etw_only", "etw_process_sampler", "etw_window_observer")
    window_auto_stop = bool(args.window_auto_stop) and window_observer and not manual_launch
    if mode == "etw_window_observer" and args.window_auto_stop and window_observer and not manual_launch:
        manual_required = False
    if manual_launch:
        manual_required = True
        window_auto_stop = False
    return {
        "mode": mode,
        "etw": True,
        "process_sampler": mode in ("etw_process_sampler",),
        "window_observer": window_observer,
        "probe": mode in ("etw_probe",),
        "window_auto_stop": window_auto_stop,
        "manual_readiness_required": manual_required,
        "manual_launch": manual_launch,
    }


def _norm_path(p: str | None) -> str:
    return os.path.normcase(os.path.abspath(p)) if p else ""


REBIRTH_LAUNCHER_NAME = "ff7rebirth.exe"
STEAM_PROCESS_NAMES = ("steam.exe", "steamwebhelper.exe")


def _find_ambiguous_instances(exe: Path, target_pid: int | None = None) -> list[dict]:
    """Other live gameplay processes with the same executable name (identity ambiguity).

    The Steam bootstrap launcher (``ff7rebirth.exe``) is deliberately not counted
    here: it is a legitimate launcher ancestor, not a duplicate gameplay process.
    """
    exe_name = exe.name.lower()
    exe_path = _norm_path(str(exe))
    out = []
    for p in list_processes():
        if p["name"].lower() != exe_name:
            continue
        if target_pid is not None and int(p["pid"]) == int(target_pid):
            continue
        path = process_image_path(p["pid"])
        # If the image path cannot be read (process exiting/denied) still report
        # the name match: a same-named live process is ambiguous.
        if path is not None and _norm_path(path) != exe_path:
            continue
        out.append({"pid": p["pid"], "ppid": p["ppid"], "name": p["name"], "image_path": path})
    return out


def find_running_rebirth_processes(exe: Path) -> list[dict]:
    """All live Rebirth gameplay or launcher processes (preflight running check)."""
    names = {exe.name.lower(), REBIRTH_LAUNCHER_NAME}
    out = []
    for p in list_processes():
        if p["name"].lower() not in names:
            continue
        out.append({"pid": int(p["pid"]), "ppid": int(p["ppid"]), "name": p["name"],
                    "image_path": process_image_path(p["pid"])})
    return out


def resolve_process_ancestry(target_pid: int, snapshot: list[dict] | None = None,
                             max_depth: int = 16) -> list[dict]:
    """Walk parent links from target_pid upward using a process snapshot."""
    snap = list_processes() if snapshot is None else snapshot
    by_pid = {int(p["pid"]): p for p in snap}
    chain = []
    seen = set()
    cur = by_pid.get(int(target_pid))
    while cur is not None and int(cur["pid"]) not in seen and len(chain) < max_depth:
        rec = {"pid": int(cur["pid"]), "ppid": int(cur.get("ppid") or 0),
               "name": cur.get("name"), "threads": cur.get("threads")}
        rec["image_path"] = (cur.get("image_path") if "image_path" in cur
                             else process_image_path(rec["pid"]))
        chain.append(rec)
        seen.add(rec["pid"])
        ppid = rec["ppid"]
        if ppid in (0, 4):
            break
        cur = by_pid.get(ppid)
    return chain


def classify_launch_relationship(target_pid: int, exe_path: str, launch_mode: str,
                                 snapshot: list[dict] | None = None) -> dict:
    """Resolve target gameplay child, legitimate Steam/launcher ancestry and duplicates.

    Returns a structured relationship record; callers decide whether to refuse the
    capture.  Only gameplay processes (same executable name as the target, e.g.
    ``ff7rebirth_.exe``) other than target_pid are duplicate gameplay instances.
    The distinct Steam bootstrap ``ff7rebirth.exe`` and Steam processes are
    legitimate ancestors.
    """
    snap = list_processes() if snapshot is None else snapshot
    by_pid = {int(p["pid"]): p for p in snap}
    target_proc = by_pid.get(int(target_pid))
    chain = resolve_process_ancestry(int(target_pid), snap)
    gameplay_name = os.path.basename(exe_path).lower()
    expected_path = _norm_path(exe_path)
    target_node = chain[0] if chain else {
        "pid": int(target_pid), "ppid": int((target_proc or {}).get("ppid") or 0),
        "name": (target_proc or {}).get("name"), "image_path": process_image_path(int(target_pid)),
    }
    target_path = target_node.get("image_path")
    path_matches = bool(target_path) and _norm_path(target_path) == expected_path
    duplicate_gameplay = []
    for p in snap:
        if int(p["pid"]) == int(target_pid):
            continue
        if str(p.get("name") or "").lower() != gameplay_name:
            continue
        p_path = (p.get("image_path") if "image_path" in p else process_image_path(int(p["pid"])))
        duplicate_gameplay.append({
            "pid": int(p["pid"]), "ppid": int(p.get("ppid") or 0),
            "name": p.get("name"), "image_path": p_path,
        })
    launcher_processes = [n for n in chain[1:] if str(n.get("name") or "").lower() == REBIRTH_LAUNCHER_NAME]
    steam_ancestors = [n for n in chain[1:] if str(n.get("name") or "").lower() in STEAM_PROCESS_NAMES]
    return {
        "target": target_node,
        "gameplay_child": {"pid": int(target_pid), "name": target_node.get("name"),
                           "image_path": target_path},
        "process_chain": chain,
        "launcher_process": launcher_processes[0] if launcher_processes else None,
        "steam_ancestors": steam_ancestors,
        "steam_lineage_verified": bool(steam_ancestors),
        "launcher_relationship_resolved": bool(launcher_processes or steam_ancestors),
        "legitimate_launcher_present": bool(launcher_processes or steam_ancestors),
        "gameplay_image_path_matches_expected": path_matches,
        "expected_gameplay_path": exe_path,
        "duplicate_gameplay_instances": duplicate_gameplay,
        "duplicate_gameplay_instance_detected": bool(duplicate_gameplay),
        "launch_mode": launch_mode,
    }


def validate_launch_relationship(rel: dict, launch_mode: str) -> None:
    """Raise AmbiguousTargetError when identity/duplicates/Steam lineage are invalid."""
    if rel.get("duplicate_gameplay_instance_detected"):
        raise AmbiguousTargetError(
            "duplicate gameplay instances observed: " +
            ", ".join(f"pid={d['pid']} name={d['name']}" for d in rel["duplicate_gameplay_instances"]))
    if not rel.get("gameplay_image_path_matches_expected"):
        raise AmbiguousTargetError(
            f"gameplay executable identity mismatch: target={rel.get('gameplay_child')} expected={rel.get('expected_gameplay_path')}")
    if launch_mode in ("steam", "manual_launch") and not rel.get("steam_lineage_verified"):
        raise AmbiguousTargetError(
            "target gameplay process has no verifiable Steam/launcher ancestry: " +
            " -> ".join(f"{n['name']}({n['pid']})" for n in (rel.get("process_chain") or [])))

_print_lock = threading.Lock()
_log_file = None


def say(msg: str = ""):
    line = f"[{datetime.now().strftime('%H:%M:%S')}] {msg}" if msg else ""
    with _print_lock:
        try:
            print(line, flush=True)
        except Exception:
            pass
        if _log_file:
            try:
                _log_file.write(line + "\n")
                _log_file.flush()
            except Exception:
                pass


def run_cmd(args: list[str], timeout: float = 120.0) -> tuple[int, str, str]:
    try:
        r = subprocess.run(args, capture_output=True, timeout=timeout, check=False)
        out = r.stdout.decode("utf-8", "replace") if isinstance(r.stdout, bytes) else (r.stdout or "")
        err = r.stderr.decode("utf-8", "replace") if isinstance(r.stderr, bytes) else (r.stderr or "")
        return r.returncode, out, err
    except Exception as e:
        return -999, "", f"{type(e).__name__}: {e}"


def wpr_recording() -> tuple[bool, str]:
    rc, out, err = run_cmd(["wpr", "-status"], timeout=30)
    text = (out + "\n" + err).strip()
    low = text.lower()
    recording = ("is not recording" not in low) and ("recording" in low or "正在" in low)
    return (recording if rc == 0 else False), text


def wpr_profile_valid(profile_path: Path | None = None, profile_name: str | None = None) -> tuple[bool, str]:
    profile_path = Path(profile_path) if profile_path is not None else WPRP
    profile_name = profile_name or WPR_PROFILE
    if not profile_path.exists():
        return False, "wprp missing"
    rc, out, err = run_cmd(["wpr", "-profiledetails", f"{profile_path}!{profile_name}"], timeout=60)
    return rc == 0, ((out or "") + "\n" + (err or ""))


def generate_runtime_wprp(run_dir: Path, run_id: str, base_profile: Path | None = None) -> tuple[Path, str]:
    """Create a per-run WPR profile with unique profile and collector names.

    Unique names prevent a residual collector/profile from an interrupted earlier
    run from colliding with a new capture.  Ids inside the XML stay self-contained;
    only the externally visible profile/collector Names (and profile Id) change.
    """
    base = Path(base_profile) if base_profile is not None else WPRP
    text = base.read_text(encoding="utf-8")
    token = re.sub(r"[^A-Za-z0-9]", "", str(run_id))[-14:] or hashlib.sha256(str(run_id).encode()).hexdigest()[:8]
    profile_name = f"RebirthStartup{token}"
    replacements = [
        ('Name="RebirthStartup"', f'Name="{profile_name}"'),
        ('Name="RebirthStartup Kernel Logger"', f'Name="RebirthStartup Kernel Logger {token}"'),
        ('Name="RebirthStartup Event Collector"', f'Name="RebirthStartup Event Collector {token}"'),
        ('Id="RebirthStartup.Verbose.File"', f'Id="{profile_name}.Verbose.File"'),
    ]
    for old, new in replacements:
        if old not in text:
            raise RuntimeError(f"WPR profile template missing expected attribute: {old}")
        text = text.replace(old, new)
    out = Path(run_dir) / "capture_profile.wprp"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(text, encoding="utf-8")
    return out, profile_name


def parse_logman_sessions(text: str) -> list[dict]:
    """Parse `logman query -ets` lines into {name, status} records."""
    sessions = []
    for line in (text or "").splitlines():
        s = line.strip()
        if not s or s.startswith("Data Collector Set") or s.startswith("---") or s.startswith("The command"):
            continue
        m = re.match(r"^(.*?)\s+Trace\s+(Running|Stopped)\b", s)
        if m:
            sessions.append({"name": m.group(1).strip(), "status": m.group(2)})
    return sessions


def inspect_etw_sessions() -> dict:
    """Inspect active ETW sessions; identify any residual sessions from this tool's prefix."""
    rc, out, err = run_cmd(["logman", "query", "-ets"], timeout=30)
    sessions = parse_logman_sessions(out or "")
    ours = [s for s in sessions if s["name"].lower().startswith("rebirthstartup")]
    return {
        "query_returncode": rc,
        "session_count": len(sessions),
        "residual_rebirthstartup_sessions": ours,
        "sessions": sessions[:80],
        "query_error": ((err or "")[-500:] if rc != 0 else None),
    }


def stop_residual_own_etw_sessions(sessions: list[dict]) -> list[dict]:
    """Stop only residual ETW sessions whose names are in this tool's own prefix.

    Never touches unrelated system/vendor/Steam/other ETW sessions.
    """
    results = []
    for s in sessions:
        name = s.get("name") or ""
        if not name.lower().startswith("rebirthstartup"):
            continue
        rc, out, err = run_cmd(["logman", "stop", name, "-ets"], timeout=30)
        results.append({"name": name, "returncode": rc,
                        "output": ((out or "") + (err or ""))[-500:]})
    return results


def start_wpr_for_capture(run_dir: Path, run_id: str, manifest: dict, clock: QpcToUtc,
                          ts=None, say_fn=None) -> dict:
    """Validate/start WPR with unique profile names; abort on any failure.

    The caller decides whether ETW was required by the selected mode.  This helper
    never starts the game; on failure it returns abort=True with the complete WPR
    error text preserved in manifest and printed line-by-line to the console.
    """
    say_fn = say_fn or say
    wpr_info = manifest.setdefault("capture", {}).setdefault("wpr", {})
    wpr_info.setdefault("started", False)
    wpr_info.setdefault("owned_session", False)
    errors: list[str] = []
    # Unique runtime profile avoids residual collector/profile name collisions.
    try:
        runtime_profile, runtime_name = generate_runtime_wprp(Path(run_dir), run_id)
    except Exception as e:
        msg = f"failed to generate runtime WPR profile: {type(e).__name__}: {e}"
        wpr_info.update({"started": False, "owned_session": False, "skipped_reason": "runtime_profile_failed",
                         "profile_error": msg})
        say_fn(f"ERROR: {msg}")
        return {"started": False, "abort": True, "reason": "runtime_profile_failed",
                "errors": [msg], "wpr": wpr_info}
    wpr_info["runtime_profile_path"] = str(runtime_profile)
    wpr_info["runtime_profile_name"] = runtime_name
    session_info = inspect_etw_sessions()
    wpr_info["etw_sessions_before"] = session_info
    valid, detail = wpr_profile_valid(runtime_profile, runtime_name)
    wpr_info["profile_valid"] = valid
    wpr_info["profile_detail"] = detail
    if not valid:
        msg = "WPR profile validation failed for runtime profile"
        wpr_info["skipped_reason"] = "profile_validation_failed"
        errors.append(msg)
        say_fn(f"ERROR: {msg}")
        say_fn("WPR OUTPUT BEGIN")
        say_fn(detail)
        say_fn("WPR OUTPUT END")
        return {"started": False, "abort": True, "reason": "profile_validation_failed",
                "errors": errors, "wpr": wpr_info}
    if not fp.is_admin():
        msg = "WPR kernel/file/stack collection requires an elevated process"
        wpr_info["skipped_reason"] = "not_elevated"
        wpr_info["detail"] = msg
        errors.append(msg)
        say_fn(f"ERROR: {msg}")
        return {"started": False, "abort": True, "reason": "not_elevated", "errors": errors, "wpr": wpr_info}
    rec, text = wpr_recording()
    wpr_info["existing_session"] = rec
    wpr_info["status_text_before"] = text
    if rec:
        msg = "an unrelated/existing WPR recording is active; refusing to interfere"
        wpr_info["skipped_reason"] = "existing_unrelated_wpr_session"
        wpr_info["detail"] = msg
        errors.append(msg)
        say_fn(f"ERROR: {msg}")
        say_fn(text)
        return {"started": False, "abort": True, "reason": "existing_unrelated_wpr_session",
                "errors": errors, "wpr": wpr_info}
    # If this tool's own prefix has residual sessions while WPR says not recording,
    # stop only those own-prefix sessions; unrelated sessions are preserved.
    if session_info.get("residual_rebirthstartup_sessions"):
        cleanup = stop_residual_own_etw_sessions(session_info["residual_rebirthstartup_sessions"])
        wpr_info["residual_session_cleanup"] = cleanup
        for c in cleanup:
            say_fn(f"Residual ETW session cleanup: name={c['name']} rc={c['returncode']}")
    rc, out, err = run_cmd(["wpr", "-start", f"{runtime_profile}!{runtime_name}", "-filemode"], timeout=120)
    full_output = (out or "") + ("\n" + err if err else "")
    wpr_info["start_returncode"] = rc
    if rc == 0:
        wpr_info.update({"started": True, "owned_session": True,
                         "start_utc": utc_ns_to_iso(clock.to_utc_ns(qpc_now()))})
        if ts:
            ts("wpr_started", profile=str(runtime_profile), profile_name=runtime_name)
        say_fn("WPR collection started (owned by this run)")
        return {"started": True, "abort": False, "reason": None, "errors": errors, "wpr": wpr_info}
    # Failure: preserve and print the COMPLETE WPR output (no truncation).
    wpr_info["skipped_reason"] = "wpr_start_failed"
    wpr_info["start_error"] = full_output
    wpr_info["start_error_full"] = full_output
    wpr_info["etw_sessions_after_failure"] = inspect_etw_sessions()
    msg = f"WPR start failed (rc={rc}); ETW required by capture mode"
    errors.append(msg)
    say_fn(f"ERROR: {msg}")
    say_fn("WPR OUTPUT BEGIN")
    for line in full_output.splitlines() or [full_output]:
        say_fn(line)
    say_fn("WPR OUTPUT END")
    return {"started": False, "abort": True, "reason": "wpr_start_failed", "errors": errors, "wpr": wpr_info}


# ---------------------------------------------------------------------------
# Owned RebirthStartupProbe isolation (reversible, non-probe modes)
# ---------------------------------------------------------------------------
def _probe_owned_dir(ue4ss_root: Path) -> Path | None:
    mods = Path(ue4ss_root) / "Mods"
    target = mods / PROBE_MOD_NAME
    if not target.is_dir():
        return None
    marker = target / ".startup-probe-owner"
    try:
        if marker.is_file() and marker.read_text(encoding="utf-8", errors="replace").strip() == PROBE_OWNER_MARKER:
            return target
    except OSError:
        pass
    return None


def _file_sha256(path: Path) -> str | None:
    try:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for b in iter(lambda: f.read(1 << 20), b""):
                h.update(b)
        return h.hexdigest()
    except OSError:
        return None


def isolate_owned_probe(ue4ss_root: Path, run_dir: Path) -> dict:
    """Temporarily prevent owned RebirthStartupProbe from executing.

    Modifies only the owned mod's own files and the probe entry in mods.txt /
    mods.json.  Exact original bytes are backed up under run_dir/probe_isolation_backup
    and restored by restore_probe_isolation().  Other mods are never changed.
    """
    ue4ss_root = Path(ue4ss_root)
    mods = ue4ss_root / "Mods"
    target = mods / PROBE_MOD_NAME
    result = {"attempted": True, "active": False, "owned": False, "target": str(target),
              "backup_dir": None, "originals": {}, "changes": [], "errors": []}
    if not target.is_dir():
        result["attempted"] = False
        result["reason"] = "probe_not_installed"
        return result
    marker = target / ".startup-probe-owner"
    owned = False
    try:
        owned = marker.is_file() and marker.read_text(encoding="utf-8", errors="replace").strip() == PROBE_OWNER_MARKER
    except OSError:
        owned = False
    if not owned:
        result["errors"].append("existing RebirthStartupProbe is not owned; refusing to modify")
        raise ProbeIsolationError(result["errors"][-1])
    result["owned"] = True
    backup = Path(run_dir) / "probe_isolation_backup"
    if backup.exists():
        shutil.rmtree(backup, ignore_errors=True)
    backup.mkdir(parents=True, exist_ok=True)
    result["backup_dir"] = str(backup)
    tracked = [
        ("mods.txt", mods / "mods.txt"),
        ("mods.json", mods / "mods.json"),
        ("enabled.txt", target / "enabled.txt"),
        ("local_config.lua", target / "Scripts" / "local_config.lua"),
    ]
    # Back up exactly the files we may change.
    for key, path in tracked:
        if path.is_file():
            dest = backup / key
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(path, dest)
            result["originals"][key] = {"existed": True, "sha256": _file_sha256(path), "path": str(path)}
        else:
            result["originals"][key] = {"existed": False, "sha256": None, "path": str(path)}
    try:
        # 1) mods.txt: disable only the RebirthStartupProbe entry (keep all other lines).
        mt = mods / "mods.txt"
        if mt.is_file():
            with open(mt, "r", encoding="utf-8", newline="") as f:
                text = f.read()
            out_lines = []
            changed = False
            for ln in text.splitlines(keepends=True):
                body = ln.rstrip("\r\n")
                eol = ln[len(body):]
                if ";" in body:
                    out_lines.append(ln)
                    continue
                m = re.match(r"^(\s*" + re.escape(PROBE_MOD_NAME) + r"\s*:\s*)1(\s*)$", body)
                if m:
                    out_lines.append(m.group(1) + "0" + m.group(2) + eol)
                    changed = True
                else:
                    out_lines.append(ln)
            if changed:
                tmp = mt.with_name(mt.name + ".startup-isolation.tmp")
                with open(tmp, "w", encoding="utf-8", newline="") as f:
                    f.write("".join(out_lines))
                os.replace(tmp, mt)
                result["changes"].append({"file": str(mt), "mechanism": "mods.txt", "action": "set probe disabled"})
        # 2) mods.json: if it explicitly enables the probe, flip only that entry.
        mj = mods / "mods.json"
        if mj.is_file():
            try:
                data = json.loads(mj.read_text(encoding="utf-8"))
                changed = False
                if isinstance(data, list):
                    for item in data:
                        if isinstance(item, dict) and item.get("mod_name") == PROBE_MOD_NAME:
                            if item.get("mod_enabled") is not False:
                                item["mod_enabled"] = False
                                changed = True
                if changed:
                    tmp = mj.with_name(mj.name + ".startup-isolation.tmp")
                    tmp.write_text(json.dumps(data, indent=4) + "\n", encoding="utf-8")
                    os.replace(tmp, mj)
                    result["changes"].append({"file": str(mj), "mechanism": "mods.json", "action": "set probe disabled"})
            except (OSError, ValueError) as e:
                result["errors"].append(f"mods.json inspect failed: {type(e).__name__}: {e}")
        # 3) enabled.txt and stale local_config.lua: move out of mod folder.
        for key, path in (("enabled.txt", target / "enabled.txt"),
                          ("local_config.lua", target / "Scripts" / "local_config.lua")):
            if path.is_file():
                path.unlink()
                result["changes"].append({"file": str(path), "mechanism": key,
                                          "action": "removed/moved to backup so probe cannot start or use stale capture_dir"})
        result["active"] = True
        return result
    except Exception:
        # Roll back any partial isolation before propagating.
        try:
            restore_probe_isolation(result)
        except Exception:
            pass
        raise


def restore_probe_isolation(isolation: dict | None) -> dict:
    """Restore exact original probe-related files from the isolation backup."""
    res = {"attempted": False, "restored": False, "errors": [], "restored_files": []}
    if not isolation or not isolation.get("active"):
        return res
    res["attempted"] = True
    backup = Path(isolation["backup_dir"]) if isolation.get("backup_dir") else None
    if backup is None or not backup.is_dir():
        res["errors"].append("backup directory missing")
        return res
    for key, meta in (isolation.get("originals") or {}).items():
        path = Path(meta["path"])
        src = backup / key
        try:
            if meta.get("existed"):
                if not src.is_file():
                    res["errors"].append(f"backup missing for {key}")
                    continue
                path.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src, path)
                if meta.get("sha256") and _file_sha256(path) != meta["sha256"]:
                    res["errors"].append(f"restored hash mismatch for {key}")
                res["restored_files"].append(str(path))
            else:
                if path.exists():
                    path.unlink()
                res["restored_files"].append(str(path) + " (absent)")
        except OSError as e:
            res["errors"].append(f"{key}: {type(e).__name__}: {e}")
    res["restored"] = not res["errors"]
    isolation["active"] = not res["restored"]
    isolation["restored"] = res["restored"]
    return res


def verify_probe_log(log_text: str | None, current_run_id: str) -> dict:
    """Verify actual probe execution/isolation from UE4SS log text, not flags."""
    text = log_text or ""
    lines = text.splitlines()
    started_patterns = ("Starting Lua mod 'RebirthStartupProbe'",
                        "Mod 'RebirthStartupProbe' has enabled.txt",
                        "[RebirthStartupProbe]",
                        "RebirthStartupProbe extension loaded")
    probe_started = [ln for ln in lines if "RebirthStartupProbe" in ln and
                     any(p in ln for p in started_patterns)]
    probe_disabled = [ln for ln in lines if "RebirthStartupProbe" in ln and
                      ("disabled in mods.txt" in ln or "idle" in ln or "not configured" in ln)]
    refs = sorted(set(re.findall(r"captures[/\\]startup[/\\]([A-Za-z0-9_.\-]+)", text)))
    stale_refs = [r for r in refs if r != current_run_id]
    probe_stale_lines = [ln for ln in lines if "RebirthStartupProbe" in ln and
                         any(r in ln for r in stale_refs)]
    return {
        "checked": bool(text),
        "probe_lines": len([ln for ln in lines if "RebirthStartupProbe" in ln]),
        "probe_started_evidence": probe_started[:5],
        "probe_disabled_evidence": probe_disabled[:5],
        "referenced_capture_run_ids": refs,
        "stale_capture_dir_references": stale_refs,
        "stale_probe_lines": probe_stale_lines[:5],
        "probe_executed": bool(probe_started),
        "stale_capture_write_evidence": bool(probe_stale_lines),
        "isolated": (not probe_started) and (not probe_stale_lines),
    }


def snapshot_other_capture_dirs(capture_root: Path, current_run_dir: Path) -> dict:
    """Read-only snapshot of every file stat in other capture directories."""
    root = Path(capture_root)
    exclude = Path(current_run_dir).resolve()
    snap = {}
    if not root.is_dir():
        return snap
    for run_dir in root.iterdir():
        try:
            if not run_dir.is_dir() or run_dir.resolve() == exclude:
                continue
        except OSError:
            continue
        for f in run_dir.rglob("*"):
            try:
                if f.is_file():
                    st = f.stat()
                    snap[str(f)] = [int(st.st_size), int(st.st_mtime_ns)]
            except OSError:
                continue
    return snap


def diff_capture_snapshots(before: dict, after: dict) -> dict:
    b_keys, a_keys = set(before), set(after)
    added = sorted(a_keys - b_keys)
    removed = sorted(b_keys - a_keys)
    changed = sorted(k for k in (b_keys & a_keys) if before[k] != after[k])
    return {"changed": changed, "added": added, "removed": removed,
            "clean": not (changed or added or removed)}


def check_creation_after_ready(creation_ns: int | None, ready_ns: int | None,
                               tolerance_ns: int = 100_000_000) -> None:
    """Raise PrematureLaunchError if the gameplay process predates readiness."""
    if creation_ns is None or ready_ns is None:
        raise PrematureLaunchError("cannot verify gameplay process creation time against READY TO LAUNCH timestamp")
    if int(creation_ns) < int(ready_ns) - int(tolerance_ns):
        raise PrematureLaunchError(
            f"gameplay process created at {utc_ns_to_iso(creation_ns)} before READY TO LAUNCH "
            f"({utc_ns_to_iso(ready_ns)}); close the game and rerun after the READY TO LAUNCH prompt")


# ---------------------------------------------------------------------------
# Pre-launch inspection (fast enough for pre-launch; never during startup)
# ---------------------------------------------------------------------------
def detect_ue4ss(exe_dir: Path) -> dict:
    root = exe_dir / "ue4ss"
    info = {"root": str(root), "present": root.is_dir(), "settings": None, "log": None,
            "proxy_files": [], "ue4ss_binaries": []}
    if not root.is_dir():
        return info
    for name in ("UE4SS-settings.ini", "UE4SS.log"):
        p = root / name
        if p.exists():
            st = p.stat()
            info["settings" if name.endswith(".ini") else "log"] = {
                "path": str(p), "size": st.st_size, "mtime_utc": datetime.fromtimestamp(st.st_mtime, timezone.utc).isoformat()}
    for p in exe_dir.iterdir():
        if p.is_file() and p.suffix.lower() == ".dll":
            if p.name.lower() in ("dwmapi.dll", "xinput1_3.dll", "xinput1_4.dll", "winmm.dll", "version.dll", "dxgi.dll", "ue4ss.dll"):
                st = p.stat()
                info["proxy_files"].append({"name": p.name, "size": st.st_size, "mtime_utc": datetime.fromtimestamp(st.st_mtime, timezone.utc).isoformat()})
    for p in root.glob("*.dll"):
        st = p.stat()
        info["ue4ss_binaries"].append({"name": p.name, "size": st.st_size, "mtime_utc": datetime.fromtimestamp(st.st_mtime, timezone.utc).isoformat()})
    return info


def inventory_mods(ue4ss_root: Path) -> dict:
    mods_dir = ue4ss_root / "Mods"
    inv = {"mods_dir": str(mods_dir), "mods": [], "load_order_files": {}, "settings_sha256": None}
    if not mods_dir.is_dir():
        return inv
    try:
        import hashlib
        st = ue4ss_root / "UE4SS-settings.ini"
        if st.exists():
            inv["settings_sha256"] = hashlib.sha256(st.read_bytes()).hexdigest()
    except OSError:
        pass
    for f in ("mods.txt", "mods.json"):
        p = mods_dir / f
        if p.exists():
            try:
                inv["load_order_files"][f] = p.read_text(encoding="utf-8", errors="replace")[:8192]
            except OSError:
                pass
    for p in sorted(mods_dir.iterdir(), key=lambda x: x.name.lower()):
        if not p.is_dir():
            continue
        entry = {"name": p.name, "enabled_txt": (p / "enabled.txt").exists(),
                 "has_main_lua": (p / "Scripts" / "main.lua").exists(), "files": []}
        for f in sorted(p.rglob("*")):
            if f.is_file():
                try:
                    st = f.stat()
                    entry["files"].append({"path": str(f.relative_to(p)).replace("\\", "/"), "size": st.st_size,
                                           "mtime_utc": datetime.fromtimestamp(st.st_mtime, timezone.utc).isoformat()})
                except OSError:
                    pass
        marker = p / ".startup-probe-owner"
        if marker.exists():
            try:
                entry["owner_marker"] = marker.read_text(encoding="utf-8", errors="replace").strip()
            except OSError:
                pass
        if (p / "Scripts" / "config.lua").exists() and (p / "Native").is_dir():
            entry["has_native"] = any((p / "Native").glob("*.dll"))
        inv["mods"].append(entry)
    return inv


def classify_configuration(inv: dict, ue4ss: dict) -> dict:
    """Describe the *actual* installed configuration, independent of any label."""
    if not ue4ss.get("present"):
        return {"ue4ss_present": False, "classification": "no_ue4ss_directory",
                "mods_enabled_count": 0, "third_party_mod_names": []}
    probe_present = False
    third_party = []
    enabled = 0
    for m in inv.get("mods", []):
        if m["name"] == "RebirthStartupProbe":
            probe_present = True
            continue
        if m.get("enabled_txt"):
            enabled += 1
            if m["name"] not in ("UE4SS1005Fix",):
                third_party.append(m["name"])
    proxy = [p["name"] for p in ue4ss.get("proxy_files", [])]
    has_ue4ss_bin = any(b["name"].lower() == "ue4ss.dll" for b in ue4ss.get("ue4ss_binaries", [])) or bool(proxy)
    if not has_ue4ss_bin:
        cls = "vanilla_no_ue4ss"
    elif third_party:
        cls = "ue4ss_with_optional_mods"
    else:
        cls = "ue4ss_only"
    return {"ue4ss_present": has_ue4ss_bin, "classification": cls, "probe_installed": probe_present,
            "proxy_files": proxy, "mods_enabled_count": enabled, "third_party_mod_names": third_party,
            "enabled_with_enabled_txt": [m["name"] for m in inv.get("mods", []) if m.get("enabled_txt")]}


# ---------------------------------------------------------------------------
# Deploy the owned probe with run-specific config (pre-launch, owned folder only)
# ---------------------------------------------------------------------------
def deploy_probe(run_dir: Path, run_id: str, exe: Path, ue4ss_root: Path, timeout_s: int = 180) -> dict:
    script = ROOT / "DEPLOY_STARTUP_PROBE.ps1"
    if not script.exists():
        return {"ok": False, "error": "DEPLOY_STARTUP_PROBE.ps1 missing"}
    cmd = ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(script),
           "-UE4SSRoot", str(ue4ss_root), "-CaptureDir", str(run_dir), "-RunId", run_id, "-Exe", str(exe),
           "-ProbeTimeoutSeconds", str(max(30, timeout_s))]
    rc, out, err = run_cmd(cmd, timeout=300)
    tail = ((out or "") + "\n" + (err or ""))[-4000:]
    return {"ok": rc == 0, "returncode": rc, "output_tail": tail}


# ---------------------------------------------------------------------------
# UE4SS log timeline extraction (offline, after collection)
# ---------------------------------------------------------------------------
def parse_ue4ss_log(text: str) -> dict:
    """Extract timestamped startup markers from UE4SS.log. Times are UTC."""
    import re
    pat = re.compile(r"^\[(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d+)\]\s?(.*)$")
    events = []
    for line in text.splitlines():
        m = pat.match(line)
        if not m:
            if "did not return a valid address" in line and events:
                events[-1]["extra_lines"] = events[-1].get("extra_lines", 0) + 1
            continue
        ts, msg = m.group(1), m.group(2)
        try:
            dt = datetime.strptime(ts, "%Y-%m-%d %H:%M:%S.%f").replace(tzinfo=timezone.utc)
            utc_ns = int(dt.timestamp() * 1_000_000_000)
        except ValueError:
            continue
        events.append({"utc_ns": utc_ns, "utc": ts, "msg": msg.strip()})
    # local clock -> UTC issue: UE4SS log uses local wall time.  The caller
    # corrects by comparing to launcher run window if needed.
    return {"line_count": len(text.splitlines()), "events_first": events[:1], "events_last": events[-10:]}


def collect_ue4ss_log(ue4ss_root: Path, run_dir: Path, pre_log: dict | None) -> dict:
    info = {"copied": False, "source": None, "stale": None, "note": None}
    src = ue4ss_root / "UE4SS.log"
    if not src.exists():
        info["note"] = "UE4SS.log not found"
        return info
    try:
        st = src.stat()
        info["source"] = str(src)
        info["source_size"] = st.st_size
        info["source_mtime_utc"] = datetime.fromtimestamp(st.st_mtime, timezone.utc).isoformat()
        if pre_log and pre_log.get("mtime_utc") == info["source_mtime_utc"] and pre_log.get("size") == st.st_size:
            info["stale"] = True
            info["note"] = "UE4SS.log unchanged since before launch"
        dst = run_dir / RUN_FILES["ue4ss_log"]
        with open(src, "rb") as f:
            f.seek(max(0, st.st_size - 8 * 1024 * 1024))
            data = f.read()
        dst.write_bytes(data)
        info["copied"] = True
        info["size"] = len(data)
        info["truncated_head"] = st.st_size > len(data)
        # Timestamps inside UE4SS.log are local wall time; store first/last raw.
        lines = [ln for ln in data.decode("utf-8", "replace").splitlines()[:1]]
        info["first_line"] = lines[0][:300] if lines else None
    except OSError as e:
        info["note"] = f"{type(e).__name__}: {e}"
    return info


# ---------------------------------------------------------------------------
# Window stability fallback (only if explicitly requested)
# ---------------------------------------------------------------------------
def _frame_tail(frames: list[dict], min_frames: int):
    ok = [f for f in frames if f.get("cls") == "frame" and f.get("capture_ok")]
    if len(ok) < min_frames:
        return None, ok
    return ok[-min_frames:], ok


def window_stable_nonblack_tail(frames: list[dict], min_frames: int) -> bool:
    """Last min_frames captured frames are all non-black and visually stable."""
    tail, ok = _frame_tail(frames, min_frames)
    if tail is None:
        return False
    if any(float(f.get("mean_luma") or 0) <= 2.0 or float(f.get("near_black_pct", 100)) >= 98.0 for f in tail):
        return False
    if any(float(f.get("frame_diff") or 0) >= 0.35 for f in tail[1:]):
        return False
    return True


def window_stable_nonblack(frames: list[dict], min_streak: int = 10) -> bool:
    tail, ok = _frame_tail(frames, min_streak)
    if tail is None:
        return False
    if any(float(f.get("mean_luma") or 0) <= 2.0 or float(f.get("near_black_pct", 100)) >= 98.0 for f in tail):
        return False
    if any(float(f.get("frame_diff") or 0) >= 0.35 for f in tail[1:]):
        return False
    # Require that an actual black interval preceded the non-black tail.
    earlier = ok[:-min_streak]
    return any(float(f.get("mean_luma") or 255) <= 2.0 for f in earlier)


# ---------------------------------------------------------------------------
# Target-identity validation across collector components
# ---------------------------------------------------------------------------
def collect_identity_checks(run_dir: Path, manifest: dict, components: dict,
                            sampler, observer, probe_effective: bool) -> dict:
    """Collect PID identity evidence from every active non-ETW collector."""
    target_pid = (manifest.get("process") or {}).get("pid")
    target_creation = (manifest.get("process") or {}).get("creation_time_utc_ns")
    checks: dict = {}
    if sampler is not None:
        pid_ok = int(sampler.pid) == int(target_pid) if target_pid is not None else False
        creation_ok = (sampler.creation_utc_ns is None or target_creation is None or
                       int(sampler.creation_utc_ns) == int(target_creation))
        checks["process_sampler"] = {
            "active": True, "pid": int(sampler.pid), "pid_matches_target": pid_ok,
            "creation_time_utc_ns": sampler.creation_utc_ns,
            "creation_time_matches_target": creation_ok,
            "samples": sampler.samples,
            "consistent": bool(pid_ok and creation_ok),
        }
    else:
        checks["process_sampler"] = {"active": False, "status": "disabled"}
    if observer is not None:
        summary = read_json(run_dir / "window_observer_summary.json", {}) or {}
        timeline = read_jsonl(run_dir / RUN_FILES["window_timeline"])
        owner_pids = set()
        window_owner_pids = set()
        mismatches = 0
        for rec in timeline:
            if rec.get("cls") == "frame" and rec.get("capture_ok"):
                op = rec.get("owner_pid")
                if op is not None:
                    owner_pids.add(int(op))
                    if int(op) != int(target_pid):
                        mismatches += 1
            elif rec.get("cls") == "window" and isinstance(rec.get("window"), dict):
                op = rec["window"].get("owner_pid")
                if op is not None:
                    window_owner_pids.add(int(op))
                    if int(op) != int(target_pid):
                        mismatches += 1
        summary_mismatch = int(summary.get("owner_pid_mismatches") or 0)
        mismatches += summary_mismatch
        pid_ok = (summary.get("pid") == target_pid) and mismatches == 0 and all(p == target_pid for p in owner_pids)
        if not owner_pids and not window_owner_pids:
            pid_ok = False
            note = "no window owner PID evidence captured"
        else:
            note = None
        checks["window_observer"] = {
            "active": True, "pid": summary.get("pid"), "pid_matches_target": summary.get("pid") == target_pid,
            "owner_pids_observed": sorted(owner_pids | window_owner_pids),
            "mismatches": mismatches, "frames_checked": len(owner_pids), "note": note,
            "consistent": bool(pid_ok),
        }
    else:
        checks["window_observer"] = {"active": False, "status": "disabled"}
    if probe_effective:
        pids = set()
        events = read_jsonl(run_dir / RUN_FILES["probe_events"])
        for ev in events:
            if ev.get("pid") is not None:
                pids.add(int(ev["pid"]))
        status = read_json(run_dir / RUN_FILES["probe_status"], {}) or {}
        if isinstance(status, dict) and status.get("pid") is not None:
            pids.add(int(status["pid"]))
        consistent = bool(pids) and all(p == target_pid for p in pids)
        checks["probe"] = {
            "active": True, "pids_observed": sorted(pids), "events_checked": len(events),
            "pid_matches_target": (pids == {int(target_pid)}) if target_pid is not None else False,
            "note": None if pids else "probe outputs contain no PID field",
            "consistent": consistent,
        }
    else:
        checks["probe"] = {"active": False, "status": "disabled"}
    active = [k for k, v in checks.items() if isinstance(v, dict) and v.get("active")]
    inconsistent = [k for k in active if not checks[k].get("consistent")]
    return {
        "target_pid": target_pid,
        "mode": components.get("mode"),
        "checks": checks,
        "active_sources": active,
        "inconsistent_sources": inconsistent,
        "consistent": not inconsistent,
        "ambiguous": False,
    }


def augment_identity_with_etw(identity: dict, run_dir: Path, manifest: dict) -> dict:
    """Add ETW target-PID and multiple-instance checks after extraction."""
    target_pid = (manifest.get("process") or {}).get("pid")
    exe_path = (manifest.get("executable") or {}).get("path") or ""
    exe_name = os.path.basename(exe_path).lower()
    meta = read_json(run_dir / RUN_FILES["etw_meta"], {}) or {}
    ev_path = run_dir / RUN_FILES["etw_events"]
    process_start = False
    target_start_ns = None
    target_stop = None
    other_instances = []
    eth = {
        "active": False, "extract_tool": meta.get("tool"),
        "target_pid_meta": meta.get("target_pid"),
        "pid_matches_target": meta.get("target_pid") == target_pid,
        "target_process_start_observed": False,
        "other_rebirth_instances": [],
        "consistent": False,
    }
    if ev_path.exists() and meta:
        eth["active"] = True
        stop_ns = None
        for t in read_jsonl(run_dir / RUN_FILES["timestamp"]):
            if t.get("name") == "stop_triggered":
                stop_ns = t.get("utc_ns")
        creation_ns = (manifest.get("process") or {}).get("creation_time_utc_ns") or 0
        lo = int(creation_ns) - (2_000_000_000 if creation_ns else 0)
        hi = int(stop_ns) + 2_000_000_000 if stop_ns else 10**30
        if ev_path.exists():
            with open(ev_path, "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    if "process" not in line or "cls" not in line:
                        continue
                    try:
                        ev = json.loads(line)
                    except ValueError:
                        continue
                    if ev.get("cls") != "process":
                        continue
                    name = str(ev.get("name") or "").lower()
                    if name != exe_name:
                        continue
                    pid = ev.get("pid")
                    t = ev.get("utc_ns") or 0
                    if pid == target_pid:
                        if ev.get("op") == "start":
                            process_start = True
                            if target_start_ns is None or t < target_start_ns:
                                target_start_ns = t
                        elif ev.get("op") == "stop":
                            target_stop = t
                    elif lo <= t <= hi:
                        other_instances.append({"pid": pid, "op": ev.get("op"), "t_ns": t,
                                                "name": ev.get("name")})
        eth["target_process_start_observed"] = process_start
        eth["target_process_start_utc_ns"] = target_start_ns
        eth["target_process_stop_utc_ns"] = target_stop
        eth["other_rebirth_instances"] = other_instances[:20]
        ambiguous = bool(other_instances)
        eth["consistent"] = bool(eth["pid_matches_target"] and process_start)
        identity["etw"] = eth
        identity["active_sources"] = list(identity.get("active_sources") or []) + ["etw"]
        if ambiguous:
            identity["ambiguous"] = True
            identity["ambiguity_reason"] = (f"{len(other_instances)} other process event(s) for "
                                            f"{exe_name} overlap the capture window")
        if not eth["consistent"]:
            identity["inconsistent_sources"] = list(identity.get("inconsistent_sources") or []) + ["etw"]
    else:
        identity["etw"] = {"active": False, "status": "unavailable"}
    identity["consistent"] = not identity.get("inconsistent_sources") and not identity.get("ambiguous")
    return identity


# ---------------------------------------------------------------------------
# Main capture flow
# ---------------------------------------------------------------------------
def capture(args) -> int:
    global _log_file
    out_root = Path(args.out_dir).resolve()
    try:
        mode_components = resolve_capture_components(args)
    except ValueError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 2
    run_id = args.run_id or new_run_id()
    run_dir = out_root / run_id
    run_dir.mkdir(parents=True, exist_ok=False)
    _log_file = open(run_dir / RUN_FILES["launcher_log"], "w", encoding="utf-8", newline="\n")
    manifest = empty_manifest(run_id)
    manifest["capture_mode"] = {
        "selected": mode_components["mode"],
        "components": {k: v for k, v in mode_components.items() if k not in ("mode", "manual_readiness_required")},
        "manual_readiness_required": bool(mode_components["manual_readiness_required"]),
        "manual_launch": bool(mode_components.get("manual_launch")),
        "available_modes": list(CAPTURE_MODES),
    }
    manifest["scenario"]["requested"] = {
        "mod_configuration": args.mod_configuration,
        "cache_condition": args.cache_condition,
        "probe_configuration": args.probe_configuration,
    }
    manifest["scenario"]["note"] = ("labels are requested dimensions only; scenario.actual is derived from "
                                    "the recorded installation state and capture configuration")
    exe = Path(args.exe)
    errors: list[str] = []
    timestamps_path = run_dir / RUN_FILES["timestamp"]

    def ts(name: str, **data):
        q = qpc_now()
        rec = {"name": name, "qpc": q, "qpc_freq": QPC_FREQ, "utc_ns": clock.to_utc_ns(q),
               "utc": utc_ns_to_iso(clock.to_utc_ns(q))}
        rec.update(data)
        append_jsonl(timestamps_path, rec)
        return rec

    def save_manifest():
        atomic_write_json(run_dir / RUN_FILES["manifest"], manifest)

    clock = QpcToUtc()
    ts("launcher_invoked", note="launcher invocation is not process creation")

    # ---------------- preflight ----------------
    say("RebirthStartupProbe capture")
    say(f"Run directory: {run_dir}")
    if not exe.exists():
        say(f"ERROR: executable not found: {exe}")
        manifest["status"] = "failed_preflight"
        manifest["unresolved"] = ["executable missing"]
        save_manifest()
        return 2
    running = find_running_rebirth_processes(exe)
    if running and (not args.allow_running or args.manual_launch):
        desc = ", ".join(f"{p['name']}(pid={p['pid']})" for p in running[:5])
        say(f"ERROR: Rebirth is already running ({desc}). Close it first.")
        manifest["status"] = "failed_preflight"
        manifest["unresolved"] = ["game/launcher already running; capture requires a fresh launch"]
        manifest["preflight_running"] = running
        save_manifest()
        return 2

    t_fp = time.perf_counter()
    fp_info = fp.fingerprint(exe)
    say(f"Executable sha256={fp_info['sha256']} matches_pinned={fp_info['matches_pinned']} ({time.perf_counter()-t_fp:.1f}s)")
    env = fp.environment_snapshot()
    exe_dir = exe.parent
    ue4ss = detect_ue4ss(exe_dir)
    inv = inventory_mods(Path(ue4ss["root"])) if ue4ss["present"] else {"mods": [], "load_order_files": {}}
    actual = classify_configuration(inv, ue4ss)
    actual["cache_condition_requested"] = args.cache_condition
    actual["system_uptime_s"] = int(time.monotonic())  # replaced below with GetTickCount64
    try:
        uptime_ms = __import__("ctypes").windll.kernel32.GetTickCount64()
        actual["system_uptime_s"] = int(uptime_ms // 1000)
    except Exception:
        pass
    actual["probe_configuration_effective"] = "external_only"
    manifest["executable"] = {
        "path": str(exe), "sha256": fp_info["sha256"], "pe_timestamp": hex(fp_info["pe_timestamp"]),
        "image_size": hex(fp_info["image_size"]), "file_size": fp_info["file_size"],
        "matches_pinned": fp_info["matches_pinned"], "pinned": fp_info["pinned"],
    }
    manifest["environment"] = env
    manifest["installed_configuration"] = {"ue4ss": ue4ss, "mods": inv, "actual": actual}
    manifest["capture"] = {
        "probe_version": PROBE_VERSION,
        "mode": mode_components["mode"],
        "manual_launch": bool(getattr(args, "manual_launch", False)),
        "components": {
            "etw": mode_components["etw"],
            "process_sampler": mode_components["process_sampler"],
            "window_observer": mode_components["window_observer"],
            "ue4ss_probe": mode_components["probe"],
            "manual_readiness_required": mode_components["manual_readiness_required"],
        },
        "elevated": fp.is_admin(),
        "wpr": {"requested": mode_components["etw"], "profile_path": str(WPRP), "profile_name": WPR_PROFILE,
                "owned_session": False, "started": False},
        "process_sampler_interval_ms": args.process_interval_ms if mode_components["process_sampler"] else None,
        "thread_sampler_interval_ms": args.thread_interval_ms if mode_components["process_sampler"] else None,
        "window_observer": {"enabled": mode_components["window_observer"], "interval_ms": args.window_interval_ms,
                            "keep_thumbnails": bool(args.keep_thumbnails)},
        "manual_marker_file": args.manual_marker_file,
        "auto_stop_kinds": [("probe_menu_object_stable" if mode_components["probe"] else "probe_menu_object_stable(disabled)"),
                            "user_observed", "timeout",
                            "window_stable_nonblack" if mode_components["window_auto_stop"] else "window_stable_nonblack(disabled)"],
        "timeout_s": args.timeout,
        "launch_mode": args.launch_mode,
    }
    manifest["files"]["launcher_timestamps"] = RUN_FILES["timestamp"]
    save_manifest()
    if args.dry_run:
        # Validate profile/validation facilities without launching.
        valid, detail = wpr_profile_valid()
        rec, wpr_text = wpr_recording()
        manifest["capture"]["wpr"].update({"profile_valid": valid, "profile_detail": detail[-500:],
                                           "existing_session": rec, "status_text": wpr_text[-500:]})
        manifest["status"] = "dry_run"
        save_manifest()
        say(f"Dry run: profile_valid={valid} existing_wpr_session={rec} admin={fp.is_admin()}")
        return 0

    # Snapshot other capture directories (read-only) so stale probe writes can be
    # detected after this run.  Original ETL/ETW data is never modified here.
    capture_audit_before = snapshot_other_capture_dirs(out_root, run_dir)
    manifest["capture"]["other_capture_dirs_audit"] = {
        "snapshot_taken": True, "files_before": len(capture_audit_before),
        "note": "read-only stat snapshot of other capture directories; changes during this run are reported",
    }

    # ---------------- pre-launch ETW: must be operational when required -------
    wpr_info = manifest["capture"]["wpr"]
    wpr_started = False
    if mode_components["etw"]:
        etw_res = start_wpr_for_capture(run_dir, run_id, manifest, clock, ts=ts, say_fn=say)
        wpr_info = etw_res["wpr"]
        if etw_res.get("abort") or not etw_res.get("started"):
            wpr_info["skipped_reason"] = etw_res.get("reason") or "wpr_start_failed"
            manifest["capture"]["wpr"] = wpr_info
            manifest["errors"] = errors + list(etw_res.get("errors") or [])
            manifest["status"] = "failed_etw_unavailable"
            manifest["capture"]["stop_reason"] = "etw_unavailable"
            manifest["capture"]["stop_reason_text"] = STOP_TEXT["etw_unavailable"]
            manifest["unresolved"] = ["ETW required by capture mode but WPR was not operational; capture aborted before game launch"]
            save_manifest()
            say("ERROR: required ETW collection is not operational; aborting BEFORE game launch.")
            return 1
        wpr_started = True
    else:
        wpr_info["skipped_reason"] = "disabled_by_option"
        wpr_info["started"] = False
        wpr_info["owned_session"] = False
        errors.append("ETW disabled by explicit option; degraded capture without ETW-dependent analysis")
        say("WARNING: ETW disabled by explicit option; continuing degraded (no ETW-dependent analysis)")

    # ---------------- probe isolation (non-probe modes) / deployment (probe modes) ----
    probe_preexisting = bool(actual.get("probe_installed"))
    probe_deployed_now = False
    probe_isolation = None
    probe_requested = bool(mode_components["probe"]) and bool(actual.get("ue4ss_present"))
    if mode_components["probe"] and not actual.get("ue4ss_present"):
        errors.append("UE4SS not detected; probe mode falls back to external_only")
        say("WARNING: UE4SS not detected; probe mode falls back to external_only")
    if probe_requested and actual.get("ue4ss_present"):
        say("Refreshing RebirthStartupProbe mod for this run (owned folder only)...")
        dep = deploy_probe(run_dir, run_id, exe, Path(ue4ss["root"]), args.timeout)
        manifest["capture"]["probe_deploy"] = dep
        if dep["ok"]:
            probe_deployed_now = True
            actual["probe_configuration_effective"] = "external_plus_ue4ss"
            manifest["installed_configuration"]["actual"]["probe_configuration_effective"] = "external_plus_ue4ss"
            # Refresh inventory (probe is now installed).
            inv2 = inventory_mods(Path(ue4ss["root"]))
            manifest["installed_configuration"]["mods"] = inv2
            manifest["installed_configuration"]["actual"]["probe_installed"] = True
            manifest["capture"]["probe_isolation"] = {"needed": False, "reason": "probe mode deploys fresh config"}
        else:
            errors.append("probe deploy failed; continuing external-only")
            say("WARNING: probe deploy failed; continuing external-only")
    elif not mode_components["probe"] and actual.get("ue4ss_present"):
        # Non-probe modes must ensure the owned probe cannot execute.  Isolate via
        # reversible changes to mods.txt / mods.json / enabled.txt / local_config.lua.
        try:
            probe_isolation = isolate_owned_probe(Path(ue4ss["root"]), run_dir)
            manifest["capture"]["probe_isolation"] = probe_isolation
            if probe_isolation.get("active"):
                say("Probe isolation active: RebirthStartupProbe disabled via reversible config "
                    "(mods.txt/mods.json/enabled.txt/local_config.lua); prior config will be restored after capture")
                inv2 = inventory_mods(Path(ue4ss["root"]))
                manifest["installed_configuration"]["mods"] = inv2
            else:
                say(f"Probe isolation: {probe_isolation.get('reason') or 'no installed owned probe'}")
        except Exception as e:
            msg = f"probe isolation failed: {type(e).__name__}: {e}"
            errors.append(msg)
            say(f"ERROR: {msg}")
            manifest["capture"]["probe_isolation"] = {"error": str(e), "active": False}
            manifest["errors"] = errors
            manifest["status"] = "failed_probe_isolation"
            save_manifest()
            return 1
    elif not actual.get("ue4ss_present"):
        manifest["capture"]["probe_isolation"] = {"needed": False, "reason": "ue4ss_absent"}
    save_manifest()
    probe_effective = (probe_deployed_now and
                       manifest["installed_configuration"]["actual"]["probe_configuration_effective"] == "external_plus_ue4ss")

    stop_reason = None
    process_pid = None
    creation_ns = None
    sampler = None
    observer = None
    probe_status = None
    launch_rec = None
    stop_requested_rec = None
    game_exited = False
    window_thread = None
    frame_thread = None
    wpr_stopped = False
    identity = None
    ready_to_launch_ns = None
    t_launch = time.perf_counter()

    try:
        # ---------------- launch / manual-launch prompt ----------------
        manual_launch = bool(mode_components.get("manual_launch"))
        proc = None
        launched_pid = None
        effective_launch_mode = "manual_launch" if manual_launch else args.launch_mode
        ready_rec = ts("ready_to_launch", mode=mode_components["mode"],
                       wpr_started=bool(wpr_started), probe_effective=bool(probe_effective),
                       note="all pre-launch collectors required by the selected mode are operational")
        ready_to_launch_ns = ready_rec["utc_ns"]
        if manual_launch:
            say("READY TO LAUNCH")
            say("Launch FINAL FANTASY VII REBIRTH from your Steam library now.")
            ts("manual_launch_prompt", note="ETW/pre-launch collectors operational before user Steam launch",
               ready_to_launch_utc_ns=ready_to_launch_ns)
            launch_rec = ts("manual_launch_wait_begin", method="manual_steam_uri",
                            steam_appid="2909400", note="collector does not launch the executable directly",
                            ready_to_launch_utc_ns=ready_to_launch_ns)
            manifest["launch"] = {
                "method": "manual_launch",
                "dispatched": None,
                "prompt": launch_rec,
                "ready_to_launch": ready_rec,
                "ready_to_launch_utc_ns": ready_to_launch_ns,
                "steam_appid": "2909400",
                "direct_launch_performed": False,
                "note": ("user launches through Steam; collector requires gameplay process creation "
                         "after READY TO LAUNCH and anchors S00 to the actual ETW ProcessStart event"),
            }
        else:
            ts("launch_dispatch_begin", method=args.launch_mode, note="launch request issued; NOT process creation")
            if args.launch_mode == "steam":
                try:
                    os.startfile(args.steam_uri)
                    launch_rec = ts("launch_dispatched", method="steam_uri", uri=args.steam_uri,
                                    steam_appid="2909400", ready_to_launch_utc_ns=ready_to_launch_ns)
                except Exception as e:
                    errors.append(f"steam launch failed: {e}")
                    raise
            else:
                say("WARNING: direct executable launch bypasses Steam AppID 2909400; prefer -LaunchMode steam")
                proc = subprocess.Popen([str(exe)], cwd=str(exe_dir))
                launched_pid = proc.pid
                launch_rec = ts("launch_dispatched", method="direct_exe", exe=str(exe), launcher_child_pid=proc.pid,
                                ready_to_launch_utc_ns=ready_to_launch_ns)
            manifest["launch"] = {"method": args.launch_mode, "dispatched": launch_rec,
                                  "launcher_child_pid": launched_pid,
                                  "ready_to_launch": ready_rec,
                                  "ready_to_launch_utc_ns": ready_to_launch_ns,
                                  "direct_launch_performed": args.launch_mode == "direct",
                                  "note": "launch dispatch time is not process creation time"}

        # ---------------- find process (unique, identity-checked) ----------------
        if manual_launch:
            say("Waiting for the Steam-launched Rebirth gameplay process (ff7rebirth_.exe)...")
            say("  (the collector will not launch ff7rebirth.exe or ff7rebirth_.exe directly)")
        else:
            say("Waiting for Rebirth gameplay process (ff7rebirth_.exe)...")
        wait_seconds = args.timeout if manual_launch else 90
        deadline_find = time.perf_counter() + wait_seconds
        found = []
        while time.perf_counter() < deadline_find:
            found = find_game_processes(exe.name)
            if found:
                break
            if (not manual_launch and args.launch_mode == "direct" and proc is not None and
                    proc.poll() is not None and proc.returncode not in (0, None)):
                # Direct launch exited immediately; try Steam once as a fallback.
                errors.append(f"direct launch exited early with code {proc.returncode}; trying Steam launch")
                say(f"Direct launch exited early ({proc.returncode}); falling back to Steam launch")
                try:
                    os.startfile(args.steam_uri)
                except Exception as e:
                    errors.append(f"steam fallback failed: {e}")
                launched_pid = None
                break
            time.sleep(0.02)
        if not found and not manual_launch and args.launch_mode == "direct":
            deadline_find = time.perf_counter() + 30
            while time.perf_counter() < deadline_find:
                found = find_game_processes(exe.name)
                if found:
                    break
                time.sleep(0.03)
        if not found:
            raise RuntimeError(
                "Steam-launched Rebirth gameplay process was not observed within the launch timeout"
                if manual_launch else "Rebirth process was not observed within the launch timeout")
        if len(found) > 1:
            raise AmbiguousTargetError(
                "multiple gameplay instances observed at discovery: " +
                ", ".join(f"pid={p['pid']} ppid={p['ppid']}" for p in found))
        process_pid = int(found[0]["pid"])
        creation_ns = process_creation_utc_ns(process_pid)
        # Manual launch must not use a game process that was started before all
        # required collectors were operational / READY TO LAUNCH was printed.
        if manual_launch:
            try:
                check_creation_after_ready(creation_ns, ready_to_launch_ns)
            except PrematureLaunchError:
                manifest["launch"]["premature_launch"] = {
                    "pid": process_pid, "creation_time_utc": utc_ns_to_iso(creation_ns),
                    "ready_to_launch_utc": utc_ns_to_iso(ready_to_launch_ns),
                    "rejected": True,
                }
                raise
        if not manual_launch and launched_pid is not None and process_pid != launched_pid:
            if process_alive(launched_pid):
                raise AmbiguousTargetError(
                    f"launched child pid={launched_pid} is still alive but candidate target is pid={process_pid}")
        # Resolve launcher/child relationship + duplicates on a consistent snapshot.
        snapshot = list_processes()
        relationship = classify_launch_relationship(process_pid, str(exe), effective_launch_mode, snapshot)
        # Allow a short grace period for Steam/launcher ancestry to become visible.
        if effective_launch_mode in ("steam", "manual_launch") and not relationship.get("steam_lineage_verified"):
            for _ in range(40):
                time.sleep(0.05)
                snapshot = list_processes()
                relationship = classify_launch_relationship(process_pid, str(exe), effective_launch_mode, snapshot)
                if relationship.get("steam_lineage_verified"):
                    break
        validate_launch_relationship(relationship, effective_launch_mode)
        image_path = relationship["gameplay_child"].get("image_path") or process_image_path(process_pid)
        found_qpc = qpc_now()
        ts("process_observed", pid=process_pid, process_creation_utc_ns=creation_ns,
           poll_uncertainty_ms=30,
           note=("first poll that observed the Steam-launched gameplay child; S00 anchors to the ETW "
                 "process start event for this PID" if manual_launch else
                 "first launcher poll that saw the process; NOT exact creation time"))
        ppid = relationship["target"].get("ppid", found[0].get("ppid"))
        manifest["process"] = {
            "pid": process_pid,
            "ppid": ppid,
            "image_path": image_path,
            "creation_time_utc_ns": creation_ns,
            "creation_time_utc": utc_ns_to_iso(creation_ns),
            "creation_source": "GetProcessTimes(CreationTime) (15.6 ms resolution on Windows)",
            "first_observed_utc_ns": clock.to_utc_ns(found_qpc),
            "first_observed_poll_uncertainty_ms": 30,
            "process_name": exe.name,
            "launcher_child_pid": launched_pid,
            "launch_method": effective_launch_mode,
            "manual_launch": manual_launch,
            "steam_lineage_verified": bool(relationship.get("steam_lineage_verified")),
            "launcher_process_pid": (relationship.get("launcher_process") or {}).get("pid"),
            "s00_anchor_basis": "etw_process_start_event_for_target_gameplay_pid",
        }
        manifest["launch"]["launcher_process_tree_hint"] = [
            {"pid": p["pid"], "ppid": p["ppid"], "name": p["name"]} for p in snapshot
            if p["name"].lower() in ("steam.exe", "steamwebhelper.exe", "ff7rebirth_.exe", "ff7rebirth.exe")
            or p["pid"] == process_pid or p["pid"] == (launched_pid or -1) or p["pid"] == (ppid or -1)
        ][:40]
        manifest["launch"]["relationship"] = relationship
        manifest["launch"]["target_process_chain"] = relationship["process_chain"]
        manifest["launch"]["launcher_process"] = relationship["launcher_process"]
        manifest["launch"]["steam_ancestors"] = relationship["steam_ancestors"]
        manifest["launch"]["duplicate_gameplay_instances"] = relationship["duplicate_gameplay_instances"]
        manifest["launch"]["manual_launch"] = manual_launch
        manifest["launch"]["direct_launch_performed"] = (not manual_launch and args.launch_mode == "direct")
        manifest["launch"]["target_identity_at_discovery"] = describe_process(process_pid, exe.name)
        save_manifest()
        say(f"Process observed: pid={process_pid}, created {manifest['process']['creation_time_utc']}, path={image_path}")
        if relationship.get("launcher_process"):
            lp = relationship["launcher_process"]
            say(f"Resolved launcher: {lp.get('name')} pid={lp.get('pid')}, parent chain: " +
                " <- ".join(f"{n.get('name')}({n.get('pid')})" for n in relationship.get("process_chain") or []))
        ts("collectors_starting", pid=process_pid, mode=mode_components["mode"],
           components={k: mode_components[k] for k in ("etw", "process_sampler", "window_observer", "probe")})

        if mode_components["process_sampler"]:
            sampler = ProcessSampler(process_pid, run_dir / RUN_FILES["process_samples"],
                                     run_dir / RUN_FILES["thread_samples"], clock,
                                     interval_ms=args.process_interval_ms, thread_interval_ms=args.thread_interval_ms)
            sampler.start()
        if mode_components["window_observer"]:
            thumb_dir = run_dir / "thumbnails" if args.keep_thumbnails else None
            observer = WindowObserver(process_pid, run_dir / RUN_FILES["window_timeline"], clock,
                                      summary_path=run_dir / "window_observer_summary.json",
                                      interval_ms=args.window_interval_ms, window_poll_ms=50,
                                      keep_thumbnails=bool(args.keep_thumbnails), thumbnail_dir=thumb_dir)
            observer.start()

        # ---------------- wait loop ----------------
        say("Startup capture active. Waiting for readiness...")
        if mode_components.get("manual_launch"):
            say("  (ManualLaunch: capture continues until you mark menu readiness; press ENTER here or "
                "create the marker file when the main menu is visible)")
        elif not probe_effective:
            say("  (probe not active: automatic menu-object readiness unavailable; press ENTER here when the "
                "main menu is visible to record a user-observed marker, or wait for timeout)")
        else:
            say("  (the UE4SS probe reports menu-object stability automatically; ENTER records a user-observed marker)")
        start_wait = time.perf_counter()
        manual_prompt_shown = False
        stdin_tty = False
        try:
            stdin_tty = bool(sys.stdin and sys.stdin.isatty())
        except Exception:
            stdin_tty = False
        msvcrt = None
        if stdin_tty:
            try:
                import msvcrt as _m
                msvcrt = _m
            except Exception:
                msvcrt = None
        marker_path = args.manual_marker_file
        if not marker_path and (mode_components["manual_readiness_required"] or not probe_effective):
            marker_path = str(run_dir / ".manual_menu_ready_marker")
        marker_file = Path(marker_path) if marker_path else None
        if mode_components["manual_readiness_required"]:
            say(f"Manual readiness marker for mode '{mode_components['mode']}': create file {marker_file} "
                f"(or press ENTER in this console) when the main menu is visible.")
        last_status_read = 0.0
        window_frames_cache = []
        last_window_read = 0.0
        probe_ready_seen = False
        probe_ready_t = 0.0
        last_instance_check = 0.0
        stop_frames_required = max(4, int(math.ceil(1.0 / (args.window_interval_ms / 1000.0))) + 1)
        while True:
            elapsed = time.perf_counter() - start_wait
            nowt = time.perf_counter()
            # Target identity / instance checks: target PID must remain alive and
            # no second Rebirth instance may appear mid-capture.
            if nowt - last_instance_check >= 0.5:
                last_instance_check = nowt
                instances_now = find_game_processes(exe.name)
                target_seen = any(int(p["pid"]) == int(process_pid) for p in instances_now)
                if not target_seen:
                    game_exited = True
                    stop_reason = "process_exit"
                    break
                others = [p for p in instances_now if int(p["pid"]) != int(process_pid)]
                if others:
                    ts("ambiguous_instance_observed", target_pid=process_pid,
                       others=[{"pid": p["pid"], "ppid": p["ppid"]} for p in others])
                    stop_reason = "ambiguous_instance"
                    break
            # Probe status
            if probe_effective and nowt - last_status_read >= 0.2:
                last_status_read = nowt
                st = read_json(run_dir / RUN_FILES["probe_status"])
                if isinstance(st, dict):
                    probe_status = st
                    if st.get("state") == "error":
                        if not mode_components.get("manual_launch"):
                            stop_reason = "probe_error"
                            break
                    if (st.get("state") == "menu_ready" and st.get("menu_ready_auto") and
                            not probe_ready_seen and not mode_components.get("manual_launch")):
                        probe_ready_seen = True
                        probe_ready_t = nowt
                        ts("probe_menu_object_ready", note="menu-object stability heuristic; visibility not proven")
                        if not mode_components["window_observer"]:
                            stop_reason = "probe_menu_object_stable"
                            break
            # Combined auto-stop: probe menu-object stability AND screen pixels stable/non-black.
            # ManualLaunch always waits for the user's readiness marker instead.
            if (probe_ready_seen and mode_components["window_observer"]
                    and not mode_components.get("manual_launch") and nowt - last_window_read >= 0.25):
                last_window_read = nowt
                try:
                    lines = read_jsonl(run_dir / RUN_FILES["window_timeline"])
                    frames = [r for r in lines if r.get("cls") == "frame"]
                    window_frames_cache = frames[-120:]
                    valid = [f for f in frames if f.get("capture_ok")]
                    if valid:
                        if window_stable_nonblack_tail(window_frames_cache, stop_frames_required):
                            stop_reason = "probe_menu_object_stable_and_screen_stable"
                            break
                    elif nowt - probe_ready_t >= 2.0:
                        stop_reason = "probe_menu_object_stable_window_unavailable"
                        break
                except Exception:
                    pass
            # Manual marker (file)
            if marker_file and marker_file.exists():
                stop_reason = "user_observed"
                ts("user_observed_menu_ready", trigger="marker_file", path=str(marker_file),
                   note="user-observed menu readiness; not an exact native event")
                break
            # Manual marker (Enter in foreground console)
            if msvcrt is not None and stdin_tty:
                try:
                    if msvcrt.kbhit():
                        ch = msvcrt.getwch()
                        if ch in ("\r", "\n"):
                            stop_reason = "user_observed"
                            ts("user_observed_menu_ready", trigger="console_enter",
                               note="user-observed menu readiness; not an exact native event")
                            break
                except Exception:
                    msvcrt = None
            # Optional window-pixel-only fallback (explicit flag; not authoritative).
            if (mode_components["window_auto_stop"] and not probe_ready_seen
                    and mode_components["window_observer"] and nowt - last_window_read >= 0.5):
                last_window_read = nowt
                try:
                    lines = read_jsonl(run_dir / RUN_FILES["window_timeline"])
                    window_frames_cache = [r for r in lines if r.get("cls") == "frame"][-120:]
                    if window_stable_nonblack(window_frames_cache, min_streak=max(4, int(3.0 / (args.window_interval_ms / 1000.0)))):
                        stop_reason = "window_stable_nonblack"
                        break
                except Exception:
                    pass
            if elapsed >= args.timeout:
                stop_reason = "timeout"
                break
            time.sleep(0.05)
        if stop_reason == "process_exit":
            game_exited = True
            ts("game_process_exited", pid=process_pid, exit_code=(sampler.exit_code if sampler else None))
        ts("stop_triggered", reason=stop_reason, elapsed_since_launch_s=round(time.perf_counter() - t_launch, 3))
    except PrematureLaunchError as e:
        errors.append(f"premature launch rejected: {e}")
        say(f"ERROR: premature launch rejected: {e}")
        stop_reason = "premature_launch"
        ts("premature_launch_rejected", reason=str(e))
    except AmbiguousTargetError as e:
        errors.append(f"ambiguous target instance: {e}")
        say(f"ERROR: ambiguous target instance, refusing capture: {e}")
        stop_reason = "ambiguous_instance"
        ts("ambiguous_instance_refused", reason=str(e))
    except Exception as e:
        errors.append(f"capture exception: {type(e).__name__}: {e}")
        say(f"ERROR during capture: {type(e).__name__}: {e}")
        traceback.print_exc()
        stop_reason = "capture_exception"
    finally:
        stop_requested_rec = qpc_now()
        # Stop non-ETW observers first.
        if sampler is not None:
            sampler.stop()
        if observer is not None:
            observer.stop()
        # Copy UE4SS log now that the game has finished/stopped.
        log_info = collect_ue4ss_log(Path(ue4ss["root"]), run_dir,
                                     ue4ss.get("log")) if ue4ss.get("present") else {"copied": False, "note": "no UE4SS"}
        # Stop only the WPR recording this run started.
        if wpr_started and not wpr_stopped:
            etl = run_dir / RUN_FILES["etl"]
            rc, out, err = run_cmd(["wpr", "-stop", str(etl)], timeout=180)
            wpr_stopped = True
            wpr_info["stop_returncode"] = rc
            wpr_info["stopped"] = rc == 0
            if rc != 0:
                wpr_info["stop_error"] = ((out or "") + "\n" + (err or ""))[-1000:]
                errors.append("WPR stop failed; session may need manual cleanup (no unrelated sessions were touched)")
            else:
                wpr_info["etl_path"] = str(etl)
                wpr_info["etl_bytes"] = etl.stat().st_size if etl.exists() else 0
                ts("wpr_stopped", etl_bytes=wpr_info["etl_bytes"])
        manifest["capture"]["ue4ss_log_copy"] = log_info
        # Remove the probe we installed for this run (owned folder only) so the
        # normal installation is left unchanged.  A pre-existing probe is kept.
        if probe_deployed_now and not probe_preexisting and not args.keep_probe:
            target_dir = Path(ue4ss["root"]) / "Mods" / "RebirthStartupProbe"
            game_still_alive = bool(find_game_processes(exe.name))
            if game_still_alive:
                # The game still holds StartupClock.dll loaded, so the folder cannot be
                # removed yet.  Disable the probe for future launches instead: remove
                # enabled.txt (and local config).  The next run's deploy replaces it.
                disabled = False
                detail = None
                try:
                    marker = target_dir / ".startup-probe-owner"
                    owned = marker.exists() and marker.read_text(encoding="utf-8", errors="replace").strip() == "spiritsoftheuniverse/ff7r:RebirthStartupProbe:v1"
                    if owned:
                        for rel in ("enabled.txt", "Scripts/local_config.lua"):
                            p = target_dir / rel
                            if p.exists():
                                try:
                                    p.unlink()
                                except OSError as e:
                                    detail = f"{rel}: {e}"
                        disabled = not (target_dir / "enabled.txt").exists()
                    else:
                        detail = "owner marker missing or different"
                except OSError as e:
                    detail = str(e)
                manifest["capture"]["probe_cleanup"] = {
                    "attempted": True, "ok": disabled, "mode": "disabled_while_game_running",
                    "reason": "game process still running; DLL is locked so mod was disabled rather than removed",
                    "detail": detail,
                }
            else:
                uninstall = ROOT / "UNINSTALL_STARTUP_PROBE.ps1"
                if uninstall.exists():
                    urc, uout, uerr = run_cmd(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass",
                                               "-File", str(uninstall), "-UE4SSRoot", str(ue4ss["root"])], timeout=60)
                    manifest["capture"]["probe_cleanup"] = {"attempted": True, "ok": urc == 0, "mode": "uninstalled",
                                                            "output_tail": ((uout or "") + "\n" + (uerr or ""))[-500:]}
                else:
                    manifest["capture"]["probe_cleanup"] = {"attempted": False, "reason": "uninstall script missing"}
        elif probe_deployed_now:
            manifest["capture"]["probe_cleanup"] = {"attempted": False,
                                                    "reason": "pre-existing probe or -KeepProbe set"}
        # Restore any reversible probe isolation performed for non-probe modes,
        # regardless of how collection ended (normal stop, ambiguity, premature launch, exception).
        if probe_isolation is not None and probe_isolation.get("active"):
            try:
                iso_restore = restore_probe_isolation(probe_isolation)
                manifest["capture"]["probe_isolation_restore"] = iso_restore
                manifest["capture"]["probe_isolation"] = probe_isolation
                if not iso_restore.get("restored"):
                    msg = ("probe isolation restore failed: " +
                           "; ".join(iso_restore.get("errors") or []))
                    errors.append(msg)
                    say(f"ERROR: {msg}")
                else:
                    say("Probe isolation restored: prior UE4SS mod configuration files restored byte-for-byte")
            except Exception as e:
                msg = f"probe isolation restore exception: {type(e).__name__}: {e}"
                errors.append(msg)
                manifest["capture"]["probe_isolation_restore"] = {"attempted": True, "restored": False,
                                                                   "errors": [msg]}
                say(f"ERROR: {msg}")
        if sampler is not None:
            manifest["capture"]["process_sampler"] = {
                "samples": sampler.samples, "thread_samples": sampler.thread_samples,
                "max_lag_ms": round(sampler.max_lag_ms, 2), "max_sample_ms": round(sampler.max_sample_ms, 2),
                "exited": sampler.exited, "exit_code": sampler.exit_code, "errors": sampler.errors,
            }
        if observer is not None:
            manifest["capture"]["window_observer"].update({
                "samples": observer.samples, "capture_ok": observer.capture_ok,
                "capture_failures": observer.capture_failures,
                "max_schedule_lag_ms": round(observer.max_lag_ms, 2),
                "capture_methods": observer.capture_methods, "notes": observer.notes,
            })
        if probe_effective:
            st = read_json(run_dir / RUN_FILES["probe_status"])
            manifest["capture"]["probe"] = {"active": True, "last_status": st}
            if isinstance(st, dict):
                manifest["capture"]["probe"]["overhead"] = {
                    "polls": st.get("polls"), "pending_skips": st.get("pending_skips"),
                    "max_queue_delay_ms": st.get("max_queue_delay_ms"), "max_observe_ms": st.get("max_observe_ms"),
                    "avg_observe_ms": st.get("avg_observe_ms"),
                }
        else:
            manifest["capture"]["probe"] = {"active": False}

        identity = collect_identity_checks(run_dir, manifest, mode_components,
                                           sampler, observer, probe_effective)
        manifest["target_identity"] = identity
        if not identity["consistent"]:
            errors.append("target identity inconsistent across active components: " +
                          ", ".join(identity.get("inconsistent_sources") or []))
        manifest["capture"]["stop_reason"] = stop_reason
        manifest["capture"]["stop_reason_text"] = STOP_TEXT.get(stop_reason, str(stop_reason))
        manifest["capture"]["stop_qpc"] = stop_requested_rec
        manifest["capture"]["stop_utc"] = utc_ns_to_iso(clock.to_utc_ns(stop_requested_rec))
        manifest["capture"]["finished_utc"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
        manifest["errors"] = errors
        if stop_reason == "premature_launch":
            manifest["status"] = "failed_premature_launch"
        elif stop_reason == "ambiguous_instance" or not identity["consistent"]:
            manifest["status"] = "failed_ambiguous_instance"
        elif stop_reason in ("probe_menu_object_stable", "probe_menu_object_stable_and_screen_stable",
                           "probe_menu_object_stable_window_unavailable", "window_stable_nonblack"):
            manifest["status"] = "completed_auto_detected"
        elif stop_reason == "user_observed":
            manifest["status"] = "completed_user_observed"
        elif stop_reason == "timeout":
            manifest["status"] = "completed_timeout"
        elif stop_reason == "process_exit":
            manifest["status"] = "partial_game_exited"
        else:
            manifest["status"] = "failed"
        save_manifest()
        say(f"Collection stopped: {manifest['capture']['stop_reason_text']}")

    # ---------------- post-collection audits (stale writes / probe isolation) ----
    capture_audit_after = snapshot_other_capture_dirs(out_root, run_dir)
    audit_diff = diff_capture_snapshots(capture_audit_before, capture_audit_after)
    manifest["capture"]["other_capture_dirs_audit"].update({
        "files_after": len(capture_audit_after),
        "changed_files": audit_diff["changed"][:200],
        "added_files": audit_diff["added"][:200],
        "removed_files": audit_diff["removed"][:200],
        "clean": audit_diff["clean"],
    })
    if not audit_diff["clean"]:
        errors.append("stale writes detected in other capture directories during this run: " +
                      "; ".join((audit_diff["changed"] + audit_diff["added"] + audit_diff["removed"])[:5]))
        manifest["status"] = "failed_stale_capture_write"
    log_text = None
    ue4ss_log_path = run_dir / RUN_FILES["ue4ss_log"]
    if ue4ss_log_path.exists():
        try:
            log_text = ue4ss_log_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            log_text = None
    probe_log = verify_probe_log(log_text, run_id)
    is_probe_mode = bool(mode_components.get("probe"))
    if not actual.get("ue4ss_present"):
        probe_ok = True
        probe_reason = "ue4ss_absent"
    elif is_probe_mode:
        if probe_effective:
            probe_ok = bool(probe_log.get("checked")) and bool(probe_log.get("probe_executed")) and \
                       not probe_log.get("stale_capture_write_evidence")
            probe_reason = None if probe_ok else "probe mode expected owned probe execution without stale capture references"
        else:
            probe_ok = True
            probe_reason = "probe mode not effective (external_only fallback)"
    else:
        probe_ok = bool(probe_log.get("checked")) and not probe_log.get("probe_executed") and \
                   not probe_log.get("stale_capture_write_evidence")
        if not probe_log.get("checked"):
            probe_reason = "UE4SS log unavailable; cannot verify probe isolation"
        elif probe_log.get("probe_executed"):
            probe_reason = "RebirthStartupProbe executed in a non-probe capture mode"
        elif probe_log.get("stale_capture_write_evidence"):
            probe_reason = "probe log references a stale/previous capture directory"
        else:
            probe_reason = None
    probe_log["mode"] = "probe" if is_probe_mode else "non_probe"
    probe_log["ok"] = bool(probe_ok)
    probe_log["failure_reason"] = probe_reason
    manifest["capture"]["probe_isolation_verification"] = probe_log
    if not probe_ok:
        msg = f"probe isolation verification failed: {probe_reason}"
        errors.append(msg)
        say(f"ERROR: {msg}")
        manifest["status"] = "failed_probe_isolation"
    manifest["errors"] = errors
    save_manifest()

    # ---------------- offline post-processing ----------------
    if manifest.get("status", "").startswith("failed"):
        manifest["analysis"] = {"summary_generated": False,
                                "error": f"refused: capture status {manifest.get('status')}; no combined analysis produced"}
        manifest["errors"] = errors
        save_manifest()
        say(f"Refusing offline analysis: capture status {manifest.get('status')}. Raw observations are kept local only.")
        return 1
    say("Post-processing: ETW extraction, UE4SS log timeline, offline analysis...")
    # Update actual config after run (probe installed state etc.) is already recorded.
    if manifest.get("process", {}).get("pid") and wpr_info.get("stopped") and (run_dir / RUN_FILES["etl"]).exists():
        creation_ns = manifest["process"].get("creation_time_utc_ns") or 0
        since = max(0, int(creation_ns) - 2_000_000_000) if creation_ns else 0
        until = int(clock.to_utc_ns(qpc_now()))
        res = etw_extract.extract(run_dir / RUN_FILES["etl"], run_dir / RUN_FILES["etw_events"],
                                  run_dir / RUN_FILES["etw_meta"], int(manifest["process"]["pid"]),
                                  since, until)
        manifest["capture"]["etw_extract"] = {k: v for k, v in res.items() if k != "meta"}
        if not res.get("ok"):
            errors.append(f"ETW extraction failed: {res.get('error')}")
            say(f"ETW extraction failed: {res.get('error')}")
        else:
            say(f"ETW events extracted: {res.get('events_written')} events, lost={res.get('events_lost')}")
        save_manifest()
    elif not mode_components["etw"] or wpr_info.get("skipped_reason"):
        manifest["capture"]["etw_extract"] = {"ok": False, "error": wpr_info.get("skipped_reason") or "disabled"}
        save_manifest()

    # Require real ETW payload for modes that request ETW: reject captures with no
    # sample or context-switch events rather than classifying them as successful.
    if mode_components["etw"]:
        meta = read_json(run_dir / RUN_FILES["etw_meta"], {}) or {}
        counts = meta.get("counts") or {}
        sample_events = int(counts.get("sample") or 0)
        cswitch_events = int(counts.get("cswitch") or 0)
        ready_events = int(counts.get("ready") or 0)
        etw_ok = bool(meta.get("events_written") and sample_events > 0 and cswitch_events > 0)
        manifest["capture"]["etw_completeness"] = {
            "required": True, "events_written": meta.get("events_written"),
            "sample_events": sample_events, "cswitch_events": cswitch_events,
            "ready_events": ready_events, "events_lost": meta.get("events_lost"),
            "ok": etw_ok,
        }
        if not etw_ok:
            msg = (f"ETW required but incomplete: events_written={meta.get('events_written')} "
                   f"sample={sample_events} cswitch={cswitch_events}")
            errors.append(msg)
            say(f"ERROR: {msg}")
            manifest["status"] = "failed_etw_incomplete"
            manifest["errors"] = errors
            manifest["analysis"] = {"summary_generated": False,
                                    "error": "refused: ETW required but no usable sample/context-switch events"}
            save_manifest()
            return 1
        save_manifest()

    # ETW identity/ambiguity check after extraction (target PID present, no other
    # Rebirth instances overlapping the capture window).
    if manifest.get("target_identity") is not None:
        identity = augment_identity_with_etw(manifest["target_identity"], run_dir, manifest)
        manifest["target_identity"] = identity
        _eth = identity.get("etw") or {}
        if _eth.get("target_process_start_observed"):
            manifest.setdefault("process", {})["etw_process_start_utc_ns"] = _eth.get("target_process_start_utc_ns")
            manifest["process"]["s00_anchor_basis"] = "etw_process_start_event_for_target_gameplay_pid"
            manifest["process"]["s00_anchor_note"] = (
                "S00 anchored to the ETW kernel ProcessStart event of the validated gameplay PID "
                f"{manifest.get('process', {}).get('pid')} (launcher process start is not S00)")
        elif mode_components["etw"]:
            errors.append("ETW ProcessStart anchor unavailable for the validated gameplay PID")
            manifest["status"] = "failed_etw_anchor"
            manifest["errors"] = errors
            manifest["analysis"] = {"summary_generated": False,
                                    "error": "refused: ETW ProcessStart anchor for target gameplay PID unavailable"}
            save_manifest()
            say("Refusing offline analysis: ETW ProcessStart anchor for the gameplay PID is unavailable.")
            return 1
        if not identity.get("consistent") or identity.get("ambiguous"):
            errors.append("target identity invalid after ETW check: inconsistent=" +
                          ",".join(identity.get("inconsistent_sources") or []) +
                          (" ambiguous=" + str(identity.get("ambiguity_reason")) if identity.get("ambiguous") else ""))
            manifest["status"] = "failed_ambiguous_instance"
            manifest["errors"] = errors
            manifest["analysis"] = {"summary_generated": False,
                                    "error": "refused: ETW revealed ambiguous or inconsistent target identity"}
            save_manifest()
            say("Refusing offline analysis: ETW identity check failed (ambiguous or inconsistent target).")
            return 1
        save_manifest()

    # Offline analysis (also works for partial captures).
    summary = None
    try:
        from .analyze_startup import analyze_run
        summary = analyze_run(run_dir)
        manifest["analysis"] = {"summary_generated": True, "bundle": str(run_dir / "analysis_bundle")}
    except Exception as e:
        errors.append(f"analysis failed: {type(e).__name__}: {e}")
        manifest["analysis"] = {"summary_generated": False, "error": f"{type(e).__name__}: {e}"}
        say(f"Analysis error: {type(e).__name__}: {e}")
        traceback.print_exc()
    manifest["errors"] = errors
    save_manifest()

    # ---------------- final console summary ----------------
    if summary:
        print_summary(summary, run_dir)
    else:
        say(f"Capture finished with status {manifest.get('status')}; no summary was produced.")
        say(f"Raw run directory: {run_dir}")
    return 0 if manifest.get("status", "").startswith(("completed", "partial")) else 1


def fmt_ms(v):
    if v is None:
        return "unresolved"
    return f"{v/1000.0:.2f} s"


def print_summary(summary: dict, run_dir: Path):
    """Print the required completion summary after a capture."""
    say("")
    say("================ RebirthStartupProbe summary ================")
    m = summary.get("metrics", {})
    say(f"Status: {summary.get('status')}")
    say(f"Total observed startup duration (S00->stop): {fmt_ms(m.get('total_observed_startup_ms'))}")
    b = m.get("black_screen", {})
    say(f"Observed black-screen duration: {fmt_ms(b.get('observed_black_ms'))} "
        f"(from {b.get('basis')}; confidence={b.get('confidence')})")
    mr = m.get("menu_readiness", {})
    say(f"Main-menu readiness time: {fmt_ms(mr.get('time_from_process_creation_ms'))} "
        f"(kind={mr.get('kind')}, confidence={mr.get('confidence')})")
    say("Top CPU hotspots (statistical ETW sampling, if available):")
    hs = summary.get("top_cpu_hotspots", [])
    if hs:
        for h in hs[:5]:
            say(f"  - {h.get('function_label')} rva={h.get('function_rva')} incl={h.get('inclusive_pct')}% "
                f"excl={h.get('exclusive_pct')}% est_cpu_ms={h.get('estimated_cpu_ms')} calls={h.get('sample_count')}")
    else:
        say("  - unavailable: " + "; ".join(summary.get("evidence_gaps", [])[:2]))
    say("Top blocking operations:")
    bl = summary.get("top_blockers", [])
    if bl:
        for x in bl[:5]:
            say(f"  - {x.get('label')} ({x.get('kind')}) {x.get('duration_ms')} ms confidence={x.get('confidence')}")
    else:
        say("  - unavailable in this capture (see unresolved evidence)")
    say("Largest file-loading contributors:")
    fl = summary.get("largest_file_contributors", [])
    if fl:
        for x in fl[:5]:
            say(f"  - {x.get('path')} bytes_read={x.get('bytes_read')} ops={x.get('read_ops')} "
                f"seconds={x.get('read_seconds')} class={x.get('class')}")
    else:
        say("  - unavailable (no file IO events captured)")
    loss = summary.get("etw_event_loss", {})
    say(f"ETW event-loss statistics: {json.dumps(loss, ensure_ascii=False)}")
    say("Unresolved evidence:")
    unres = summary.get("unresolved", [])
    if unres:
        for u in unres[:15]:
            say(f"  - {u}")
    else:
        say("  - none reported")
    say(f"Analysis bundle: {run_dir / 'analysis_bundle'}")
    say("=============================================================")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="RebirthStartupProbe external startup capture orchestrator")
    p.add_argument("--capture-mode", choices=list(CAPTURE_MODES), default="full",
                   help="diagnostic component selection: full | etw_only | etw_process_sampler | etw_window_observer | etw_probe")
    p.add_argument("--out-dir", default=str(ROOT / "captures" / "startup"))
    p.add_argument("--run-id", default=None)
    p.add_argument("--exe", default=str(DEFAULT_EXE))
    p.add_argument("--launch-mode", choices=["direct", "steam"], default="steam",
                   help="automatic launch path; defaults to Steam AppID 2909400 URI (direct is legacy/opt-in)")
    p.add_argument("--steam-uri", default=DEFAULT_STEAM_URI)
    p.add_argument("--manual-launch", action="store_true",
                   help="start ETW first, prompt the user to launch through Steam, wait for the gameplay child; never launches the executable directly")
    p.add_argument("--mod-configuration", choices=["auto", "full", "ue4ss_only", "vanilla"], default="auto")
    p.add_argument("--cache-condition", choices=["unknown", "warm", "post_reboot"], default="unknown")
    p.add_argument("--probe-configuration", choices=["auto", "ue4ss", "external_only"], default="auto")
    p.add_argument("--timeout", type=int, default=300)
    p.add_argument("--process-interval-ms", type=int, default=100)
    p.add_argument("--thread-interval-ms", type=int, default=250)
    p.add_argument("--window-interval-ms", type=int, default=250)
    p.add_argument("--no-etw", action="store_true")
    p.add_argument("--no-window-observe", action="store_true")
    p.add_argument("--window-auto-stop", action="store_true",
                   help="allow pixel-stability fallback to stop capture (low confidence; off by default)")
    p.add_argument("--keep-thumbnails", action="store_true")
    p.add_argument("--manual-marker-file", default=None)
    p.add_argument("--allow-running", action="store_true")
    p.add_argument("--keep-probe", action="store_true")
    p.add_argument("--dry-run", action="store_true")
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    return capture(args)


if __name__ == "__main__":
    sys.exit(main())

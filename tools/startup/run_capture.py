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
import json
import math
import os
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
from .process_sampler import (ProcessSampler, find_game_processes, process_creation_utc_ns, list_processes)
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
}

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


def wpr_profile_valid() -> tuple[bool, str]:
    if not WPRP.exists():
        return False, "wprp missing"
    rc, out, err = run_cmd(["wpr", "-profiledetails", f"{WPRP}!{WPR_PROFILE}"], timeout=60)
    return rc == 0, ((out or "") + "\n" + (err or ""))[-1500:]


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
# Main capture flow
# ---------------------------------------------------------------------------
def capture(args) -> int:
    global _log_file
    out_root = Path(args.out_dir).resolve()
    run_id = args.run_id or new_run_id()
    run_dir = out_root / run_id
    run_dir.mkdir(parents=True, exist_ok=False)
    _log_file = open(run_dir / RUN_FILES["launcher_log"], "w", encoding="utf-8", newline="\n")
    manifest = empty_manifest(run_id)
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
    running = find_game_processes(exe.name)
    if running and not args.allow_running:
        say(f"ERROR: Rebirth is already running (pid {running[0]['pid']}). Close it first.")
        manifest["status"] = "failed_preflight"
        manifest["unresolved"] = ["game already running; capture requires a fresh launch"]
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
        "elevated": fp.is_admin(),
        "wpr": {"requested": not args.no_etw, "profile_path": str(WPRP), "profile_name": WPR_PROFILE,
                "owned_session": False, "started": False},
        "process_sampler_interval_ms": args.process_interval_ms,
        "thread_sampler_interval_ms": args.thread_interval_ms,
        "window_observer": {"enabled": not args.no_window_observe, "interval_ms": args.window_interval_ms,
                            "keep_thumbnails": bool(args.keep_thumbnails)},
        "manual_marker_file": args.manual_marker_file,
        "auto_stop_kinds": ["probe_menu_object_stable", "user_observed", "timeout",
                            "window_stable_nonblack" if args.window_auto_stop else "window_stable_nonblack(disabled)"],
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

    # ---------------- probe deployment ----------------
    probe_preexisting = bool(actual.get("probe_installed"))
    probe_deployed_now = False
    probe_requested = (args.probe_configuration == "ue4ss" or
                       (args.probe_configuration == "auto" and actual.get("ue4ss_present")))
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
        else:
            errors.append("probe deploy failed; continuing external-only")
            say("WARNING: probe deploy failed; continuing external-only")
    elif args.probe_configuration == "ue4ss" and not actual.get("ue4ss_present"):
        errors.append("UE4SS not detected; probe configuration falls back to external_only")
        say("WARNING: UE4SS not detected; continuing external-only")
    save_manifest()
    probe_effective = manifest["installed_configuration"]["actual"]["probe_configuration_effective"] == "external_plus_ue4ss"
    if not probe_effective:
        # Remove stale probe status/output from a previous run if the mod is still installed.
        pass

    # ---------------- pre-launch ETW / coordinators ----------------
    wpr_info = manifest["capture"]["wpr"]
    wpr_started = False
    wpr_skip_reason = None
    if args.no_etw:
        wpr_skip_reason = "disabled_by_option"
    else:
        valid, detail = wpr_profile_valid()
        wpr_info["profile_valid"] = valid
        if not valid:
            wpr_skip_reason = "profile_validation_failed"
            wpr_info["profile_detail"] = detail[-1000:]
        elif not fp.is_admin():
            wpr_skip_reason = "not_elevated"
            wpr_info["detail"] = "WPR kernel/file/stack collection requires an elevated process"
        else:
            rec, text = wpr_recording()
            wpr_info["existing_session"] = rec
            wpr_info["status_text_before"] = text[-500:]
            if rec:
                wpr_skip_reason = "existing_unrelated_wpr_session"
                wpr_info["detail"] = "an unrelated WPR recording is active; refusing to interfere"
    if wpr_skip_reason:
        wpr_info["skipped_reason"] = wpr_skip_reason
        errors.append(f"ETW unavailable: {wpr_skip_reason}")
        say(f"ETW unavailable: {wpr_skip_reason} (continuing with non-ETW observers)")
    else:
        rc, out, err = run_cmd(["wpr", "-start", f"{WPRP}!{WPR_PROFILE}", "-filemode"], timeout=120)
        if rc == 0:
            wpr_started = True
            wpr_info.update({"started": True, "owned_session": True, "start_utc": utc_ns_to_iso(clock.to_utc_ns(qpc_now()))})
            ts("wpr_started")
            say("WPR collection started (owned by this run)")
        else:
            wpr_skip_reason = "wpr_start_failed"
            wpr_info["start_error"] = ((out or "") + "\n" + (err or ""))[-1000:]
            errors.append("ETW start failed; see capture.wpr.start_error")
            say("WARNING: WPR start failed; continuing without ETW")

    stop_reason = None
    process_pid = None
    sampler = None
    observer = None
    probe_status = None
    launch_rec = None
    stop_requested_rec = None
    game_exited = False
    window_thread = None
    frame_thread = None
    wpr_stopped = False
    t_launch = time.perf_counter()

    try:
        # ---------------- launch ----------------
        ts("launch_dispatch_begin", method=args.launch_mode, note="launch request issued; NOT process creation")
        if args.launch_mode == "steam":
            try:
                os.startfile(args.steam_uri)
                launch_rec = ts("launch_dispatched", method="steam_uri", uri=args.steam_uri)
            except Exception as e:
                errors.append(f"steam launch failed: {e}")
                raise
        else:
            proc = subprocess.Popen([str(exe)], cwd=str(exe_dir))
            launch_rec = ts("launch_dispatched", method="direct_exe", exe=str(exe), launcher_child_pid=proc.pid)
        manifest["launch"] = {"method": args.launch_mode, "dispatched": launch_rec,
                              "note": "launch dispatch time is not process creation time"}

        # ---------------- find process ----------------
        say("Waiting for Rebirth process (ff7rebirth_.exe)...")
        deadline_find = time.perf_counter() + 90
        while time.perf_counter() < deadline_find:
            found = find_game_processes(exe.name)
            if found:
                process_pid = found[0]["pid"]
                break
            if args.launch_mode == "direct" and proc.poll() is not None and proc.returncode not in (0, None):
                # Direct launch exited immediately; try Steam once as a fallback.
                errors.append(f"direct launch exited early with code {proc.returncode}; trying Steam launch")
                say(f"Direct launch exited early ({proc.returncode}); falling back to Steam launch")
                try:
                    os.startfile(args.steam_uri)
                except Exception as e:
                    errors.append(f"steam fallback failed: {e}")
                break
            time.sleep(0.02)
        if process_pid is None and args.launch_mode == "direct":
            deadline_find = time.perf_counter() + 30
            while time.perf_counter() < deadline_find:
                found = find_game_processes(exe.name)
                if found:
                    process_pid = found[0]["pid"]
                    break
                time.sleep(0.03)
        if process_pid is None:
            raise RuntimeError("Rebirth process was not observed within the launch timeout")
        found_qpc = qpc_now()
        creation_ns = process_creation_utc_ns(process_pid)
        ts("process_observed", pid=process_pid, process_creation_utc_ns=creation_ns,
           poll_uncertainty_ms=30, note="first launcher poll that saw the process; NOT exact creation time")
        manifest["process"] = {
            "pid": process_pid,
            "creation_time_utc_ns": creation_ns,
            "creation_time_utc": utc_ns_to_iso(creation_ns),
            "creation_source": "GetProcessTimes(CreationTime) (15.6 ms resolution on Windows)",
            "first_observed_utc_ns": clock.to_utc_ns(found_qpc),
            "first_observed_poll_uncertainty_ms": 30,
            "process_name": "ff7rebirth_.exe",
        }
        manifest["launch"]["launcher_process_tree_hint"] = [
            {"pid": p["pid"], "ppid": p["ppid"], "name": p["name"]} for p in list_processes()
            if p["name"].lower() in ("steam.exe", "steamwebhelper.exe", "ff7rebirth_.exe")
        ][:20]
        save_manifest()
        say(f"Process observed: pid={process_pid}, created {manifest['process']['creation_time_utc']}")
        ts("collectors_starting", pid=process_pid)

        sampler = ProcessSampler(process_pid, run_dir / RUN_FILES["process_samples"],
                                 run_dir / RUN_FILES["thread_samples"], clock,
                                 interval_ms=args.process_interval_ms, thread_interval_ms=args.thread_interval_ms)
        sampler.start()
        if not args.no_window_observe:
            thumb_dir = run_dir / "thumbnails" if args.keep_thumbnails else None
            observer = WindowObserver(process_pid, run_dir / RUN_FILES["window_timeline"], clock,
                                      summary_path=run_dir / "window_observer_summary.json",
                                      interval_ms=args.window_interval_ms, window_poll_ms=50,
                                      keep_thumbnails=bool(args.keep_thumbnails), thumbnail_dir=thumb_dir)
            observer.start()

        # ---------------- wait loop ----------------
        say("Startup capture active. Waiting for readiness...")
        if not probe_effective:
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
        marker_file = Path(args.manual_marker_file) if args.manual_marker_file else None
        last_status_read = 0.0
        window_frames_cache = []
        last_window_read = 0.0
        probe_ready_seen = False
        probe_ready_t = 0.0
        stop_frames_required = max(4, int(math.ceil(1.0 / (args.window_interval_ms / 1000.0))) + 1)
        while True:
            elapsed = time.perf_counter() - start_wait
            alive = bool(find_game_processes(exe.name))
            if not alive:
                game_exited = True
                stop_reason = "process_exit"
                break
            # Probe status
            nowt = time.perf_counter()
            if probe_effective and nowt - last_status_read >= 0.2:
                last_status_read = nowt
                st = read_json(run_dir / RUN_FILES["probe_status"])
                if isinstance(st, dict):
                    probe_status = st
                    if st.get("state") == "error":
                        stop_reason = "probe_error"
                        break
                    if st.get("state") == "menu_ready" and st.get("menu_ready_auto") and not probe_ready_seen:
                        probe_ready_seen = True
                        probe_ready_t = nowt
                        ts("probe_menu_object_ready", note="menu-object stability heuristic; visibility not proven")
                        if args.no_window_observe:
                            stop_reason = "probe_menu_object_stable"
                            break
            # Combined auto-stop: probe menu-object stability AND screen pixels stable/non-black.
            if probe_ready_seen and not args.no_window_observe and nowt - last_window_read >= 0.25:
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
            if (args.window_auto_stop and not probe_ready_seen and not args.no_window_observe
                    and nowt - last_window_read >= 0.5):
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

        manifest["capture"]["stop_reason"] = stop_reason
        manifest["capture"]["stop_reason_text"] = STOP_TEXT.get(stop_reason, str(stop_reason))
        manifest["capture"]["stop_qpc"] = stop_requested_rec
        manifest["capture"]["stop_utc"] = utc_ns_to_iso(clock.to_utc_ns(stop_requested_rec))
        manifest["capture"]["finished_utc"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
        manifest["errors"] = errors
        if stop_reason in ("probe_menu_object_stable", "probe_menu_object_stable_and_screen_stable",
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

    # ---------------- offline post-processing ----------------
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
    elif args.no_etw or wpr_info.get("skipped_reason"):
        manifest["capture"]["etw_extract"] = {"ok": False, "error": wpr_info.get("skipped_reason") or "disabled"}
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
    p.add_argument("--out-dir", default=str(ROOT / "captures" / "startup"))
    p.add_argument("--run-id", default=None)
    p.add_argument("--exe", default=str(DEFAULT_EXE))
    p.add_argument("--launch-mode", choices=["direct", "steam"], default="direct")
    p.add_argument("--steam-uri", default=DEFAULT_STEAM_URI)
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

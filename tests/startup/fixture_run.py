"""Synthetic RebirthStartupProbe run fixture (self-contained; no game required)."""
from __future__ import annotations

import json
import struct
from datetime import datetime, timezone
from pathlib import Path

QPC_FREQ = 10_000_000
QPC_OFFSET_UTC = 1_700_000_000_000_000_000  # utc_ns = QPC_OFFSET_UTC + qpc*100
Q0 = 2_000_000_000_000
BASE_UTC = QPC_OFFSET_UTC + Q0 * 100
IMAGE_BASE = 0x140000000
PID = 4242
MAIN_TID = 5001
WORKER_TID = 5002


def utc_ns_at(seconds: float) -> int:
    return int(BASE_UTC + seconds * 1e9)


def qpc_at(seconds: float) -> int:
    return int(Q0 + seconds * QPC_FREQ)


def make_fake_pe(path: Path) -> None:
    """Minimal x64 PE with .text + .pdata exception entries (functions at 0x1000,0x1100,0x1200)."""
    size = 0x4000
    b = bytearray(size)
    b[0:2] = b"MZ"
    struct.pack_into("<I", b, 0x3C, 0x80)
    pe = 0x80
    b[pe:pe + 4] = b"PE\0\0"
    # COFF: machine, nsections, timestamp, ptrsym, numsym, optsize, characteristics
    struct.pack_into("<HHIIIHH", b, pe + 4, 0x8664, 2, 0x6A16CED2, 0, 0, 240, 0x2022)
    opt = pe + 24
    struct.pack_into("<H", b, opt, 0x20B)
    struct.pack_into("<I", b, opt + 16, 0x1000)  # entry point
    struct.pack_into("<Q", b, opt + 24, IMAGE_BASE)
    struct.pack_into("<I", b, opt + 56, size)  # SizeOfImage
    struct.pack_into("<I", b, opt + 108, 16)  # NumberOfRvaAndSizes
    # data directory 3 = exception table (.pdata)
    struct.pack_into("<II", b, opt + 112 + 3 * 8, 0x2000, 3 * 12)
    sec = opt + 240
    # .text
    struct.pack_into("<8sIIIIIIHHI", b, sec, b".text\0\0\0", 0x1000, 0x1000, 0x1000, 0x400, 0, 0, 0, 0, 0x60000020)
    # .pdata
    struct.pack_into("<8sIIIIIIHHI", b, sec + 40, b".pdata\0\0", 0x1000, 0x2000, 0x1000, 0x1400, 0, 0, 0, 0, 0x40000040)
    entries = [(0x1000, 0x1100, 0x3000), (0x1100, 0x1200, 0x3010), (0x1200, 0x1300, 0x3020)]
    for i, (s, e, u) in enumerate(entries):
        struct.pack_into("<III", b, 0x1400 + i * 12, s, e, u)
    path.write_bytes(bytes(b))


def jwrite(path: Path, obj):
    path.write_text(json.dumps(obj, indent=2) + "\n", encoding="utf-8")


def jlwrite(path: Path, rows):
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        for r in rows:
            f.write(json.dumps(r, separators=(",", ":")) + "\n")


def local_ts(utc_ns: int) -> str:
    dt = datetime.fromtimestamp(utc_ns / 1e9).astimezone()
    return dt.strftime("%Y-%m-%d %H:%M:%S.%f") + "0"


def probe_clock(utc_ns: int):
    return {"qpc": Q0 + int((utc_ns - BASE_UTC) / 100), "qpc_freq": QPC_FREQ,
            "utc_ft": int(utc_ns / 100) + 116444736000000000, "src": "clock"}


def build_fixture_run(run_dir: Path, *, include_etw: bool = True, include_probe: bool = True,
                      include_window: bool = True, user_observed: bool = False) -> Path:
    run_dir.mkdir(parents=True, exist_ok=True)
    exe = run_dir / "fixture_exe.exe"
    make_fake_pe(exe)
    # ---- manifest ----
    manifest = {
        "schema_version": 1, "probe_version": "startup-probe-1", "run_id": run_dir.name,
        "status": "completed_user_observed" if user_observed else "completed_auto_detected",
        "scenario": {"requested": {"mod_configuration": "full", "cache_condition": "unknown",
                                    "probe_configuration": "ue4ss"},
                     "actual": {"classification": "ue4ss_with_optional_mods",
                                "probe_configuration_effective": "external_plus_ue4ss" if include_probe else "external_only",
                                "probe_installed": include_probe},
                     "note": "fixture"},
        "launch": {"method": "direct_exe", "dispatched": {"utc_ns": utc_ns_at(-2.5)}},
        "executable": {"path": str(exe), "sha256": "fixture", "matches_pinned": False,
                       "pe_timestamp": hex(0x6A16CED2), "image_size": hex(0x4000), "file_size": exe.stat().st_size},
        "process": {"pid": PID, "creation_time_utc_ns": utc_ns_at(0.0),
                    "creation_time_utc": "2023-11-14T22:13:20.000000+00:00",
                    "creation_source": "GetProcessTimes", "first_observed_utc_ns": utc_ns_at(0.05)},
        "environment": {"logical_cpus": 16, "ram_total_gb": 32.0},
        "installed_configuration": {
            "actual": {"classification": "ue4ss_with_optional_mods", "ue4ss_present": True,
                       "probe_installed": include_probe,
                       "probe_configuration_effective": "external_plus_ue4ss" if include_probe else "external_only",
                       "third_party_mod_names": ["ModA", "ModB", "FastCombatSwitching"]},
            "mods": {"mods": [{"name": "ModA", "enabled_txt": True, "files": []},
                              {"name": "ModB", "enabled_txt": True, "files": []},
                              {"name": "FastCombatSwitching", "enabled_txt": True, "files": []}]},
        },
        "capture": {
            "probe_version": "startup-probe-1", "elevated": include_etw,
            "wpr": {"requested": True, "started": include_etw, "owned_session": include_etw,
                    "profile_name": "RebirthStartup", "stopped": include_etw,
                    "skipped_reason": None if include_etw else "not_elevated"},
            "probe": {"active": include_probe, "overhead": {"polls": 80, "pending_skips": 0, "max_queue_delay_ms": 12.0,
                                                             "max_observe_ms": 4.2, "avg_observe_ms": 1.8}},
            "stop_reason": "user_observed" if user_observed else "probe_menu_object_stable",
            "stop_reason_text": "fixture",
            "stop_qpc": qpc_at(60.0), "qpc_freq": QPC_FREQ,
            "stop_utc": "2023-11-14T22:14:20.000000+00:00",
            "process_sampler": {"samples": 60, "thread_samples": 30, "max_lag_ms": 3.0},
            "window_observer": {"enabled": include_window, "samples": 230, "capture_ok": 230, "capture_failures": 0},
        },
        "errors": [], "unresolved": [], "limitations": [], "files": {}, "analysis": {},
    }
    jwrite(run_dir / "manifest.json", manifest)
    # ---- launcher timestamps ----
    ts = [
        {"name": "launcher_invoked", "qpc": qpc_at(-3.0), "qpc_freq": QPC_FREQ, "utc_ns": utc_ns_at(-3.0)},
        {"name": "launch_dispatch_begin", "qpc": qpc_at(-2.5), "qpc_freq": QPC_FREQ, "utc_ns": utc_ns_at(-2.5)},
        {"name": "launch_dispatched", "qpc": qpc_at(-2.45), "qpc_freq": QPC_FREQ, "utc_ns": utc_ns_at(-2.45)},
        {"name": "stop_triggered", "qpc": qpc_at(60.0), "qpc_freq": QPC_FREQ, "utc_ns": utc_ns_at(60.0)},
    ]
    if user_observed:
        ts.insert(3, {"name": "user_observed_menu_ready", "qpc": qpc_at(45.0), "qpc_freq": QPC_FREQ,
                      "utc_ns": utc_ns_at(45.0), "trigger": "console_enter"})
    jlwrite(run_dir / "launcher_timestamps.jsonl", ts)

    # ---- process / thread samples ----
    ps = []
    for i in range(61):
        t = float(i)
        ps.append({
            "qpc": qpc_at(t), "qpc_freq": QPC_FREQ, "utc_ns": utc_ns_at(t), "status": "ok",
            "cpu_user_s": 10.0 + t * 0.5, "cpu_kernel_s": 2.0 + t * 0.1,
            "working_set_bytes": int((1500 + t * 80) * 1048576), "private_bytes": int((1200 + t * 70) * 1048576),
            "page_faults": int(1000 + t * 500), "io_read_bytes": int((100 + t * 50) * 1048576),
            "io_read_ops": 100 + i * 50, "io_write_bytes": int((10 + t) * 1048576), "io_write_ops": 10 + i,
            "handles": 100 + i, "running": True, "sampler_lag_ms": 0.5,
        })
    jlwrite(run_dir / "process_samples.jsonl", ps)
    ths = []
    for i in range(31):
        t = i * 2.0
        ths.append({
            "qpc": qpc_at(t), "qpc_freq": QPC_FREQ, "utc_ns": utc_ns_at(t),
            "threads": [
                {"tid": MAIN_TID, "cpu_user_s": 8.0 + t * 0.4, "cpu_kernel_s": 1.0 + t * 0.05,
                 "creation_utc_ns": utc_ns_at(0.01)},
                {"tid": WORKER_TID, "cpu_user_s": 2.0 + t * 0.3, "cpu_kernel_s": 0.5 + t * 0.05,
                 "creation_utc_ns": utc_ns_at(0.2)},
                {"tid": 5003, "cpu_user_s": 0.1 + t * 0.01, "cpu_kernel_s": t * 0.01,
                 "creation_utc_ns": utc_ns_at(0.1)},
            ],
        })
    jlwrite(run_dir / "thread_samples.jsonl", ths)

    # ---- probe events ----
    pe = []
    if include_probe:
        def pev(kind, t, data=None):
            pe.append({"kind": kind, "seq": len(pe) + 1, "run_id": run_dir.name,
                       "clock": probe_clock(utc_ns_at(t)), "data": data or {}})
        pev("probe_loaded", 0.9, {"poll_ms": 500, "clock_available": True})
        pev("probe_initialized", 0.92)
        pev("game_thread_dispatch", 2.5)
        pev("object_first_seen", 3.0, {"group": "subsystem", "class": "EndGameInstance"})
        pev("milestone_candidate", 3.0, {"milestone": "S06", "basis": "object_first_seen", "cls": "EndGameInstance",
                                          "confidence": "inferred"})
        pev("object_first_seen", 3.5, {"group": "asset", "class": "AssetManager"})
        pev("milestone_candidate", 3.5, {"milestone": "S07", "basis": "object_first_seen", "cls": "AssetManager",
                                          "confidence": "inferred"})
        pev("object_first_seen", 4.0, {"group": "data", "class": "EndDataObjectBase"})
        pev("milestone_candidate", 4.0, {"milestone": "S08", "basis": "object_first_seen", "cls": "EndDataObjectBase",
                                          "confidence": "inferred"})
        pev("object_first_seen", 20.0, {"group": "loading", "class": "Com_Loading_C"})
        pev("milestone_candidate", 20.0, {"milestone": "S11", "basis": "object_first_seen", "cls": "Com_Loading_C",
                                          "confidence": "inferred"})
        pev("milestone_candidate", 35.0, {"milestone": "S12", "basis": "object_disappeared", "cls": "Com_Loading_C",
                                          "confidence": "inferred"})
        pev("object_first_seen", 40.0, {"group": "menu", "class": "MainMenu_Base_C"})
        pev("milestone_candidate", 40.0, {"milestone": "S13", "basis": "object_first_seen", "cls": "MainMenu_Base_C",
                                          "confidence": "inferred"})
        pev("menu_object_stable", 43.0, {"polls": 6, "cls": "MainMenu_Base_C"})
        jwrite(run_dir / "probe_status.json", {
            "schema": 1, "run_id": run_dir.name, "state": "menu_ready", "polls": 86, "pending_skips": 0,
            "max_queue_delay_ms": 12.0, "max_observe_ms": 4.2, "avg_observe_ms": 1.8, "poll_ms": 500,
            "menu_ready_auto": True, "loading_seen": True, "loading_cleared": True, "menu_seen": True,
            "stable_polls": 6, "clock": probe_clock(utc_ns_at(43.0)),
        })
    else:
        jwrite(run_dir / "probe_status.json", {})
    jlwrite(run_dir / "probe_events.jsonl", pe)
    jlwrite(run_dir / "probe_samples.jsonl", [{"t": probe_clock(utc_ns_at(1.0)), "poll": 1}])

    # ---- window timeline ----
    if include_window:
        wt = [{"cls": "window", "seq": 0, "qpc": qpc_at(1.2), "qpc_freq": QPC_FREQ, "utc_ns": utc_ns_at(1.2),
               "event": "window_found", "candidates": 1, "uncertainty_ms": 50.0,
               "window": {"hwnd": 1234, "visible": True, "iconic": False, "title": "FINAL FANTASY VII REBIRTH",
                          "area": 2560 * 1440, "rect": [0, 0, 2560, 1440], "client": [0, 0, 2560, 1440],
                          "owner_tid": MAIN_TID}}]
        # frames at 4 Hz from 1.5s to 60s
        t = 1.5
        seq = 1
        idx = 0
        while t <= 60.0:
            if t < 15.0:
                mean, near, diff = 0.2, 100.0, 0.0
            elif t < 43.5:
                # animated/loading content: non-black with changing frames
                mean = 30.0 + (idx % 5) * 4.0
                near = 40.0
                diff = 3.0 if idx % 2 == 0 else 0.5
            else:
                mean = 60.0 + (idx % 2) * 0.1
                near = 10.0
                diff = 0.1
            wt.append({"cls": "frame", "seq": seq, "qpc": qpc_at(t), "qpc_freq": QPC_FREQ,
                       "utc_ns": utc_ns_at(t), "capture_ok": True, "method": "screen", "hwnd": 1234,
                       "owner_tid": MAIN_TID, "foreground": True, "region": [0, 0, 2560, 1440],
                       "mean_luma": mean, "near_black_pct": near, "frame_diff": diff, "max_luma": mean + 10})
            seq += 1
            idx += 1
            t = 1.5 + idx * 0.25
        jlwrite(run_dir / "window_timeline.jsonl", wt)
        jwrite(run_dir / "window_observer_summary.json", {
            "pid": PID, "samples": len(wt) - 1, "capture_ok": len(wt) - 1, "capture_failures": 0,
            "capture_methods": {"screen": len(wt) - 1}, "max_schedule_lag_ms": 4.0, "target_interval_ms": 250.0,
            "capture_mechanism": "GDI StretchBlt/BitBlt screen or PrintWindow(PW_RENDERFULLCONTENT), sampled at 64x36",
            "thresholds": {"near_black_luma": 16.0, "nonblack_mean_luma": 6.0, "nonblack_fraction": 0.02},
        })
    else:
        jlwrite(run_dir / "window_timeline.jsonl", [])
        jwrite(run_dir / "window_observer_summary.json", {})

    # ---- UE4SS log ----
    lines = [
        (0.8, "Console created"),
        (0.81, "UE4SS - v3.0.1 Beta #0 - Git SHA #c0a8d4c"),
        (0.82, "Setting up mods..."),
        (1.5, "Starting mods (from mods.txt load order)..."),
        (1.6, "Starting Lua mod 'ModA'"),
        (1.8, "Starting Lua mod 'ModB'"),
        (2.0, "Mod 'FastCombatSwitching' has enabled.txt, starting mod."),
        (2.1, "[FastCombatSwitching] 4x active"),
        (2.9, "some later log line"),
    ]
    log_lines = [f"[{local_ts(utc_ns_at(t))}] {m}" for t, m in lines]
    (run_dir / "ue4ss_log.txt").write_text("\n".join(log_lines) + "\n", encoding="utf-8")
    manifest["capture"]["ue4ss_log_copy"] = {"copied": True, "stale": False}
    jwrite(run_dir / "manifest.json", manifest)

    # ---- ETW extracted events ----
    ev = []
    if include_etw:
        def e(cls, t, **kw):
            rec = {"cls": cls, "t": t * 1000.0, "utc_ns": utc_ns_at(t), "qpc": qpc_at(t),
                   "pid": PID, "tid": MAIN_TID, "cpu": 0}
            rec.update(kw)
            ev.append(rec)
        e("process", 0.0, op="start", name="fixture_exe.exe", ppid=100, tid=0)
        e("thread", 0.005, op="start", tid=MAIN_TID, win32_start=IMAGE_BASE + 0x1000)
        e("thread", 0.2, op="start", tid=WORKER_TID, win32_start=IMAGE_BASE + 0x1200)
        e("image", 0.002, name="\\Device\\HarddiskVolume3\\fixture\\fixture_exe.exe", addr=IMAGE_BASE, size=0x4000,
          tid=MAIN_TID)
        e("image", 0.003, name=r"C:\Windows\System32\ntdll.dll", addr=0x7FF000000000, size=0x200000)
        e("image", 0.7, name=r"C:\Game\End\Binaries\Win64\ue4ss\ue4ss.dll", addr=0x7FF100000000, size=0x180000)
        e("image", 2.05, name=r"C:\Game\Mods\FastCombatSwitching\Native\FastCombatSwitching.dll",
          addr=0x7FF200000000, size=0x10000)
        # CPU samples: main thread function 0x1000, worker 0x1100; base 1ms each
        for i in range(10):
            e("sample", 5.0 + i * 0.1, tid=MAIN_TID, ip=IMAGE_BASE + 0x1010, count=1,
              stack=[IMAGE_BASE + 0x1010, IMAGE_BASE + 0x1108, 0x7FF000001234])
        for i in range(4):
            e("sample", 6.0 + i * 0.1, tid=WORKER_TID, ip=IMAGE_BASE + 0x1100, count=1,
              stack=[IMAGE_BASE + 0x1100, IMAGE_BASE + 0x1204])
        # CSwitch/ReadyThread around main thread waits.
        # main thread starts running at 1.0
        e("cswitch", 1.0, old_tid=1, old_pid=4, new_tid=MAIN_TID, new_pid=PID, old_state="Running",
          old_wait_reason="Unknown", old_priority=8, new_priority=8, stack=[], cpu=0)
        # main thread blocks at 10.0 in func 0x1000
        e("cswitch", 10.0, old_tid=MAIN_TID, old_pid=PID, new_tid=WORKER_TID, new_pid=PID, old_state="Waiting",
          old_wait_reason="Executive", old_priority=8, new_priority=8,
          stack=[IMAGE_BASE + 0x1004, IMAGE_BASE + 0x1108], cpu=0)
        # worker blocks at 10.5 in func 0x1100, main wakes via ready from ... waker would be current running (WAIT? none)
        e("cswitch", 10.5, old_tid=WORKER_TID, old_pid=PID, new_tid=999, new_pid=8888, old_state="Waiting",
          old_wait_reason="Executive", old_priority=8, new_priority=8, stack=[IMAGE_BASE + 0x1100], cpu=0)
        e("cswitch", 11.5, old_tid=999, old_pid=8888, new_tid=WORKER_TID, new_pid=PID, old_state="Ready",
          old_wait_reason="Unknown", old_priority=8, new_priority=8, stack=[], cpu=0)
        e("ready", 12.0, wake_tid=MAIN_TID, wake_pid=PID, adjust_reason="None", cpu=0)
        e("cswitch", 12.2, old_tid=WORKER_TID, old_pid=PID, new_tid=MAIN_TID, new_pid=PID, old_state="Ready",
          old_wait_reason="Unknown", old_priority=8, new_priority=8, stack=[], cpu=0)
        e("cswitch", 12.3, old_tid=WORKER_TID, old_pid=PID, new_tid=999, new_pid=8888, old_state="Ready",
          old_wait_reason="Unknown", old_priority=8, new_priority=8, stack=[], cpu=1)
        # main blocks again at 20.0
        e("cswitch", 20.0, old_tid=MAIN_TID, old_pid=PID, new_tid=999, new_pid=8888, old_state="Waiting",
          old_wait_reason="Executive", old_priority=8, new_priority=8, stack=[IMAGE_BASE + 0x1104], cpu=0)
        e("cswitch", 25.5, old_tid=999, old_pid=8888, new_tid=WORKER_TID, new_pid=PID, old_state="Ready",
          old_wait_reason="Unknown", old_priority=8, new_priority=8, stack=[], cpu=1)
        e("ready", 26.0, wake_tid=MAIN_TID, wake_pid=PID, adjust_reason="None", cpu=1)
        e("cswitch", 26.2, old_tid=WORKER_TID, old_pid=PID, new_tid=MAIN_TID, new_pid=PID, old_state="Ready",
          old_wait_reason="Unknown", old_priority=8, new_priority=8, stack=[], cpu=1)
        # GPU present event
        e("gpu", 1.8, pid=PID, provider="Microsoft-Windows-DXGI", event="IDXGISwapChain::Present_Start",
          fields={"Object": "0x1", "SwapChain": "0x2"})
        e("gpu", 1.9, pid=PID, provider="Microsoft-Windows-DXGI", event="IDXGISwapChain::Present_Stop", fields={})
        # File events
        uc = r"C:\Game\End\Content\Paks\pakchunk0-Windows.ucas"
        ut = r"C:\Game\End\Content\Paks\pakchunk0-Windows.utoc"
        e("file_create", 3.9, path=uc, file_object=11, options="NonDirectoryFile", disposition="OpenExisting")
        e("file_create", 3.91, path=ut, file_object=12, options="NonDirectoryFile", disposition="OpenExisting")
        for i in range(4):
            e("file_rw", 4.0 + i * 0.5, path=uc, file_object=11, file_key=11, offset=i * 1048576,
              size=1048576, op="read", tid=WORKER_TID)
        # repeated read of identical range
        e("file_rw", 6.5, path=uc, file_object=11, file_key=11, offset=0, size=1048576, op="read", tid=WORKER_TID)
        e("file_rw", 6.6, path=uc, file_object=11, file_key=11, offset=0, size=1048576, op="read", tid=WORKER_TID)
        e("file_read_small", 6.7, path=uc, file_object=11, file_key=11, offset=0, size=512, op="read", tid=MAIN_TID)
        for i in range(20):
            e("file_rw", 7.0 + i * 0.05, path=ut, file_object=12, file_key=12, offset=i * 4096,
              size=1024, op="read", tid=MAIN_TID)
        cfg = r"C:\Game\End\Saved\Config\Windows\GameUserSettings.ini"
        e("file_create", 1.0, path=cfg, file_object=13, options="NonDirectoryFile", disposition="OpenExisting")
        e("file_rw", 1.01, path=cfg, file_object=13, file_key=13, offset=0, size=2048, op="read", tid=MAIN_TID)
        e("file_create", 3.0, path=cfg, file_object=13, options="NonDirectoryFile", disposition="OpenExisting")
        e("file_create", 3.1, path=cfg, file_object=13, options="NonDirectoryFile", disposition="OpenExisting")
        e("hardfault", 4.2, path=uc, offset=12345, bytes=65536, elapsed_ms=2.5, vaddr=0x100000, file_key=11)
        e("disk", 4.2, op="read", disk=0, path=uc, file_key=11, offset=0, size=1048576, elapsed_ms=12.5,
          service_ms=8.0)
        e("disk", 4.6, op="read", disk=0, path=uc, file_key=11, offset=1048576, size=1048576, elapsed_ms=45.0,
          service_ms=30.0)
        jwrite(run_dir / "etw_meta.json", {
            "tool": "RebirthStartupProbe.EtlExtractor", "target_pid": PID, "events_lost": 3, "event_count": len(ev),
            "has_call_stacks": True, "has_pdb_info": False, "truncated": False, "sample_profile_interval_ms": 1.0,
            "counts": {}, "events_written": len(ev), "truncated_classes": [],
            "stack_coverage": {"samples_total": 14, "samples_with_stack": 14, "sample_stack_fraction": 1.0,
                               "cswitch_total": 8, "cswitch_with_stack": 3, "cswitch_stack_fraction": 0.375,
                               "max_stack_depth": 3},
        })
        manifest["capture"]["etw_extract"] = {"ok": True, "events_written": len(ev), "events_lost": 3}
        jwrite(run_dir / "manifest.json", manifest)
    jlwrite(run_dir / "etw_events.jsonl", ev)
    if not include_etw:
        jwrite(run_dir / "etw_meta.json", {})
    return run_dir

"""Fingerprint-pinned temporal-speed experiment for leader-change camera transitions.

The native tracer publishes a live transition-structure pointer from verified
probe execution (0x1384A40 family) through its control mapping. This companion
never writes game memory itself: it reads/validates the live module, journals
the original duration/interpolation values, and asks the tracer to apply the
scaled duration/remaining pair inside a probe boundary on the game thread.
Restore uses the same boundary handshake and the journal original value.
"""
import argparse
import ctypes as C
import hashlib
import json
import math
import os
from pathlib import Path
import struct
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import native_trace as NT
from leader_vtables import windows_process
from camera_transition_static import SIGNATURES, pe_layout

SHA256 = "752807180c4ed919667ff0ec163046410187e873888dd75248e78aaa72e363dc"
STAMP, SIZE, PREFERRED_BASE = 0x6A16CED2, 0x99D9000, 0x140000000
EXP_STRUCT_TO_MODULE = 0x218
MODULE_DURATION = 0x18
MODULE_REMAINING = 0x24
MODULE_PROGRESS = 0x1C
MODULE_ALPHA = 0x40
ALPHA_GETTER_RVA = 0x195D450
UPDATE_RVA = 0xD51A1C
UPDATE_WRAPPER_RVA = 0x18A148C
# Control-mapping offsets (must match native_tracer/tracer_agent.cpp).
CTL_LIVE_STRUCT = 1280
CTL_LIVE_QPC = 1288
CTL_LIVE_SEQ = 1296
CTL_LIVE_MODULE = 1304
CTL_LIVE_DURATION = 1312
CTL_LIVE_REMAINING = 1316
CTL_LIVE_PROGRESS = 1320
CTL_LIVE_ALPHA = 1324
CTL_CMD_SEQ = 1328
CTL_CMD_KIND = 1332
CTL_CMD_MODULE = 1336
CTL_CMD_VTABLE = 1344
CTL_CMD_ORIG_DURATION = 1352
CTL_CMD_SCALED_DURATION = 1356
CTL_ACK_SEQ = 1360
CTL_ACK_STATUS = 1364
CTL_EXP_ALLOWED = 1368
CTL_EXP_ACTIVE = 1372
KIND_APPLY, KIND_RESTORE = 1, 2
STATUS_OK = 1
SCHEMA = "unrealprobe-camera-transition-speed-v1"


def require(ok, message):
    if not ok:
        raise ValueError(message)


def f32(bits):
    return struct.unpack("<f", struct.pack("<I", bits & 0xFFFFFFFF))[0]


def bits(value):
    return struct.unpack("<I", struct.pack("<f", float(value)))[0]


def u32(view, off):
    return struct.unpack("<I", C.string_at(view + off, 4))[0]


def u64(view, off):
    return struct.unpack("<Q", C.string_at(view + off, 8))[0]


def put_u32(view, off, value):
    C.memmove(view + off, struct.pack("<I", value & 0xFFFFFFFF), 4)


def put_u64(view, off, value):
    C.memmove(view + off, struct.pack("<Q", value & 0xFFFFFFFFFFFFFFFF), 8)


def fingerprint(exe):
    data = Path(exe).read_bytes()
    require(hashlib.sha256(data).hexdigest() == SHA256, "unsupported executable SHA256")
    stamp, size, sections = pe_layout(data)
    pe, = struct.unpack_from("<I", data, 0x3C)
    base, = struct.unpack_from("<Q", data, pe + 24 + 24)
    require((stamp, size, base) == (STAMP, SIZE, PREFERRED_BASE), "disk PE identity mismatch")
    for rva, sig in SIGNATURES.items():
        require(any(s[1] <= rva and rva + len(sig) <= s[2] and s[3] & 0x20000000
                    for s in sections), f"signature RVA not executable: {rva:#x}")
        off = None
        for _, start, secsize, raw_off, _ in sections:
            if start <= rva and rva + len(sig) <= start + secsize:
                off = raw_off + rva - start
                break
        require(off is not None and data[off:off + len(sig)] == sig,
                f"disk signature mismatch at {rva:#x}")
    return stamp, size, base, sections


def verify_live(read, base, size, layout):
    require(size == SIZE, "loaded module size mismatch")
    require(pe_layout(read(base, 4096)) == layout, "loaded PE identity mismatch")
    for rva, sig in SIGNATURES.items():
        require(read(base + rva, len(sig)) == sig, f"live signature mismatch at {rva:#x}")


def read_live(view, read, base):
    """Read the tracer-published live context and verify against live memory."""
    seq1 = u64(view, CTL_LIVE_SEQ)
    require(seq1 % 2 == 0, "live telemetry writer active")
    state_ptr = u64(view, CTL_LIVE_STRUCT)
    qpc = u64(view, CTL_LIVE_QPC)
    module = u64(view, CTL_LIVE_MODULE)
    dur_bits = u32(view, CTL_LIVE_DURATION)
    rem_bits = u32(view, CTL_LIVE_REMAINING)
    prog_bits = u32(view, CTL_LIVE_PROGRESS)
    alpha_bits = u32(view, CTL_LIVE_ALPHA)
    seq2 = u64(view, CTL_LIVE_SEQ)
    require(seq1 == seq2, "live telemetry changed while reading")
    require(state_ptr and module and state_ptr - EXP_STRUCT_TO_MODULE == module,
            "no fresh verified transition context")
    require(module >= base and module < base + SIZE, "module pointer outside image")
    vtable, = struct.unpack("<Q", read(module, 8))
    require(base <= vtable < base + SIZE, "module vtable outside image")
    getter, = struct.unpack("<Q", read(vtable + 0x40, 8))
    require(getter == base + ALPHA_GETTER_RVA, "module vtable alpha getter mismatch")
    live_dur, = struct.unpack("<I", read(module + MODULE_DURATION, 4))
    live_rem, = struct.unpack("<I", read(module + MODULE_REMAINING, 4))
    live_prog, = struct.unpack("<I", read(module + MODULE_PROGRESS, 4))
    live_alpha, = struct.unpack("<I", read(module + MODULE_ALPHA, 4))
    require((dur_bits, rem_bits, prog_bits, alpha_bits) ==
            (live_dur, live_rem, live_prog, live_alpha),
            "control telemetry does not match live module memory")
    values = {"module": module, "vtable": vtable, "state_ptr": state_ptr, "qpc": qpc,
              "duration": f32(dur_bits), "duration_bits": dur_bits,
              "remaining": f32(rem_bits), "remaining_bits": rem_bits,
              "progress": f32(prog_bits), "progress_bits": prog_bits,
              "alpha": f32(alpha_bits), "alpha_bits": alpha_bits}
    require(math.isfinite(values["duration"]) and 0.01 <= values["duration"] <= 30.0,
            "implausible temporal duration")
    require(math.isfinite(values["remaining"]) and -1e-5 <= values["remaining"] <= values["duration"] + 1e-3,
            "implausible interpolation remaining time")
    require(math.isfinite(values["progress"]) and 0.0 <= values["progress"] <= 1.0001,
            "implausible interpolation progress")
    require(math.isfinite(values["alpha"]) and -1e-4 <= values["alpha"] <= 1.0001,
            "implausible transition alpha")
    return values


def qpc_fresh(live_qpc, max_age_s=2.0):
    kernel = C.WinDLL("kernel32", use_last_error=True)
    now = C.c_int64()
    freq = C.c_int64()
    require(kernel.QueryPerformanceCounter(C.byref(now)) and
            kernel.QueryPerformanceFrequency(C.byref(freq)) and freq.value > 0,
            "QPC query failed")
    age = abs(now.value - live_qpc) / freq.value
    require(age <= max_age_s, f"live tracer context is stale ({age:.3f}s)")
    return age


def scaled_duration(original, speed):
    require(speed > 0 and math.isfinite(speed), "speed must be positive and finite")
    require(0.05 <= original <= 30.0, "original duration outside safe range")
    value = original / speed
    require(0.01 <= value <= 60.0, "scaled duration outside safe range")
    return value


def save_journal(path, record):
    path = Path(path)
    with path.open("x", encoding="utf-8") as f:
        json.dump(record, f, indent=2, sort_keys=True)
        f.write("\n")
        f.flush()
        os.fsync(f.fileno())
    return path


def load_journal(path):
    with Path(path).open(encoding="utf-8") as f:
        j = json.load(f)
    require(isinstance(j, dict) and j.get("schema") == SCHEMA, "invalid journal schema")
    for key in ("pid", "process_created", "exe_sha256", "module_base", "module", "vtable",
                "original_duration_bits", "original_remaining_bits", "speed", "scaled_duration_bits"):
        require(key in j, f"journal missing {key}")
    return j


def command_packet(kind, module, vtable, orig_bits, scaled_bits=0):
    require(kind in (KIND_APPLY, KIND_RESTORE), "bad command kind")
    require(type(module) is int and type(vtable) is int and module and vtable, "bad target")
    require(0 <= orig_bits <= 0xFFFFFFFF and 0 <= scaled_bits <= 0xFFFFFFFF, "bad bits")
    return {"kind": kind, "module": module, "vtable": vtable,
            "orig_bits": orig_bits, "scaled_bits": scaled_bits}


def send_command(view, packet, timeout_s=15.0):
    seq = u32(view, CTL_CMD_SEQ) + 1
    require(u32(view, CTL_EXP_ALLOWED) == 1, "tracer was not started with --allow-experiment")
    put_u32(view, CTL_CMD_KIND, packet["kind"])
    put_u64(view, CTL_CMD_MODULE, packet["module"])
    put_u64(view, CTL_CMD_VTABLE, packet["vtable"])
    put_u32(view, CTL_CMD_ORIG_DURATION, packet["orig_bits"])
    put_u32(view, CTL_CMD_SCALED_DURATION, packet["scaled_bits"])
    # Publish sequence last; tracer consumes through its probe boundary.
    put_u32(view, CTL_CMD_SEQ, seq)
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if u32(view, CTL_ACK_SEQ) == seq:
            status = u32(view, CTL_ACK_STATUS)
            require(status == STATUS_OK, "tracer rejected temporal experiment command")
            return seq
        time.sleep(0.01)
    raise ValueError("timed out waiting for a probe boundary; journal retained, "
                     "start capture and perform a character switch")


def wait_live_after(view, old_seq, timeout_s=3.0):
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        seq = u64(view, CTL_LIVE_SEQ)
        if seq != old_seq and seq % 2 == 0:
            return seq
        time.sleep(0.01)
    raise ValueError("timed out waiting for the next native probe publication")


def run_inspect(pid, exe, state=None, speed=None, mode="inspect", wait_s=15.0):
    layout = fingerprint(exe)
    read, base, size, close, identity, _region = windows_process(pid, exe)
    handle = view = None
    try:
        verify_live(read, base, size, layout)
        handle, view, _k32 = NT.open_or_create_ctl(pid)
        state_info = NT.read_ctl(view)
        require(state_info["status"] == 1, "native tracer is not running")
        require(u32(view, CTL_EXP_ALLOWED) == 1, "tracer started without --allow-experiment")
        live = read_live(view, read, base)
        age = qpc_fresh(live["qpc"])
        result = {"mode": mode, "pid": pid, "process_created": identity(),
                  "module_base": hex(base), "vtable": hex(live["vtable"]),
                  "module": hex(live["module"]), "state_ptr": hex(live["state_ptr"]),
                  "duration_s": live["duration"], "remaining_s": live["remaining"],
                  "progress": live["progress"], "alpha": live["alpha"],
                  "telemetry_age_s": round(age, 4)}
        if mode == "inspect":
            result["eligible"] = True
            return result
        if mode == "apply":
            require(state is not None, "--state journal is required for apply")
            require(speed is not None, "--speed is required for apply")
            require(not Path(state).exists(), "state journal already exists; use a new filename")
            original = live["duration"]
            target = scaled_duration(original, speed)
            require(target < original, "apply only accepts durations shorter than original")
            record = {"schema": SCHEMA, "pid": pid, "process_created": identity(),
                      "exe": str(Path(exe).resolve()), "exe_sha256": SHA256,
                      "module_base": base, "module": live["module"], "vtable": live["vtable"],
                      "original_duration": original,
                      "original_duration_bits": live["duration_bits"],
                      "original_remaining": live["remaining"],
                      "original_remaining_bits": live["remaining_bits"],
                      "original_progress": live["progress"],
                      "original_progress_bits": live["progress_bits"],
                      "speed": speed, "scaled_duration": target,
                      "scaled_duration_bits": bits(target)}
            save_journal(state, record)
            packet = command_packet(KIND_APPLY, live["module"], live["vtable"],
                                    live["duration_bits"], bits(target))
            old_seq = u64(view, CTL_LIVE_SEQ)
            send_command(view, packet, timeout_s=wait_s)
            wait_live_after(view, old_seq)
            after = read_live(view, read, base)
            require(after["duration_bits"] == bits(target),
                    "scaled duration not observed after native boundary write")
            require(u32(view, CTL_EXP_ACTIVE) == 1, "tracer experiment flag not active")
            result.update({"status": "applied", "state": str(Path(state).resolve()),
                           "scaled_duration_s": target,
                           "scaled_duration_bits": f"0x{bits(target):08x}",
                           "live_duration_after_s": after["duration"],
                           "live_remaining_after_s": after["remaining"]})
            return result
        if mode == "restore":
            require(state is not None, "--state journal is required for restore")
            j = load_journal(state)
            require(j["pid"] == pid and j["process_created"] == identity() and
                    j["exe_sha256"] == SHA256 and j["module_base"] == base and
                    j["module"] == live["module"] and j["vtable"] == live["vtable"],
                    "journal identity/module mismatch")
            packet = command_packet(KIND_RESTORE, live["module"], live["vtable"],
                                    j["original_duration_bits"], 0)
            old_seq = u64(view, CTL_LIVE_SEQ)
            send_command(view, packet, timeout_s=wait_s)
            wait_live_after(view, old_seq)
            after = read_live(view, read, base)
            require(after["duration_bits"] == j["original_duration_bits"],
                    "original duration not observed after native restoration")
            require(u32(view, CTL_EXP_ACTIVE) == 0, "tracer experiment flag still active")
            result.update({"status": "restored", "state": str(Path(state).resolve()),
                           "restored_duration_s": after["duration"],
                           "restored_duration_bits": f"0x{after['duration_bits']:08x}",
                           "live_remaining_after_s": after["remaining"]})
            return result
        raise ValueError("unknown mode")
    finally:
        if view:
            _k32.UnmapViewOfFile(C.c_void_p(view))
        if handle:
            _k32.CloseHandle(C.c_void_p(handle))
        close()


def parse(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--pid", type=int, required=True)
    p.add_argument("--exe", type=Path, required=True)
    g = p.add_mutually_exclusive_group()
    g.add_argument("--apply", action="store_true")
    g.add_argument("--restore", action="store_true")
    p.add_argument("--speed", type=float, help="speed multiplier; duration = original / speed")
    p.add_argument("--state", type=Path, help="persistent restoration journal")
    p.add_argument("--wait-seconds", type=float, default=15.0)
    a = p.parse_args(argv)
    if a.apply:
        if not a.state or a.speed is None:
            p.error("--state and --speed are required with --apply")
    elif a.restore:
        if not a.state or a.speed is not None:
            p.error("--state is required with --restore; --speed is not allowed")
    elif a.state or a.speed is not None:
        p.error("--state/--speed require --apply or --restore")
    if a.pid <= 0:
        p.error("PID must be positive")
    return a


def main(argv=None):
    a = parse(argv)
    mode = "apply" if a.apply else "restore" if a.restore else "inspect"
    try:
        require(os.name == "nt" and C.sizeof(C.c_void_p) == 8, "64-bit Windows Python required")
        result = run_inspect(a.pid, a.exe, a.state, a.speed, mode, a.wait_seconds)
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0
    except (OSError, ValueError, struct.error) as exc:
        print(f"Rejected or incomplete: {exc}", file=sys.stderr)
        if mode in ("apply", "restore"):
            print("Retain the restoration journal and inspect before retrying; do not edit it.",
                  file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())

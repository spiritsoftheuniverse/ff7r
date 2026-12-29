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
# The interpolator/state object is heap-resident; validate the whole accessed
# span through the process region query when it is outside the image.
TRANSITION_OBJECT_SPAN = EXP_STRUCT_TO_MODULE + 0x98
LIVE_SNAPSHOT_ATTEMPTS = 24
LIVE_SNAPSHOT_DELAY_S = 0.005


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
    require(hashlib.sha256(data).hexdigest() == SHA256,
            "unsupported executable SHA256")

    stamp, size, base, sections = pe_layout(data)

    require((stamp, size, base) == (STAMP, SIZE, PREFERRED_BASE),
            "disk PE identity mismatch")

    for rva, sig in SIGNATURES.items():
        off = None

        for _, start, secsize, raw_off, flags in sections:
            if (start <= rva
                    and rva + len(sig) <= start + secsize
                    and flags & 0x20000000):
                off = raw_off + rva - start
                break

        require(off is not None,
                f"signature RVA not executable: {rva:#x}")

        require(data[off:off + len(sig)] == sig,
                f"disk signature mismatch at {rva:#x}")

    return stamp, size, base, sections


def _exact(read, at, n):
    require(type(at) is int and 0x10000 <= at < 0x800000000000 and n > 0,
            "invalid live read address")
    data = read(at, n)
    require(len(data) == n, "short live read")
    return data


def _region_bounds(region, at, length, *, allow_execute=False):
    require(region is not None, "committed memory region query required")
    result = None
    try:
        result = region(at, length, allow_execute=allow_execute)
    except TypeError:
        try:
            result = region(at, length)
        except TypeError:
            result = region(at)
    require(isinstance(result, (list, tuple)) and len(result) >= 3,
            "memory region query returned invalid bounds")
    alloc, base, size = (int(result[0]), int(result[1]), int(result[2]))
    require(alloc > 0 and base > 0 and size > 0 and alloc <= base
            and base <= at and at + length <= base + size,
            "object lies outside committed memory region")
    return result


def _known_probe_specs():
    allowed = {}
    for specs in NT.PROFILES.values():
        for spec in specs:
            allowed.setdefault(spec["rva"], []).append({
                "kind": spec["kind"], "steal_len": spec["steal_len"],
                "expected": bytes.fromhex(spec["expected"]),
                "target_rva": spec["target_rva"],
            })
    return allowed


CAMERA_REQUIRED_RVAS = frozenset(
    spec["rva"] for spec in NT.PROFILES["phase_b"]
    if spec["rva"] in (0x1384A40, 0x1384A65, 0x1384B2D, 0x1384B3A,
                       0x1384CA2, 0x1384E41, 0x1384F42, 0x1384F47)
)


def _validate_hooks(read, base, metadata, *, pid=None, process_created=None,
                    region=None):
    """Verify tracer-published hook installation metadata against live bytes."""
    require(isinstance(metadata, dict), "verified hook metadata missing")
    require(metadata.get("pid") and metadata.get("process_created") and
            metadata.get("module_base") == base and
            metadata.get("tramp_base") and metadata.get("tramp_size") and
            metadata.get("common_entry"),
            "hook metadata identity or installation fields invalid")
    if pid is not None:
        require(metadata["pid"] == pid, "hook metadata process id mismatch")
    if process_created is not None:
        require(metadata["process_created"] == process_created,
                "hook metadata process creation identity mismatch")
    hooks = metadata.get("hooks")
    require(isinstance(hooks, list) and 0 < len(hooks) <= NT.CTL_HOOK_MAX,
            "hook metadata entry count invalid")
    tramp_base = metadata["tramp_base"]
    tramp_size = metadata["tramp_size"]
    require(tramp_base % 0x1000 == 0
            and tramp_size >= 256 + len(hooks) * 192,
            "hook metadata trampoline allocation invalid")
    tramp_end = tramp_base + tramp_size
    allowed = _known_probe_specs()
    verified = {}
    for index, hook in enumerate(hooks):
        require(hook.get("id") == index, "hook metadata id mismatch")
        rva = hook.get("rva")
        require(type(rva) is int and rva in allowed,
                f"hook metadata is not a verified probe: {rva!r}")
        require(rva not in verified, f"duplicate hook metadata for {rva:#x}")
        kind = hook.get("kind_name")
        steal_len = hook.get("steal_len")
        expected = hook.get("expected")
        patch = hook.get("patch")
        require(type(steal_len) is int and 5 <= steal_len <= 16
                and isinstance(expected, bytes) and len(expected) == steal_len
                and isinstance(patch, bytes) and len(patch) == steal_len,
                "hook metadata byte span invalid")
        matches = [spec for spec in allowed[rva]
                   if spec["kind"] == kind and spec["steal_len"] == steal_len
                   and spec["expected"] == expected
                   and hook.get("target_va") == (
                       0 if spec["kind"] == "func" else base + spec["target_rva"])]
        require(matches, f"hook metadata does not match pinned probe at {rva:#x}")
        spec = matches[0]
        site_va = base + rva
        require(hook.get("site_va") == site_va, "hook site address mismatch")
        require(patch[0] == 0xE9 and patch[5:] == expected[5:],
                f"installed hook patch bytes invalid at {rva:#x}")
        rel, = struct.unpack_from("<i", patch, 1)
        entry_stub = hook.get("entry_stub")
        continuation = hook.get("continuation")
        require(entry_stub == site_va + 5 + rel,
                f"hook patch destination mismatch at {rva:#x}")
        require(entry_stub % 16 == 0 and continuation % 16 == 0
                and tramp_base <= entry_stub and entry_stub + 19 <= tramp_end
                and tramp_base <= continuation and continuation >= entry_stub + 19,
                f"hook trampoline outside verified trampoline allocation at {rva:#x}")
        if kind == "func":
            cont_len = steal_len + 14
        elif kind == "call":
            cont_len = 28
        else:
            cont_len = 14
        require(continuation + cont_len <= tramp_end,
                f"hook continuation exceeds trampoline allocation at {rva:#x}")
        entry_bytes = _exact(read, entry_stub, 19)
        want_entry = (b"\x68" + struct.pack("<I", index) +
                      b"\xff\x25\x00\x00\x00\x00" +
                      struct.pack("<Q", metadata["common_entry"]))
        require(entry_bytes == want_entry,
                f"hook trampoline entry stub mismatch at {rva:#x}")
        if kind == "func":
            want_cont = (expected + b"\xff\x25\x00\x00\x00\x00" +
                         struct.pack("<Q", site_va + steal_len))
        elif kind == "call":
            want_cont = (b"\xff\x35\x06\x00\x00\x00\xff\x25\x08\x00\x00\x00" +
                         struct.pack("<Q", site_va + 5) +
                         struct.pack("<Q", base + spec["target_rva"]))
        else:
            want_cont = (b"\xff\x25\x00\x00\x00\x00" +
                         struct.pack("<Q", base + spec["target_rva"]))
        require(_exact(read, continuation, cont_len) == want_cont,
                f"hook trampoline continuation mismatch at {rva:#x}")
        require(_exact(read, site_va, steal_len) == patch,
                f"live hook patch bytes mismatch at {rva:#x}")
        item = dict(hook)
        item["expected"] = expected
        item["patch"] = patch
        verified[rva] = item
    require(CAMERA_REQUIRED_RVAS <= set(verified),
            "verified camera-transition hooks are incomplete")
    return verified


def verify_live(read, base, size, layout, hook_metadata=None, *, pid=None,
                process_created=None, region=None):
    require(size == SIZE, "loaded module size mismatch")
    require(isinstance(layout, tuple) and len(layout) == 4,
            "disk layout contract mismatch")
    disk_stamp, disk_size, disk_base, disk_sections = layout
    require(disk_stamp == STAMP and disk_size == SIZE and
            disk_base == PREFERRED_BASE,
            "disk PE identity mismatch")
    live_stamp, live_size, live_base, live_sections = pe_layout(
        _exact(read, base, 4096))
    require((live_stamp, live_size, live_sections) ==
            (disk_stamp, disk_size, disk_sections),
            "loaded PE timestamp, size or section layout mismatch")
    require(live_base in (base, PREFERRED_BASE),
            "loaded PE header base is neither loaded module base nor preferred base")
    hooks = {}
    if hook_metadata is not None:
        hooks = _validate_hooks(read, base, hook_metadata, pid=pid,
                                process_created=process_created, region=region)
    for rva, sig in SIGNATURES.items():
        actual = _exact(read, base + rva, len(sig))
        hook = hooks.get(rva)
        if hook is not None:
            require(len(sig) >= hook["steal_len"]
                    and hook["expected"] == sig[:hook["steal_len"]],
                    f"hook metadata does not cover signature at {rva:#x}")
            expected = hook["patch"] + sig[hook["steal_len"]:]
        else:
            expected = sig
        require(actual == expected, f"live signature mismatch at {rva:#x}")
    return hooks


def _module_live_fields(read, module):
    vtable, = struct.unpack("<Q", _exact(read, module, 8))
    live_dur, = struct.unpack("<I", _exact(read, module + MODULE_DURATION, 4))
    live_rem, = struct.unpack("<I", _exact(read, module + MODULE_REMAINING, 4))
    live_prog, = struct.unpack("<I", _exact(read, module + MODULE_PROGRESS, 4))
    live_alpha, = struct.unpack("<I", _exact(read, module + MODULE_ALPHA, 4))
    return vtable, (live_dur, live_rem, live_prog, live_alpha)


def read_live(view, read, base, region=None):
    """Read tracer-published live context with bounded coherent-snapshot retries."""
    last_reason = "live telemetry did not stabilize"
    for attempt in range(LIVE_SNAPSHOT_ATTEMPTS):
        seq1 = u64(view, CTL_LIVE_SEQ)
        if seq1 % 2:
            last_reason = "live telemetry writer active"
        else:
            state_ptr = u64(view, CTL_LIVE_STRUCT)
            qpc = u64(view, CTL_LIVE_QPC)
            module = u64(view, CTL_LIVE_MODULE)
            dur_bits = u32(view, CTL_LIVE_DURATION)
            rem_bits = u32(view, CTL_LIVE_REMAINING)
            prog_bits = u32(view, CTL_LIVE_PROGRESS)
            alpha_bits = u32(view, CTL_LIVE_ALPHA)
            seq2 = u64(view, CTL_LIVE_SEQ)
            if seq1 != seq2 or seq2 % 2:
                last_reason = "live telemetry changed while reading"
            else:
                require(state_ptr and module and
                        state_ptr - EXP_STRUCT_TO_MODULE == module,
                        "no fresh verified transition context")
                require(module >= 0x10000 and module % 8 == 0
                        and module + TRANSITION_OBJECT_SPAN <= 0x800000000000,
                        "transition object address or bounds invalid")
                in_image = base <= module < base + SIZE
                if in_image:
                    require(module + TRANSITION_OBJECT_SPAN <= base + SIZE,
                            "transition object exceeds executable image")
                else:
                    require(region is not None,
                            "heap transition object requires committed region validation")
                    _region_bounds(region, module, TRANSITION_OBJECT_SPAN)
                vtable, live_fields = _module_live_fields(read, module)
                require(vtable % 8 == 0 and base <= vtable
                        and vtable + 0x48 <= base + SIZE,
                        "module vtable outside executable image")
                getter, = struct.unpack("<Q", _exact(read, vtable + 0x40, 8))
                update, = struct.unpack("<Q", _exact(read, vtable + 0x28, 8))
                require(getter == base + ALPHA_GETTER_RVA,
                        "module vtable alpha getter mismatch")
                require(update == base + UPDATE_RVA,
                        "module vtable update slot mismatch")
                seq3 = u64(view, CTL_LIVE_SEQ)
                if seq3 != seq2 or seq3 % 2:
                    last_reason = "live telemetry changed during memory read"
                elif (dur_bits, rem_bits, prog_bits, alpha_bits) != live_fields:
                    last_reason = "control telemetry does not match live module memory"
                else:
                    # Confirm live object memory did not change while validating.
                    vtable2, live_fields2 = _module_live_fields(read, module)
                    seq4 = u64(view, CTL_LIVE_SEQ)
                    if (seq4 != seq3 or seq4 % 2 or vtable2 != vtable
                            or live_fields2 != live_fields):
                        last_reason = "live transition object changed during snapshot"
                    else:
                        values = {
                            "module": module, "vtable": vtable,
                            "state_ptr": state_ptr, "qpc": qpc,
                            "duration": f32(dur_bits), "duration_bits": dur_bits,
                            "remaining": f32(rem_bits), "remaining_bits": rem_bits,
                            "progress": f32(prog_bits), "progress_bits": prog_bits,
                            "alpha": f32(alpha_bits), "alpha_bits": alpha_bits,
                            "snapshot_attempts": attempt + 1,
                        }
                        require(math.isfinite(values["duration"])
                                and 0.01 <= values["duration"] <= 30.0,
                                "implausible temporal duration")
                        require(math.isfinite(values["remaining"])
                                and -1e-5 <= values["remaining"]
                                <= values["duration"] + 1e-3,
                                "implausible interpolation remaining time")
                        require(math.isfinite(values["progress"])
                                and 0.0 <= values["progress"] <= 1.0001,
                                "implausible interpolation progress")
                        require(math.isfinite(values["alpha"])
                                and -1e-4 <= values["alpha"] <= 1.0001,
                                "implausible transition alpha")
                        return values
        if attempt + 1 < LIVE_SNAPSHOT_ATTEMPTS:
            time.sleep(LIVE_SNAPSHOT_DELAY_S)
    raise ValueError(last_reason)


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
    read, base, size, close, identity, region, _write = windows_process(
        pid, exe, camera_access=True, writable=False)
    handle = view = None
    try:
        process_created = identity()
        handle, view, _k32 = NT.open_or_create_ctl(pid)
        state_info = NT.read_ctl(view)
        require(u32(view, NT.CTL_OFF_MAGIC) == NT.CTL_MAGIC
                and u32(view, NT.CTL_OFF_VERSION) == NT.CTL_VERSION,
                "control mapping contract mismatch")
        require(state_info["status"] == 1, "native tracer is not running")
        require(u32(view, CTL_EXP_ALLOWED) == 1,
                "tracer started without --allow-experiment")
        hook_metadata = NT.read_hook_metadata(view)
        verify_live(read, base, size, layout, hook_metadata,
                    pid=pid, process_created=process_created, region=region)
        live = read_live(view, read, base, region)
        require(identity() == process_created, "process identity changed during inspection")
        age = qpc_fresh(live["qpc"])
        result = {"mode": mode, "pid": pid, "process_created": process_created,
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
            after = read_live(view, read, base, region)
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
            after = read_live(view, read, base, region)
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

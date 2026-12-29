"""Fingerprint-pinned static analysis of the leader-change camera transition.

Read-only: verifies the pinned executable and selected instruction signatures,
then reports the spatial vs temporal arithmetic established from that code.
No process access, hooks, writes, or asset changes.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from native_probe_specs import PREFERRED_BASE, PE_SIZE, PE_TIMESTAMP, SHA256

SIGNATURES = {
    0x1384A40: bytes.fromhex("488bc448895808"),       # transition entry
    0x1384A65: bytes.fromhex("80b99000000000"),       # cmp [state+0x90],0
    0x1384B2D: bytes.fromhex("c5fa10b394000000"),     # load +0x94
    0x1384B3A: bytes.fromhex("c5fa1083a0000000"),     # load +0xA0
    0x1384B35: bytes.fromhex("c44279a9ff"),           # vfmadd213ss weight
    0x1384C9D: bytes.fromhex("c4e201b9d6"),           # + weight*+0x94
    0x1384E3B: bytes.fromhex("c4e201b94570"),         # + weight*[rbp+0x70]
    0x1384F42: bytes.fromhex("e8415e9cff"),           # call 0xD4AD88
    0x1384F47: bytes.fromhex("e996fbffff"),           # post-init jump
    0xD4AD88: bytes.fromhex("488bc448895808"),         # DefaultLeaderChange init
    0xD4B0CD: bytes.fromhex("8b4110"),                 # config +0x10 -> +0x98
    0xD4B0D0: bytes.fromhex("898698000000"),           # mov [rsi+0x98],eax
    0xD51A1C: bytes.fromhex("48895c2408"),             # interpolation update
    0xD53780: bytes.fromhex("4053b840000000"),         # interpolation step
    0xD537D5: bytes.fromhex("c5fa107314"),             # load remaining time
    0xD537F5: bytes.fromhex("c5fa5ed6"),               # (1-progress)/remaining
    0xCA2D70: bytes.fromhex("4053b830000000"),         # initialize remaining
    0x195D450: bytes.fromhex("c5fa104140c3"),          # getter alpha=[rcx+0x40]
}


def pe_layout(data):
    if len(data) < 64 or data[:2] != b"MZ":
        raise ValueError("not MZ")
    pe, = struct.unpack_from("<I", data, 0x3C)
    if data[pe:pe + 4] != b"PE\0\0":
        raise ValueError("not PE")
    machine, count, stamp, _, _, opt_size, _ = struct.unpack_from("<HHIIIHH", data, pe + 4)
    opt = pe + 24
    if machine != 0x8664 or struct.unpack_from("<H", data, opt)[0] != 0x20B:
        raise ValueError("not x64 PE")
    size, = struct.unpack_from("<I", data, opt + 56)
    base, = struct.unpack_from("<Q", data, opt + 24)
    sections = []
    for i in range(count):
        at = opt + opt_size + 40 * i
        name, virtual, rva, raw, off = struct.unpack_from("<8sIIII", data, at)
        flags, = struct.unpack_from("<I", data, at + 36)
        sections.append((name.rstrip(b"\0").decode("ascii", "replace"),
                         rva, max(virtual, raw), off, flags))
    return stamp, size, base, sections


def disk_read(data, sections, rva, n):
    for _, start, size, off, _flags in sections:
        if start <= rva and rva + n <= start + size:
            return data[off + rva - start:off + rva - start + n]
    raise ValueError(f"unmapped RVA {rva:#x}")


def analyze(exe_path):
    exe = Path(exe_path)
    data = exe.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != SHA256:
        raise ValueError("executable SHA-256 mismatch")
    stamp, size, base, sections = pe_layout(data)
    if (stamp, size, base) != (PE_TIMESTAMP, PE_SIZE, PREFERRED_BASE):
        raise ValueError("disk PE identity mismatch")
    verified = {}
    for rva, expected in sorted(SIGNATURES.items()):
        actual = disk_read(data, sections, rva, len(expected))
        if actual != expected:
            raise ValueError(f"signature mismatch at {rva:#x}: {actual.hex()} != {expected.hex()}")
        verified[f"0x{rva:x}"] = expected.hex()
    # Constant table values read from the pinned image.
    def f32(rva):
        return struct.unpack("<f", disk_read(data, sections, rva, 4))[0]
    constants = {
        "pi_tail": f32(0x5F098AC), "two_pi": f32(0x5F098A8),
        "half": f32(0x5F09810), "angle_wrap": f32(0x5A6EE50),
        "angle_half": f32(0x5F0F0E0), "one": f32(0x5F09708),
    }
    if abs(constants["two_pi"] - 6.2831855) > 1e-6 or abs(constants["half"] - 0.5) > 1e-6:
        raise ValueError("expected trig constants not found")
    return {
        "exe": str(exe), "sha256": digest, "pe_timestamp": f"0x{stamp:x}",
        "pe_size": f"0x{size:x}", "verified_signatures": verified,
        "spatial_offsets": {
            "fields": {"+0x94": "distance term: min(distance * +0x9C, +0x98)",
                       "+0xA0": "orientation/distance term: max(distance * +0xA8, +0xA4)"},
            "weight": "w(alpha) = 0.5 + 0.5*sin(2*pi*alpha - pi/2) = 0.5*(1 - cos(2*pi*alpha))",
            "weight_range": "[0, 1], zero at alpha=0 and alpha=1, peak 1 at alpha=0.5",
            "usage_0x94": "camera position Z term: z = blended_z + w(alpha) * [+0x94] (0x1384C9D..0x1384CAE)",
            "usage_0xA0": "orientation/vector term: result = base + w(alpha) * [+0xA0] (0x1384E3B..0x1384E53)",
            "duration_effect": "none: both terms vanish at alpha=0 and alpha=1 and never enter progress, remaining time, or the completion threshold",
            "classification": "spatial trajectory-shape offsets, not velocity/acceleration/duration/rate",
        },
        "temporal_path": {
            "alpha_argument": "0x1384A40 xmm7 from stack arg [rbp+0x70]; >=1.0 snaps at 0x1384EBE and clears transition flag",
            "alpha_value": "module+0x40, returned by vtable+0x40 getter 0x195D450 (movss xmm0,[rcx+0x40]; ret)",
            "alpha_update": "manager calls vtable+0x28 = 0xD51A1C with delta time; it updates interpolator at module+0x10 through 0xD53780 then copies module+0x28 to module+0x40",
            "interpolator_fields": {"module+0x18": "duration seconds [I+0x08]",
                                    "module+0x1c": "normalized progress [I+0x0c]",
                                    "module+0x24": "remaining seconds [I+0x14]",
                                    "module+0x28": "current eased value [I+0x18]",
                                    "module+0x2c": "start value [I+0x1c]",
                                    "module+0x30": "end value [I+0x20]",
                                    "module+0x34": "easing curve id byte [I+0x24]",
                                    "module+0x40": "alpha copied from module+0x28"},
            "progress_formula": "progress += delta_time * (1 - progress) / remaining; remaining -= delta_time",
            "init_formula": "0xCA2D70: remaining = (1 - progress) * duration; curve evaluation through 0x147AE38",
            "completion_condition": "0x1384A40 alpha >= 1.0 snaps; 0xD50398 at 0xD51048 clears transition flag +0x90 and +0x2c4 when alpha>=1 and module+0x44 is set",
            "duration_source": "0xD49C28 copies source field module+0x50 -> module list index 0x17 -> +0x24 into active module+0x18 via 0xD4FC68; then 0xCA2D70 computes remaining",
            "experiment_target": "active module+0x18 (duration seconds) and matching module+0x24 (remaining seconds), resolved live; do NOT scale +0x94/+0xA0",
        },
        "coefficient_config_source": {
            "init": "0xD4AD88 reads config object fields +0x10,+0x14,+0x18,+0x1c into state +0x98,+0x9C,+0xA4,+0xA8",
            "config_lookup": "global 0x9180A50 via 0x141436798 at 0xD4B0AE..0xD4B0CB",
            "live_observed": {"+0x98": 300.0, "+0x9C": 0.25, "+0xA4": -10.0, "+0xA8": -0.02},
            "writes": "+0x94 = min(distance*+0x9C, +0x98); +0xA0 = max(distance*+0xA8, +0xA4) (when +0xA4>0; normal branch at 0xD4B0F1)",
        },
        "constants": constants,
    }


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--exe", type=Path, required=True)
    p.add_argument("--out", type=Path)
    a = p.parse_args(argv)
    try:
        result = analyze(a.exe)
        text = json.dumps(result, indent=2, sort_keys=True) + "\n"
        if a.out:
            a.out.write_text(text, encoding="utf-8")
        else:
            print(text, end="")
        return 0
    except (OSError, ValueError, struct.error) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())

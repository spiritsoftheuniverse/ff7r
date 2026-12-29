"""Fingerprint and exact probe specs for the FF7 Rebirth native execution tracer.

Every probe site is an x86-64 instruction boundary in the pinned executable:
- kind "func": the site is a function entry or a mid-function instruction
  boundary; steal_len bytes (one or more complete instructions) are copied to a
  trampoline, executed after logging, and jumped back from.
- kind "call": the site is a 5-byte rel32 call; the continuation pushes the
  original return address and jumps to the original call target so the callee
  observes the exact original stack/return address.

RVAs are ASLR-relative. All sites were checked against .pdata function bounds
and decoded instruction boundaries during validation.
"""
SHA256 = "752807180c4ed919667ff0ec163046410187e873888dd75248e78aaa72e363dc"
PE_TIMESTAMP = 0x6A16CED2
PE_SIZE = 0x99D9000
PREFERRED_BASE = 0x140000000
MAX_IMAGE = 512 * 1024 * 1024

PROBES = [
    {
        "name": "scale_calc", "kind": "func", "rva": 0x10D2E20, "steal_len": 5,
        "expected": "b848000000", "target_rva": 0,
        "note": "function entry; scale = signed byte config * table float",
    },
    {
        "name": "scale_cfg_read_pre", "kind": "func", "rva": 0x10D2E7F, "steal_len": 8,
        "expected": "0fbe4845c5fa2ac1", "target_rva": 0,
        "note": "movsx ecx,byte [rax+0x45] + vcvtsi2ss; pre-load config pointer in rax",
    },
    {
        "name": "scale_cfg_read_post", "kind": "func", "rva": 0x10D2E87, "steal_len": 8,
        "expected": "c5fa59c14883c448", "target_rva": 0,
        "note": "vmulss xmm0,xmm0,xmm1 + add rsp,0x48; post-load byte in rcx, config ptr in rax",
    },
    {
        "name": "interp_scale_call", "kind": "call", "rva": 0x10D1280, "steal_len": 5,
        "expected": "e89b1b0000", "target_rva": 0x10D2E20,
        "note": "call 0x10D2E20 inside 0x10D11AC interpolation/update function",
    },
    {
        "name": "interp_rate_div", "kind": "func", "rva": 0x10D1285, "steal_len": 9,
        "expected": "c5a25ec8c572594f04", "target_rva": 0,
        "note": "vdivss xmm1,xmm11,xmm0 + vmulss; xmm0=returned scale, xmm11=base constant",
    },
    {
        "name": "interp_entry", "kind": "func", "rva": 0x10D11AC, "steal_len": 5,
        "expected": "48895c2408", "target_rva": 0,
        "note": "interpolation function entry; rcx is first arg (not assumed to be this)",
    },
    {
        "name": "leader_update_entry", "kind": "func", "rva": 0xD4A7F0, "steal_len": 7,
        "expected": "488bc448895808", "target_rva": 0,
        "note": "true .pdata function start containing 0xD4A980/0xD4A9FD/0xD4AA30",
    },
    {
        "name": "leader_scale_call", "kind": "call", "rva": 0xD4A9FD, "steal_len": 5,
        "expected": "e81e843800", "target_rva": 0x10D2E20,
        "note": "call to scale calculation inside leader-change camera update",
    },
    {
        "name": "leader_interp_call", "kind": "call", "rva": 0xD4AA30, "steal_len": 5,
        "expected": "e877673800", "target_rva": 0x10D11AC,
        "note": "call to interpolation routine inside leader-change camera update",
    },
    {
        "name": "default_leader_change_entry", "kind": "func", "rva": 0xD4AD88, "steal_len": 7,
        "expected": "488bc448895808", "target_rva": 0,
        "note": "DefaultLeaderChange distance-dependent parameter calculation",
    },
    {
        "name": "scale_caller_312061C", "kind": "call", "rva": 0x312061C, "steal_len": 5,
        "expected": "e8ff27fbfd", "target_rva": 0x10D2E20,
        "note": "additional scale-calculation caller",
    },
    {
        "name": "scale_caller_3120696", "kind": "call", "rva": 0x3120696, "steal_len": 5,
        "expected": "e88527fbfd", "target_rva": 0x10D2E20,
        "note": "additional scale-calculation caller",
    },
]
PROBE_NAMES = [p["name"] for p in PROBES]

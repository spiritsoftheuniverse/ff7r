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

# Probe role flags shared with native_tracer/tracer_agent.cpp.
FLAG_START_INVOCATION = 1
FLAG_PRE_INIT = 2
FLAG_POST_INIT = 4
FLAG_SNAPSHOT = 8
FLAG_ARG_VECS = 16
FLAG_TRIGGER = 32
FLAG_SNAP_FROM_RCX = 64
FLAG_SET_STRUCT_PTR = 128

# Phase B: dedicated transition caller/profile. Confirmed by Phase A: only the
# 0xD4AD88 callsite from 0x1384F42 is active; the 11 Phase A scale/interp/update
# probes recorded zero hits and are intentionally omitted here.
PHASE_B_PROBES = [
    {
        "name": "transition_func_entry", "kind": "func", "rva": 0x1384A40, "steal_len": 7,
        "expected": "488bc448895808", "target_rva": 0,
        "flags": FLAG_START_INVOCATION | FLAG_SNAPSHOT | FLAG_ARG_VECS,
        "snap_off": 0x90, "snap_len": 0x20,
        "note": "enclosing transition function entry; starts per-thread invocation id",
    },
    {
        "name": "transition_flag_read", "kind": "func", "rva": 0x1384A65, "steal_len": 7,
        "expected": "80b99000000000", "target_rva": 0,
        "flags": FLAG_SNAPSHOT, "snap_off": 0x90, "snap_len": 0x20,
        "note": "cmp byte [rcx+0x90],0 transition flag read",
    },
    {
        "name": "transition_param_94_read", "kind": "func", "rva": 0x1384B2D, "steal_len": 8,
        "expected": "c5fa10b394000000", "target_rva": 0,
        "flags": FLAG_SNAPSHOT, "snap_off": 0x90, "snap_len": 0x20,
        "note": "vmovss xmm6,[rbx+0x94] calculated parameter read",
    },
    {
        "name": "transition_param_a0_read", "kind": "func", "rva": 0x1384B3A, "steal_len": 8,
        "expected": "c5fa1083a0000000", "target_rva": 0,
        "flags": FLAG_SNAPSHOT, "snap_off": 0x90, "snap_len": 0x20,
        "note": "vmovss xmm0,[rbx+0xA0] calculated parameter read",
    },
    {
        "name": "transition_fma_z_result", "kind": "func", "rva": 0x1384CA2, "steal_len": 6,
        "expected": "c5fa11542438", "target_rva": 0,
        "flags": FLAG_SNAPSHOT, "snap_off": 0x90, "snap_len": 0x20,
        "note": "after vfmadd231ss xmm2,xmm15,xmm6; logs result xmm2 (+0x94 offset term)",
    },
    {
        "name": "transition_fma_vec_result", "kind": "func", "rva": 0x1384E41, "steal_len": 8,
        "expected": "c5fa118384000000", "target_rva": 0,
        "flags": FLAG_SNAPSHOT, "snap_off": 0x90, "snap_len": 0x20,
        "note": "after vfmadd231ss xmm0,xmm15,[rbp+0x70] (+0xA0 offset term); logs result xmm0",
    },
    {
        "name": "transition_pre_init", "kind": "call", "rva": 0x1384F42, "steal_len": 5,
        "expected": "e8415e9cff", "target_rva": 0xD4AD88,
        "flags": FLAG_PRE_INIT | FLAG_SNAPSHOT | FLAG_ARG_VECS,
        "snap_off": 0x90, "snap_len": 0x20,
        "note": "callsite to 0xD4AD88; saves struct ptr and snapshots before call",
    },
    {
        "name": "transition_post_init", "kind": "jmp", "rva": 0x1384F47, "steal_len": 5,
        "expected": "e996fbffff", "target_rva": 0x1384AE2,
        "flags": FLAG_POST_INIT | FLAG_SNAPSHOT,
        "snap_off": 0x90, "snap_len": 0x20,
        "note": "after 0xD4AD88 returns; uses saved struct ptr, not current RCX",
    },
]

PROFILES = {"phase_a": PROBES, "phase_b": PHASE_B_PROBES}

# Phase B (input-driven): SetPartyLeaderType UFunction wrapper -> native ->
# core call, plus the confirmed camera caller/consumer chain. The wrapper entry
# starts the per-thread invocation and arms the pre-trigger window. Camera
# probes reuse that invocation (SET_STRUCT_PTR, not START_INVOCATION) so input
# and camera events on the same thread share one correlation id. Triggering is
# unconditional on call entry and never gated on bIsInputTrigered.
PHASE_B_INPUT_PROBES = [
    {
        "name": "set_leader_ufunction_entry", "kind": "func", "rva": 0x3D004D4, "steal_len": 5,
        "expected": "48895c2408", "target_rva": 0,
        "flags": FLAG_START_INVOCATION | FLAG_TRIGGER,
        "snap_off": 0, "snap_len": 0,
        "note": "UEndPartyAPI:SetPartyLeaderType reflected UFunction exec wrapper entry; arms trigger",
    },
    {
        "name": "set_leader_wrapper_call_native", "kind": "call", "rva": 0x3D005C3, "steal_len": 5,
        "expected": "e8689428fd", "target_rva": 0xF89A30,
        "flags": 0, "snap_off": 0, "snap_len": 0,
        "note": "wrapper calls native 0x140F89A30 with CL=EPlayerType, DL=bIsInputTrigered, R8B=bForce",
    },
    {
        "name": "set_leader_native_entry", "kind": "func", "rva": 0xF89A30, "steal_len": 5,
        "expected": "4889742408", "target_rva": 0,
        "flags": FLAG_TRIGGER, "snap_off": 0, "snap_len": 0,
        "note": "native SetPartyLeaderType entry; CL=requested EPlayerType, DL=bIsInputTrigered, R8B=bForce",
    },
    {
        "name": "set_leader_core_call", "kind": "call", "rva": 0xF89A6C, "steal_len": 5,
        "expected": "e8f7120000", "target_rva": 0xF8AD68,
        "flags": FLAG_SNAPSHOT | FLAG_SNAP_FROM_RCX,
        "snap_off": 0x150, "snap_len": 0x10,
        "note": "call to core 0x140F8AD68; RCX=party singleton, RDX=requested actor, snapshot +0x150 original leader byte",
    },
    {
        "name": "transition_func_entry", "kind": "func", "rva": 0x1384A40, "steal_len": 7,
        "expected": "488bc448895808", "target_rva": 0,
        "flags": FLAG_SET_STRUCT_PTR | FLAG_SNAPSHOT | FLAG_ARG_VECS,
        "snap_off": 0x90, "snap_len": 0x20,
        "note": "camera transition caller entry; sets struct pointer without starting a new invocation",
    },
    {
        "name": "transition_flag_read", "kind": "func", "rva": 0x1384A65, "steal_len": 7,
        "expected": "80b99000000000", "target_rva": 0,
        "flags": FLAG_SNAPSHOT, "snap_off": 0x90, "snap_len": 0x20,
        "note": "transition flag +0x90 read",
    },
    {
        "name": "transition_param_94_read", "kind": "func", "rva": 0x1384B2D, "steal_len": 8,
        "expected": "c5fa10b394000000", "target_rva": 0,
        "flags": FLAG_SNAPSHOT, "snap_off": 0x90, "snap_len": 0x20,
        "note": "calculated parameter +0x94 read into xmm6",
    },
    {
        "name": "transition_param_a0_read", "kind": "func", "rva": 0x1384B3A, "steal_len": 8,
        "expected": "c5fa1083a0000000", "target_rva": 0,
        "flags": FLAG_SNAPSHOT, "snap_off": 0x90, "snap_len": 0x20,
        "note": "calculated parameter +0xA0 read",
    },
    {
        "name": "transition_fma_z_result", "kind": "func", "rva": 0x1384CA2, "steal_len": 6,
        "expected": "c5fa11542438", "target_rva": 0,
        "flags": FLAG_SNAPSHOT, "snap_off": 0x90, "snap_len": 0x20,
        "note": "after vfmadd231ss xmm2,xmm15,xmm6 (+0x94 offset term)",
    },
    {
        "name": "transition_fma_vec_result", "kind": "func", "rva": 0x1384E41, "steal_len": 8,
        "expected": "c5fa118384000000", "target_rva": 0,
        "flags": FLAG_SNAPSHOT, "snap_off": 0x90, "snap_len": 0x20,
        "note": "after vfmadd231ss xmm0,xmm15,[rbp+0x70] (+0xA0 offset term)",
    },
    {
        "name": "transition_pre_init", "kind": "call", "rva": 0x1384F42, "steal_len": 5,
        "expected": "e8415e9cff", "target_rva": 0xD4AD88,
        "flags": FLAG_PRE_INIT | FLAG_SNAPSHOT | FLAG_ARG_VECS,
        "snap_off": 0x90, "snap_len": 0x20,
        "note": "callsite to DefaultLeaderChange 0xD4AD88; before snapshot and arg vectors",
    },
    {
        "name": "transition_post_init", "kind": "jmp", "rva": 0x1384F47, "steal_len": 5,
        "expected": "e996fbffff", "target_rva": 0x1384AE2,
        "flags": FLAG_POST_INIT | FLAG_SNAPSHOT,
        "snap_off": 0x90, "snap_len": 0x20,
        "note": "after 0xD4AD88 returns; uses saved struct pointer, not current RCX",
    },
]

PROFILES["phase_b_input"] = PHASE_B_INPUT_PROBES

# Unified capture: independent of leader input or experimental module identity.
UNIFIED_PROBES = [dict(p, flags=p.get("flags", 0) & ~FLAG_TRIGGER)
                  for p in PHASE_B_PROBES + PHASE_B_INPUT_PROBES[:4] + PROBES]
UNIFIED_PROBES[8]["flags"] &= ~FLAG_START_INVOCATION
PROFILES["unified"] = UNIFIED_PROBES

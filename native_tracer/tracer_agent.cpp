// UnrealProbe standalone native execution tracer (x64, reversible inline hooks).
// Built as a small DLL, injected locally by tools/native_trace.py. No game data
// is modified. Hooks are installed only on explicit TracerStart and every
// patched byte is restored on TracerStopAndWrite before any disk output.
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdint.h>
#include <wincrypt.h>
#include <xinput.h>
#include "camera_switch_speed.h"

#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS 0
#endif

#define MAX_PROBES 24
#define MAX_THREADS 128
#define MAX_EVENTS 65536
#define MIN_EVENTS 256
#define CTL_MAGIC 0x5052544EUL /* "NTRP" little-endian */
#define CTL_VERSION 1
#define CTL_SIZE 4096
#define CTL_OFF_MAGIC 0
#define CTL_OFF_VERSION 4
#define CTL_OFF_STATUS 8
#define CTL_OFF_ERROR_LEN 12
#define CTL_OFF_CONFIG 16
#define CTL_CONFIG_CHARS 512
#define CTL_OFF_ERROR 1040
#define CTL_ERROR_CHARS 256
/* Temporal experiment handshake (opt-in via allow_experiment=1). */
#define CTL_OFF_LIVE_STRUCT 1280
#define CTL_OFF_LIVE_QPC 1288
#define CTL_OFF_LIVE_SEQ 1296
#define CTL_OFF_LIVE_MODULE 1304
#define CTL_OFF_LIVE_DURATION 1312
#define CTL_OFF_LIVE_REMAINING 1316
#define CTL_OFF_LIVE_PROGRESS 1320
#define CTL_OFF_LIVE_ALPHA 1324
#define CTL_OFF_CMD_SEQ 1328
#define CTL_OFF_CMD_KIND 1332
#define CTL_OFF_CMD_MODULE 1336
#define CTL_OFF_CMD_VTABLE 1344
#define CTL_OFF_CMD_ORIG_DURATION 1352
#define CTL_OFF_CMD_SCALED_DURATION 1356
#define CTL_OFF_ACK_SEQ 1360
#define CTL_OFF_ACK_STATUS 1364
#define CTL_OFF_EXP_ALLOWED 1368
#define CTL_OFF_EXP_ACTIVE 1372
/* Published hook installation metadata (verified sites/trampolines). */
#define CTL_OFF_HOOK_META 1408
#define CTL_HOOK_MAGIC 0x314D4B48UL /* "HKM1" little-endian */
#define CTL_HOOK_VERSION 1
#define CTL_HOOK_MAX 24
#define CTL_HOOK_ENTRY_SIZE 80
#define EXP_KIND_APPLY 1u
#define EXP_KIND_RESTORE 2u
#define EXP_STATUS_OK 1u
#define EXP_STATUS_REJECTED 2u
#define EXP_STRUCT_TO_MODULE 0x218u
#define EXP_MODULE_DURATION 0x18u
#define EXP_MODULE_REMAINING 0x24u
#define EXP_MODULE_PROGRESS 0x1cu
#define EXP_MODULE_ALPHA 0x40u
#define EXP_VTABLE_ALPHA_SLOT 0x40u
#define EXP_VTABLE_UPDATE_SLOT 0x28u
#define EXP_ALPHA_GETTER_RVA 0x195d450u
#define EXP_MODULE_UPDATE_RVA 0xd51a1cu
#define EXP_MODULE_UPDATE_WRAPPER_RVA 0x18a148cu
#define STATUS_IDLE 0
#define STATUS_RUNNING 1
#define STATUS_STOPPED 2
#define STATUS_ERROR 3

#define KIND_FUNC 0
#define KIND_CALL 1
#define KIND_JMP 2
#define PF_START_INVOCATION 1u
#define PF_PRE_INIT 2u
#define PF_POST_INIT 4u
#define PF_SNAPSHOT 8u
#define PF_ARG_VECS 16u
#define PF_TRIGGER 32u
#define PF_SNAP_FROM_RCX 64u
#define PF_SET_STRUCT_PTR 128u
#define MAX_PRE_TRIGGER 4096u
#define MAX_SNAP 64u
#define MAX_ARG_SLOTS 3u
#define CLOCK_MAGIC 0x434C4B31u
#define CLOCK_VERSION 1u
#define CLOCK_FILE_SIZE 64u

extern "C" int _fltused = 1;
extern "C" {
extern uint64_t g_tracer_continuations[MAX_PROBES];
void tracer_record(uint32_t id, void* frame);
void tracer_common_entry(void);
uint64_t g_tracer_continuations[MAX_PROBES];
}

struct ProbeCfg {
    char name[32];
    uint32_t rva;
    uint32_t kind;
    uint32_t steal_len;
    uint32_t expected_len;
    uint32_t target_rva;
    uint32_t flags;
    uint32_t snap_off;
    uint32_t snap_len;
    uint8_t expected[16];
};

struct HookMetaHeader {
    uint32_t magic;
    uint32_t version;
    uint32_t pid;
    uint32_t hook_count;
    uint64_t process_created;
    uint64_t module_base;
    uint64_t tramp_base;
    uint64_t tramp_size;
    uint64_t common_entry;
    uint64_t reserved;
};
struct HookMetaEntry {
    uint32_t id;
    uint32_t kind;
    uint32_t rva;
    uint32_t steal_len;
    uint64_t site_va;
    uint64_t entry_stub;
    uint64_t continuation;
    uint64_t target_va;
    uint8_t expected[16];
    uint8_t patch[16];
};
static_assert(sizeof(HookMetaHeader) == 64, "hook metadata header layout");
static_assert(sizeof(HookMetaEntry) == 80, "hook metadata entry layout");

struct TraceEvent {
    uint64_t qpc;
    uint64_t rsp;
    uint64_t stack_top;
    uint64_t rcx;
    uint64_t rdx;
    uint64_t r8;
    uint64_t r9;
    uint64_t rax;
    uint64_t rbx;
    uint64_t rsi;
    uint64_t rdi;
    uint64_t rbp;
    uint64_t r10;
    uint64_t r11;
    uint64_t r12;
    uint64_t r13;
    uint64_t r14;
    uint64_t r15;
    uint64_t rflags;
    uint32_t xmm[6];
    uint32_t probe_id;
    uint32_t tid;
    uint32_t seq;
    uint32_t flags;
    uint32_t inv_id;
    uint32_t snap_len;
    uint32_t snap_off;
    uint32_t arg_count;
    uint32_t arg_len[MAX_ARG_SLOTS];
    uint64_t struct_ptr;
    uint64_t arg_ptr[MAX_ARG_SLOTS];
    uint8_t snap[MAX_SNAP];
    uint64_t candidate_ptr;
    uint32_t candidate_len;
    uint32_t speed_action; // 0 none, 1 applied, 2 already scaled, 3 rejected, 4 restored for unrelated init
    uint32_t speed_before_duration, speed_before_remaining;
    uint32_t speed_after_duration, speed_after_remaining;
    uint8_t candidate[72];
    uint8_t arg_data[MAX_ARG_SLOTS * 16];
};

/* Must match native_tracer/tracer_entry.s exactly. */
struct SavedFrame {
    uint64_t xmm[6][2];
    uint64_t r15, r14, r13, r12, r11, r10, r9, r8;
    uint64_t rbp, rdi, rsi, rdx, rcx, rbx, rax, rflags;
    uint64_t probe_id;
};

struct ThreadCounts {
    uint32_t tid;
    uint32_t used;
    uint64_t total;
    uint64_t per_probe[MAX_PROBES];
    uint32_t inv_id;
    uint32_t has_state;
    uint64_t struct_ptr;
    uint64_t speed_entry_module;
    uint32_t speed_entry_invocation, speed_pre_invocation;
};

static ProbeCfg g_probes[MAX_PROBES];
static uint32_t g_probe_count = 0;
static volatile uint32_t g_active = 0;
static int g_cs_ready = 0;
static CRITICAL_SECTION g_cs;
static TraceEvent* g_events = 0;
static uint32_t g_capacity = 0;
static uint32_t g_count = 0;
static uint32_t g_dropped = 0;
static uint32_t g_attempted = 0;
static uint64_t g_probe_total[MAX_PROBES];
static uint32_t g_pre_trigger = 0;
static int g_has_trigger_probe = 0;
static TraceEvent* g_pre_events = 0;
static uint32_t g_pre_capacity = 0;
static uint32_t g_pre_count = 0;
static uint32_t g_pre_head = 0;
static uint32_t g_pre_dropped = 0;
static uint32_t g_triggered = 0;
static uint32_t g_trigger_seq = 0;
static uint32_t g_trigger_probe = 0;
static uint64_t g_trigger_qpc = 0;
static ThreadCounts g_threads[MAX_THREADS];
static uint32_t g_thread_count = 0;
static uint64_t g_thread_overflow = 0;
static uint8_t* g_tramp = 0;
static size_t g_tramp_size = 0;
static uint8_t g_orig[MAX_PROBES][16];
static uint32_t g_old_protect[MAX_PROBES];
static uint32_t g_patched[MAX_PROBES];
static uint64_t g_cont[MAX_PROBES];
static uint64_t g_entry_stub[MAX_PROBES];
static uint64_t g_start_qpc = 0, g_end_qpc = 0;
static uint64_t g_start_ft = 0, g_end_ft = 0;
static uint64_t g_qpc_freq = 0;
static wchar_t g_out_path[520];
static wchar_t g_clock_path[520];
static char g_sha256[80];
static char g_profile[64];
static wchar_t g_cfg_path[CTL_CONFIG_CHARS];
static HANDLE g_clock_file = 0;
static HANDLE g_clock_handle = 0;
static uint8_t* g_clock_view = 0;
static HANDLE g_clock_thread = 0;
static volatile uint32_t g_clock_stop = 0;
static volatile uint64_t g_clock_seq = 0;
static char g_cfg_text[65536];
static HANDLE g_ctl_handle = 0;
static uint8_t* g_ctl_view = 0;
static int g_init_error = 0;
static HMODULE g_self = 0;
static int g_embedded = 0;
static volatile LONG g_export_pending = 0;
static wchar_t g_request_path[520], g_status_path[520];
static uint8_t g_hash_buffer[65536];
struct InputEvent { uint64_t qpc; uint32_t index, connected, buttons; };
static InputEvent g_inputs[8192];
static uint32_t g_input_count = 0, g_input_dropped = 0, g_input_available = 0;
static int g_experiment_allowed = 0;
static uint32_t g_switch_speed = 1;
static uint32_t g_switch_applied = 0, g_switch_already = 0, g_switch_rejected = 0;
static uint32_t g_switch_restore = 0; // 0 not needed, 1 restored, 2 not safe, 3 game reset
static uint64_t g_switch_module = 0;
static uint32_t g_switch_tid = 0;
static volatile LONG64 g_switch_input_qpc = 0;
static uint64_t g_switch_consumed_qpc = 0;
static uint64_t g_switch_identity = 0;
static uint64_t g_switch_last_seen = 0;
static int g_exp_active = 0;
static uint32_t g_exp_orig_duration_bits = 0;
static uint32_t g_exp_scaled_duration_bits = 0;
static uint64_t g_exp_module = 0;
static uint64_t g_exp_vtable = 0;
static uint32_t g_cmd_seq_seen = 0;

/* ------------------------------------------------------------------ */
/* Minimal string/number helpers (no CRT dependency required).        */
/* ------------------------------------------------------------------ */
static void zcopy(char* dst, const char* src, uint32_t cap) {
    if (!cap) return;
    uint32_t i = 0;
    if (src) {
        while (src[i] && i + 1 < cap) { dst[i] = src[i]; i++; }
    }
    dst[i] = 0;
}
static uint32_t zlen(const char* s) { uint32_t n = 0; while (s && s[n]) n++; return n; }
static int zcmp(const char* a, const char* b) {
    while (*a && *a == *b) { a++; b++; }
    return (int)(uint8_t)*a - (int)(uint8_t)*b;
}
static int zstartswith(const char* s, const char* p) {
    while (*p) { if (*s != *p) return 0; s++; p++; }
    return 1;
}
static char* zfind(const char* s, char c) {
    while (*s) { if (*s == c) return (char*)s; s++; }
    return 0;
}
static int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}
static int parse_hex_u32(const char* s, uint32_t* out) {
    if (!s || !*s) return 0;
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) s += 2;
    uint32_t v = 0; int any = 0;
    while (*s && *s != '|' && *s != '\r' && *s != '\n' && *s != ' ') {
        int h = hexval(*s); if (h < 0) break;
        v = (v << 4) | (uint32_t)h; any = 1; s++;
    }
    if (!any) return 0;
    *out = v; return 1;
}
static int parse_dec_u32(const char* s, uint32_t* out) {
    uint32_t v = 0; int any = 0;
    while (*s >= '0' && *s <= '9') { v = v * 10 + (uint32_t)(*s - '0'); any = 1; s++; }
    if (!any) return 0;
    *out = v; return 1;
}

static void set_status(uint32_t status) {
    if (g_ctl_view) InterlockedExchange((volatile LONG*)(g_ctl_view + CTL_OFF_STATUS), (LONG)status);
}
static void set_error(const char* msg) {
    if (g_ctl_view) {
        uint32_t n = zlen(msg); if (n > CTL_ERROR_CHARS - 1) n = CTL_ERROR_CHARS - 1;
        char* dst = (char*)(g_ctl_view + CTL_OFF_ERROR);
        for (uint32_t i = 0; i < n; i++) dst[i] = msg[i];
        dst[n] = 0;
        InterlockedExchange((volatile LONG*)(g_ctl_view + CTL_OFF_ERROR_LEN), (LONG)n);
    }
    set_status(STATUS_ERROR);
}
static void now_filetime(uint64_t* out) {
    FILETIME ft;
    typedef void (WINAPI *Pfn)(LPFILETIME);
    static Pfn pfn = 0; static int tried = 0;
    if (!tried) {
        tried = 1;
        HMODULE k = GetModuleHandleW(L"kernel32.dll");
        if (k) pfn = (Pfn)(void*)GetProcAddress(k, "GetSystemTimePreciseAsFileTime");
    }
    if (pfn) pfn(&ft); else GetSystemTimeAsFileTime(&ft);
    *out = ((uint64_t)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
}


/* Minimal freestanding memory helpers; the DLL links without a CRT. */
extern "C" void* memcpy(void* dst, const void* src, size_t n) {
    uint8_t* d = (uint8_t*)dst; const uint8_t* s = (const uint8_t*)src;
    for (size_t i = 0; i < n; i++) d[i] = s[i];
    return dst;
}
extern "C" void* memset(void* dst, int v, size_t n) {
    uint8_t* d = (uint8_t*)dst;
    for (size_t i = 0; i < n; i++) d[i] = (uint8_t)v;
    return dst;
}

/* ------------------------------------------------------------------ */
/* Control mapping                                                     */
/* ------------------------------------------------------------------ */
static void open_control(void) {
    if (g_ctl_view) return;
    wchar_t name[96];
    wchar_t prefix[] = L"Local\\UnrealProbeNativeTracer_";
    uint32_t pid = (uint32_t)GetCurrentProcessId();
    wchar_t digits[16]; int n = 0, i = 0;
    if (pid == 0) digits[n++] = L'0';
    while (pid) { digits[n++] = (wchar_t)(L'0' + pid % 10); pid /= 10; }
    for (i = 0; prefix[i]; i++) name[i] = prefix[i];
    for (int j = n - 1; j >= 0; j--) name[i++] = digits[j];
    name[i] = 0;
    g_ctl_handle = OpenFileMappingW(FILE_MAP_READ | FILE_MAP_WRITE, FALSE, name);
    if (g_ctl_handle) {
        void* v = MapViewOfFile(g_ctl_handle, FILE_MAP_READ | FILE_MAP_WRITE, 0, 0, CTL_SIZE);
        if (v) g_ctl_view = (uint8_t*)v;
    }
}

/* ------------------------------------------------------------------ */
/* Recorder (called from tracer_entry.s; keep fast and non-allocating) */
/* ------------------------------------------------------------------ */
static ThreadCounts* thread_slot(uint32_t tid) {
    for (uint32_t i = 0; i < g_thread_count; i++) {
        if (g_threads[i].tid == tid) return &g_threads[i];
    }
    if (g_thread_count < MAX_THREADS) {
        ThreadCounts* t = &g_threads[g_thread_count++];
        t->tid = tid; t->used = 1; t->total = 0;
        for (uint32_t p = 0; p < MAX_PROBES; p++) t->per_probe[p] = 0;
        t->inv_id = 0; t->has_state = 0; t->struct_ptr = 0;
        t->speed_entry_module = 0; t->speed_entry_invocation = 0; t->speed_pre_invocation = 0;
        return t;
    }
    g_thread_overflow++;
    return 0;
}

/* Safe bounded memory read: validates committed/readable pages first. */
static int range_readable(uint64_t addr, uint32_t len) {
    if (len == 0) return 0;
    if (addr < 0x10000ULL || addr > 0x7fffffffffffULL) return 0;
    uint64_t end = addr + (uint64_t)len;
    if (end < addr) return 0;
    uint64_t cur = addr;
    while (cur < end) {
        MEMORY_BASIC_INFORMATION mbi;
        if (VirtualQuery((LPCVOID)(uintptr_t)cur, &mbi, sizeof(mbi)) != sizeof(mbi)) return 0;
        if (mbi.State != MEM_COMMIT) return 0;
        DWORD p = mbi.Protect;
        if (p & (PAGE_NOACCESS | PAGE_GUARD)) return 0;
        if (!(p & (PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY |
                   PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)))
            return 0;
        uint64_t region_end = (uint64_t)(uintptr_t)mbi.BaseAddress + (uint64_t)mbi.RegionSize;
        if (region_end <= cur) return 0;
        cur = region_end < end ? region_end : end;
    }
    return 1;
}
static int safe_read_bytes(uint64_t addr, void* dst, uint32_t len) {
    if (!range_readable(addr, len)) return 0;
    const uint8_t* src = (const uint8_t*)(uintptr_t)addr;
    uint8_t* out = (uint8_t*)dst;
    for (uint32_t i = 0; i < len; i++) out[i] = src[i];
    return 1;
}

/* Shared high-resolution clock file (seqlock, 64 bytes) read by UnrealProbe. */
static void clock_tick(void) {
    if (!g_clock_view) return;
    LARGE_INTEGER q;
    QueryPerformanceCounter(&q);
    uint64_t ft = 0;
    now_filetime(&ft);
    uint64_t seq = (g_clock_seq + 2ULL) & ~1ULL;
    g_clock_seq = seq;
    volatile uint64_t* hdr = (volatile uint64_t*)g_clock_view;
    hdr[0] = seq - 1ULL; /* odd: update in progress */
    MemoryBarrier();
    hdr[1] = (uint64_t)q.QuadPart;
    hdr[2] = ft;
    hdr[3] = g_qpc_freq;
    *(volatile uint32_t*)(g_clock_view + 32) = CLOCK_MAGIC;
    *(volatile uint32_t*)(g_clock_view + 36) = CLOCK_VERSION;
    *(volatile uint64_t*)(g_clock_view + 40) = (uint64_t)GetCurrentProcessId();
    *(volatile uint64_t*)(g_clock_view + 48) = g_start_qpc;
    MemoryBarrier();
    hdr[0] = seq; /* even: stable */
}
static DWORD WINAPI clock_thread_proc(LPVOID param) {
    (void)param;
    HMODULE winmm = LoadLibraryW(L"winmm.dll");
    typedef UINT (WINAPI *PTime)(UINT);
    PTime begin = 0, end = 0;
    if (winmm) {
        begin = (PTime)(void*)GetProcAddress(winmm, "timeBeginPeriod");
        end = (PTime)(void*)GetProcAddress(winmm, "timeEndPeriod");
        if (begin) begin(1);
    }
    HMODULE xi = g_embedded ? LoadLibraryExW(L"xinput1_4.dll", 0, LOAD_LIBRARY_SEARCH_SYSTEM32) : 0;
    typedef DWORD (WINAPI *GetPad)(DWORD, XINPUT_STATE*);
    GetPad get_pad = xi ? (GetPad)(void*)GetProcAddress(xi, "XInputGetState") : 0;
    g_input_available = get_pad ? 1 : 0;
    uint32_t prior[4] = {0xffffffffu,0xffffffffu,0xffffffffu,0xffffffffu};
    uint32_t ticks = 0;
    while (!g_clock_stop) {
        clock_tick();
        if (get_pad && (ticks++ % 8 == 0)) {
            for (DWORD i = 0; i < 4; ++i) {
                XINPUT_STATE pad;
                uint32_t connected = get_pad(i, &pad) == ERROR_SUCCESS;
                uint32_t buttons = connected ? pad.Gamepad.wButtons : 0;
                uint32_t key = buttons | (connected << 16);
                if (key != prior[i]) {
                    uint32_t old=prior[i];
                    prior[i] = key;
                    LARGE_INTEGER q; QueryPerformanceCounter(&q);
                    if (connected && old!=0xffffffffu && (old & 0x10000u) &&
                        (buttons & ~old & 0xCu))
                        InterlockedExchange64(&g_switch_input_qpc,q.QuadPart);
                    if (g_input_count < 8192) {
                        InputEvent* e = &g_inputs[g_input_count++];
                        e->qpc = q.QuadPart; e->index = i; e->connected = connected; e->buttons = buttons;
                    } else ++g_input_dropped;
                }
            }
        }
        Sleep(1);
    }
    if (xi) FreeLibrary(xi);
    clock_tick();
    if (end) end(1);
    if (winmm) FreeLibrary(winmm);
    return 0;
}
static int start_clock(void) {
    if (!g_clock_path[0]) return 1;
    g_clock_file = CreateFileW(g_clock_path, GENERIC_READ | GENERIC_WRITE,
                               FILE_SHARE_READ | FILE_SHARE_WRITE, 0,
                               CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    if (g_clock_file == INVALID_HANDLE_VALUE) { g_clock_file = 0; return 0; }
    uint8_t zeros[CLOCK_FILE_SIZE];
    for (uint32_t i = 0; i < CLOCK_FILE_SIZE; i++) zeros[i] = 0;
    DWORD wrote = 0;
    if (!WriteFile(g_clock_file, zeros, CLOCK_FILE_SIZE, &wrote, 0) || wrote != CLOCK_FILE_SIZE) return 0;
    g_clock_handle = CreateFileMappingW(g_clock_file, 0, PAGE_READWRITE, 0, CLOCK_FILE_SIZE, 0);
    if (!g_clock_handle) return 0;
    g_clock_view = (uint8_t*)MapViewOfFile(g_clock_handle, FILE_MAP_ALL_ACCESS, 0, 0, CLOCK_FILE_SIZE);
    if (!g_clock_view) return 0;
    g_clock_stop = 0;
    g_clock_seq = 0;
    clock_tick();
    g_clock_thread = CreateThread(0, 0, clock_thread_proc, 0, 0, 0);
    if (!g_clock_thread) return 0;
    return 1;
}
static void stop_clock(void) {
    if (g_clock_thread) {
        InterlockedExchange((volatile LONG*)&g_clock_stop, 1);
        WaitForSingleObject(g_clock_thread, 2000);
        CloseHandle(g_clock_thread);
        g_clock_thread = 0;
    }
    if (g_clock_view) { UnmapViewOfFile(g_clock_view); g_clock_view = 0; }
    if (g_clock_handle) { CloseHandle(g_clock_handle); g_clock_handle = 0; }
    if (g_clock_file) { CloseHandle(g_clock_file); g_clock_file = 0; }
}

static uint32_t emit_event_locked(const TraceEvent* src) {
    if (g_count >= g_capacity) { g_dropped++; return 0; }
    TraceEvent* dst = &g_events[g_count];
    *dst = *src;
    dst->seq = g_count + 1;
    g_count++;
    return dst->seq;
}
static void store_pre_locked(const TraceEvent* src) {
    if (!g_pre_events || !g_pre_capacity) { g_pre_dropped++; return; }
    if (g_pre_count < g_pre_capacity) {
        g_pre_events[g_pre_head] = *src;
        g_pre_head = (g_pre_head + 1) % g_pre_capacity;
        g_pre_count++;
    } else {
        g_pre_events[g_pre_head] = *src;
        g_pre_head = (g_pre_head + 1) % g_pre_capacity;
        g_pre_dropped++;
    }
}

static int range_writable(uint64_t addr, uint32_t len) {
    if (len == 0 || addr < 0x10000ULL || addr > 0x7fffffffffffULL) return 0;
    uint64_t end = addr + (uint64_t)len;
    if (end < addr) return 0;
    uint64_t cur = addr;
    while (cur < end) {
        MEMORY_BASIC_INFORMATION mbi;
        if (VirtualQuery((LPCVOID)(uintptr_t)cur, &mbi, sizeof(mbi)) != sizeof(mbi)) return 0;
        if (mbi.State != MEM_COMMIT) return 0;
        DWORD p = mbi.Protect;
        if (p & (PAGE_NOACCESS | PAGE_GUARD)) return 0;
        if (!(p & (PAGE_READWRITE | PAGE_WRITECOPY |
                   PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY))) return 0;
        uint64_t region_end = (uint64_t)(uintptr_t)mbi.BaseAddress + (uint64_t)mbi.RegionSize;
        if (region_end <= cur) return 0;
        cur = region_end < end ? region_end : end;
    }
    return 1;
}
static int exp_read_u32(uint64_t addr, uint32_t* out) {
    return safe_read_bytes(addr, out, 4);
}
static int exp_read_u64(uint64_t addr, uint64_t* out) {
    return safe_read_bytes(addr, out, 8);
}
static int exp_write_u32(uint64_t addr, uint32_t value) {
    if (!range_writable(addr, 4)) return 0;
    *(volatile uint32_t*)(uintptr_t)addr = value;
    return 1;
}
static int exp_bit_to_float(uint32_t bits, float* out) {
    *out = *(float*)&bits;
    return (*out > 0.0f && *out < 100000.0f);
}
static int exp_validate_module(uint64_t state_ptr, uint64_t expected_module,
                               uint64_t expected_vtable, uint64_t base, uint64_t* module_out) {
    if (state_ptr < EXP_STRUCT_TO_MODULE + 0x10000ULL) return 0;
    uint64_t module = state_ptr - EXP_STRUCT_TO_MODULE;
    if (expected_module && module != expected_module) return 0;
    uint64_t vtable = 0;
    if (!exp_read_u64(module, &vtable) || vtable != expected_vtable) return 0;
    if (vtable < base || vtable + 0x48 >= base + 0x800000000000ULL) return 0;
    uint64_t getter = 0;
    if (!exp_read_u64(vtable + EXP_VTABLE_ALPHA_SLOT, &getter)) return 0;
    if (getter != base + EXP_ALPHA_GETTER_RVA) return 0;
    if (module_out) *module_out = module;
    return 1;
}
static void exp_publish(uint64_t state_ptr, uint64_t qpc, uint64_t base) {
    if (!g_ctl_view) return;
    uint64_t seq = *(volatile uint64_t*)(g_ctl_view + CTL_OFF_LIVE_SEQ);
    *(volatile uint64_t*)(g_ctl_view + CTL_OFF_LIVE_SEQ) = (seq + 1ULL) | 1ULL;
    MemoryBarrier();
    *(volatile uint64_t*)(g_ctl_view + CTL_OFF_LIVE_STRUCT) = state_ptr;
    *(volatile uint64_t*)(g_ctl_view + CTL_OFF_LIVE_QPC) = qpc;
    uint64_t module = 0, vtable = 0;
    uint32_t dur = 0, rem = 0, prog = 0, alpha = 0;
    if (state_ptr >= EXP_STRUCT_TO_MODULE + 0x10000ULL) {
        module = state_ptr - EXP_STRUCT_TO_MODULE;
        if (exp_read_u64(module, &vtable) &&
            exp_validate_module(state_ptr, 0, vtable, base, 0)) {
            exp_read_u32(module + EXP_MODULE_DURATION, &dur);
            exp_read_u32(module + EXP_MODULE_REMAINING, &rem);
            exp_read_u32(module + EXP_MODULE_PROGRESS, &prog);
            exp_read_u32(module + EXP_MODULE_ALPHA, &alpha);
        } else {
            module = 0; vtable = 0;
        }
    }
    *(volatile uint64_t*)(g_ctl_view + CTL_OFF_LIVE_MODULE) = module;
    *(volatile uint32_t*)(g_ctl_view + CTL_OFF_LIVE_DURATION) = dur;
    *(volatile uint32_t*)(g_ctl_view + CTL_OFF_LIVE_REMAINING) = rem;
    *(volatile uint32_t*)(g_ctl_view + CTL_OFF_LIVE_PROGRESS) = prog;
    *(volatile uint32_t*)(g_ctl_view + CTL_OFF_LIVE_ALPHA) = alpha;
    MemoryBarrier();
    *(volatile uint64_t*)(g_ctl_view + CTL_OFF_LIVE_SEQ) = (seq + 2ULL) & ~1ULL;
}
static void exp_service(uint64_t state_ptr, uint64_t qpc, uint64_t base) {
    if (!g_experiment_allowed || !g_ctl_view) return;
    uint32_t cmd = *(volatile uint32_t*)(g_ctl_view + CTL_OFF_CMD_SEQ);
    if (cmd != g_cmd_seq_seen) {
        uint32_t kind = *(volatile uint32_t*)(g_ctl_view + CTL_OFF_CMD_KIND);
        uint64_t mod_req = *(volatile uint64_t*)(g_ctl_view + CTL_OFF_CMD_MODULE);
        uint64_t vt_req = *(volatile uint64_t*)(g_ctl_view + CTL_OFF_CMD_VTABLE);
        uint32_t orig_bits = *(volatile uint32_t*)(g_ctl_view + CTL_OFF_CMD_ORIG_DURATION);
        uint32_t scaled_bits = *(volatile uint32_t*)(g_ctl_view + CTL_OFF_CMD_SCALED_DURATION);
        uint32_t status = EXP_STATUS_REJECTED;
        uint64_t module = 0;
        if (exp_validate_module(state_ptr, mod_req, vt_req, base, &module)) {
            if (kind == EXP_KIND_APPLY) {
                float orig = 0.0f, scaled = 0.0f;
                if (exp_bit_to_float(orig_bits, &orig) &&
                    exp_bit_to_float(scaled_bits, &scaled) && scaled < orig) {
                    g_exp_orig_duration_bits = orig_bits;
                    g_exp_scaled_duration_bits = scaled_bits;
                    g_exp_module = module;
                    g_exp_vtable = vt_req;
                    g_exp_active = 1;
                    *(volatile uint32_t*)(g_ctl_view + CTL_OFF_EXP_ACTIVE) = 1;
                    /* Apply immediately at this verified probe boundary. */
                    uint32_t prog_bits = 0;
                    if (!exp_read_u32(module + EXP_MODULE_PROGRESS, &prog_bits)) prog_bits = 0;
                    float prog = *(float*)&prog_bits;
                    if (!(prog >= 0.0f && prog <= 1.0f)) prog = 0.0f;
                    uint32_t rem_bits = 0;
                    float rem = (1.0f - prog) * scaled;
                    memcpy(&rem_bits, &rem, 4);
                    if (exp_write_u32(module + EXP_MODULE_DURATION, scaled_bits) &&
                        exp_write_u32(module + EXP_MODULE_REMAINING, rem_bits))
                        status = EXP_STATUS_OK;
                    else {
                        g_exp_active = 0;
                        status = EXP_STATUS_REJECTED;
                    }
                }
            } else if (kind == EXP_KIND_RESTORE) {
                float orig = 0.0f;
                if (exp_bit_to_float(orig_bits, &orig)) {
                    uint32_t prog_bits = 0;
                    if (!exp_read_u32(module + EXP_MODULE_PROGRESS, &prog_bits)) prog_bits = 0;
                    float prog = *(float*)&prog_bits;
                    if (!(prog >= 0.0f && prog <= 1.0f)) prog = 0.0f;
                    float rem = (1.0f - prog) * orig;
                    uint32_t rem_bits = 0;
                    memcpy(&rem_bits, &rem, 4);
                    if (exp_write_u32(module + EXP_MODULE_DURATION, orig_bits) &&
                        exp_write_u32(module + EXP_MODULE_REMAINING, rem_bits)) {
                        g_exp_active = 0;
                        *(volatile uint32_t*)(g_ctl_view + CTL_OFF_EXP_ACTIVE) = 0;
                        status = EXP_STATUS_OK;
                    }
                }
            }
        }
        g_cmd_seq_seen = cmd;
        *(volatile uint32_t*)(g_ctl_view + CTL_OFF_ACK_STATUS) = status;
        MemoryBarrier();
        *(volatile uint32_t*)(g_ctl_view + CTL_OFF_ACK_SEQ) = cmd;
    }
    if (g_exp_active) {
        uint64_t module = 0;
        if (exp_validate_module(state_ptr, g_exp_module, g_exp_vtable, base, &module)) {
            uint8_t flag = 1;
            if (safe_read_bytes(state_ptr + 0x90, &flag, 1) && flag == 0) {
                uint32_t prog_bits = 0;
                if (!exp_read_u32(module + EXP_MODULE_PROGRESS, &prog_bits)) prog_bits = 0;
                float prog = *(float*)&prog_bits;
                if (!(prog >= 0.0f && prog <= 1.0f)) prog = 0.0f;
                float scaled = *(float*)&g_exp_scaled_duration_bits;
                float rem = (1.0f - prog) * scaled;
                uint32_t rem_bits = 0;
                memcpy(&rem_bits, &rem, 4);
                exp_write_u32(module + EXP_MODULE_DURATION, g_exp_scaled_duration_bits);
                exp_write_u32(module + EXP_MODULE_REMAINING, rem_bits);
            }
        }
    }
    (void)qpc;
}

/* Embedded switch-speed trial: write only the two time fields on a paired
   camera initialization in the captured caller, never through the external
   experiment controller. Runtime identity is ASLR relative, not a heap VA. */
static uint32_t speed_bits(float x) { uint32_t bits; memcpy(&bits, &x, 4); return bits; }
static bool switch_read(uint64_t addr, void* dst, uint32_t len) {
    SIZE_T got=0;
    return range_readable(addr,len) && ReadProcessMemory(GetCurrentProcess(),
        (LPCVOID)(uintptr_t)addr,dst,len,&got) && got==len;
}
static bool switch_identity(uint64_t module, uint64_t* identity) {
    uint64_t base=(uint64_t)(uintptr_t)GetModuleHandleW(NULL), vt=0;
    return module && switch_read(module,&vt,8) &&
        vt==base+camera_switch::vtable_rva &&
        switch_read(module+8,identity,8);
}
static bool switch_timing(uint64_t module, camera_switch::Timing& t) {
    return switch_read(module+0x18,&t,sizeof(t));
}
static bool switch_write_pair(uint64_t module, const camera_switch::Timing& before,
                              const camera_switch::Timing& after) {
    // Both destinations must be writable before either store.
    if (!range_writable(module+0x18,0x10)) return false;
    camera_switch::Timing live;
    if (!switch_timing(module,live) ||
        speed_bits(live.duration)!=speed_bits(before.duration) ||
        speed_bits(live.remaining)!=speed_bits(before.remaining) ||
        speed_bits(live.progress)!=speed_bits(before.progress)) return false;
    if (!exp_write_u32(module+0x18,speed_bits(after.duration))) return false;
    if (!exp_write_u32(module+0x24,speed_bits(after.remaining))) {
        exp_write_u32(module+0x18,speed_bits(before.duration));
        return false;
    }
    if (switch_timing(module,live) &&
        speed_bits(live.duration)==speed_bits(after.duration) &&
        speed_bits(live.remaining)==speed_bits(after.remaining)) return true;
    exp_write_u32(module+0x18,speed_bits(before.duration));
    exp_write_u32(module+0x24,speed_bits(before.remaining));
    return false;
}
static void switch_speed_event(ProbeCfg* pc, ThreadCounts* t, SavedFrame* f, TraceEvent& ev) {
    using namespace camera_switch;
    if (!g_embedded || g_switch_speed==1 || !t) return;
    uint64_t base=(uint64_t)(uintptr_t)GetModuleHandleW(NULL);
    if (pc->rva==entry_rva) {
        t->speed_entry_module=0; t->speed_pre_invocation=0;
        uint64_t identity=0;
        uint64_t candidate=entry_module(ev.stack_top,base,f->rcx,f->r14,f->rbx);
        if (candidate && switch_identity(candidate,&identity)) {
            t->speed_entry_module=candidate; t->speed_entry_invocation=ev.inv_id;
            if (g_switch_module==candidate && g_switch_identity==identity && g_switch_tid==ev.tid)
                g_switch_last_seen=ev.qpc;
        }
        return;
    }
    uint64_t module=t->speed_entry_module;
    if (pc->rva==pre_init_rva) {
        uint8_t flag=1;
        if (module && t->speed_entry_invocation==ev.inv_id &&
            f->rcx==module+state_offset && f->rbx==f->rcx &&
            switch_read(f->rcx+0x90,&flag,1) && flag==0)
            t->speed_pre_invocation=ev.inv_id;
        return;
    }
    if (pc->rva!=post_init_rva) return;
    uint32_t paired=t->speed_pre_invocation; t->speed_pre_invocation=0;
    uint64_t identity=0;
    uint8_t flag=0;
    Timing before, after;
    ev.speed_action=3;
    uint64_t input_qpc=(uint64_t)InterlockedCompareExchange64(&g_switch_input_qpc,0,0);
    bool fresh_input=input_qpc>g_switch_consumed_qpc && input_qpc<=ev.qpc &&
                      ev.qpc-input_qpc<=g_qpc_freq/4;
    if (module && paired && paired==ev.inv_id && f->rbx==module+state_offset &&
        ev.struct_ptr==f->rbx && switch_read(f->rbx+0x90,&flag,1) && flag==1 &&
        switch_identity(module,&identity) && switch_timing(module,before)) {
        ev.speed_before_duration=speed_bits(before.duration);
        ev.speed_before_remaining=speed_bits(before.remaining);
        ev.speed_after_duration=ev.speed_before_duration;
        ev.speed_after_remaining=ev.speed_before_remaining;
        // Do not move ownership to a second live object or thread.
        if (fresh_input && (!g_switch_module || (module==g_switch_module && identity==g_switch_identity &&
                                 ev.tid==g_switch_tid))) {
            g_switch_consumed_qpc=input_qpc;
            if (plan(before,g_switch_speed,after) && switch_write_pair(module,before,after)) {
                g_switch_module=module; g_switch_tid=ev.tid; g_switch_identity=identity;
                g_switch_last_seen=ev.qpc;
                ev.speed_action=1;
                ev.speed_after_duration=speed_bits(after.duration);
                ev.speed_after_remaining=speed_bits(after.remaining);
            } else if (g_switch_module && coherent(before) &&
                       before.duration==original_duration/float(g_switch_speed)) {
                ev.speed_action=2;
            }
        } else if (!fresh_input && module==g_switch_module && identity==g_switch_identity &&
                   ev.tid==g_switch_tid && restore(before,g_switch_speed,after) &&
                   switch_write_pair(module,before,after)) {
            ev.speed_action=4; // restore before an unrelated initialization
            ev.speed_after_duration=speed_bits(after.duration);
            ev.speed_after_remaining=speed_bits(after.remaining);
        }
        ev.candidate_ptr=module;
        if (switch_read(module,ev.candidate,sizeof(ev.candidate))) ev.candidate_len=sizeof(ev.candidate);
    }
    if (ev.speed_action==1) ++g_switch_applied;
    else if (ev.speed_action==2) ++g_switch_already;
    else if (ev.speed_action==3) ++g_switch_rejected;
}
static void switch_speed_restore() {
    using namespace camera_switch;
    if (!g_switch_module) return;
    uint64_t identity=0;
    Timing before,after;
    g_switch_restore=2;
    LARGE_INTEGER now; QueryPerformanceCounter(&now);
    if (!g_switch_last_seen || (uint64_t)now.QuadPart-g_switch_last_seen>2*g_qpc_freq) return;
    // F8/F10 are dispatched on the game thread. Fail closed if identity or
    // current state changed; never chase a pointer from a previous process.
    if (GetCurrentThreadId()!=g_switch_tid ||
        !switch_identity(g_switch_module,&identity) || identity!=g_switch_identity ||
        !switch_timing(g_switch_module,before)) return;
    if (before.duration==original_duration) { g_switch_restore=3; return; }
    if (restore(before,g_switch_speed,after) && switch_write_pair(g_switch_module,before,after))
        g_switch_restore=1;
}

extern "C" void tracer_record(uint32_t id, void* frame_ptr) {
    if (!g_active || id >= g_probe_count || !g_events) return;
    LARGE_INTEGER qpc;
    QueryPerformanceCounter(&qpc);
    uint32_t tid = (uint32_t)GetCurrentThreadId();
    SavedFrame* f = (SavedFrame*)frame_ptr;
    uint64_t orig_rsp = (uint64_t)frame_ptr + 0xE8;
    uint64_t stack_top = *(volatile uint64_t*)orig_rsp;
    EnterCriticalSection(&g_cs);
    if (!g_active) { LeaveCriticalSection(&g_cs); return; }
    g_attempted++;
    g_probe_total[id]++;
    ThreadCounts* t = thread_slot(tid);
    if (t) { t->total++; t->per_probe[id]++; }

    ProbeCfg* pc = &g_probes[id];
    uint32_t flags = pc->flags;
    TraceEvent ev;
    ev.qpc = (uint64_t)qpc.QuadPart;
    ev.rsp = orig_rsp;
    ev.stack_top = stack_top;
    ev.rcx = f->rcx; ev.rdx = f->rdx; ev.r8 = f->r8; ev.r9 = f->r9;
    ev.rax = f->rax; ev.rbx = f->rbx; ev.rsi = f->rsi; ev.rdi = f->rdi;
    ev.rbp = f->rbp; ev.r10 = f->r10; ev.r11 = f->r11; ev.r12 = f->r12;
    ev.r13 = f->r13; ev.r14 = f->r14; ev.r15 = f->r15; ev.rflags = f->rflags;
    for (int i = 0; i < 6; i++) ev.xmm[i] = *(uint32_t*)((uint8_t*)frame_ptr + i * 16);
    ev.probe_id = id;
    ev.tid = tid;
    ev.seq = 0;
    ev.flags = flags;
    ev.inv_id = 0;
    ev.snap_len = 0;
    ev.snap_off = pc->snap_off;
    ev.arg_count = 0;
    ev.struct_ptr = 0;
    ev.candidate_ptr = 0; ev.candidate_len = 0;
    ev.speed_action=0; ev.speed_before_duration=0; ev.speed_before_remaining=0;
    ev.speed_after_duration=0; ev.speed_after_remaining=0;
    for (uint32_t i = 0; i < 72; ++i) ev.candidate[i] = 0;
    for (uint32_t i = 0; i < MAX_SNAP; i++) ev.snap[i] = 0;
    for (uint32_t i = 0; i < MAX_ARG_SLOTS; i++) {
        ev.arg_len[i] = 0; ev.arg_ptr[i] = 0;
        for (uint32_t b = 0; b < 16; b++) ev.arg_data[i * 16 + b] = 0;
    }

    uint64_t state_ptr = 0;
    uint32_t inv_id = 0;
    if (flags & PF_START_INVOCATION) {
        if (t) { t->inv_id++; t->struct_ptr = f->rcx; t->has_state = 1; inv_id = t->inv_id; state_ptr = f->rcx; }
    } else if (flags & PF_SET_STRUCT_PTR) {
        if (t) {
            t->struct_ptr = f->rcx; t->has_state = 1;
            if (t->inv_id == 0) t->inv_id = 1;
            inv_id = t->inv_id; state_ptr = f->rcx;
        } else state_ptr = f->rcx;
    } else if (flags & PF_PRE_INIT) {
        if (t) {
            if (!t->has_state) { t->has_state = 1; if (t->inv_id == 0) t->inv_id = 1; }
            t->struct_ptr = f->rcx;
            inv_id = t->inv_id; state_ptr = f->rcx;
        }
    } else if (flags & PF_POST_INIT) {
        if (t) { inv_id = t->inv_id; state_ptr = t->has_state ? t->struct_ptr : 0; }
    } else {
        if (t) { inv_id = t->inv_id; state_ptr = t->has_state ? t->struct_ptr : f->rcx; }
        else state_ptr = f->rcx;
    }
    if (flags & PF_SNAP_FROM_RCX) {
        /* Explicit base for input-handler/core-call probes; leaves thread
           camera-state ownership untouched. */
        state_ptr = f->rcx;
    }
    ev.inv_id = inv_id;
    ev.struct_ptr = state_ptr;

    if (g_embedded && pc->rva == 0x1384A40 && f->rcx > 0x218) {
        // Candidate only: no assumed vtable, no pointer chase and no writes.
        ev.candidate_ptr = f->rcx - 0x218;
        if (safe_read_bytes(ev.candidate_ptr, ev.candidate, sizeof(ev.candidate)))
            ev.candidate_len = sizeof(ev.candidate);
    }
    switch_speed_event(pc,t,f,ev);
    if (g_experiment_allowed) {
        uint64_t image_base = (uint64_t)(uintptr_t)GetModuleHandleW(NULL);
        exp_service(state_ptr, ev.qpc, image_base);
        exp_publish(state_ptr, ev.qpc, image_base);
    }

    if (flags & PF_SNAPSHOT) {
        uint32_t n = pc->snap_len;
        if (n > MAX_SNAP) n = MAX_SNAP;
        if (n && state_ptr && state_ptr + pc->snap_off >= state_ptr &&
            safe_read_bytes(state_ptr + pc->snap_off, ev.snap, n)) {
            ev.snap_len = n;
        }
    }
    if (flags & PF_ARG_VECS) {
        uint64_t ptrs[MAX_ARG_SLOTS];
        ptrs[0] = f->rdx; ptrs[1] = f->r8; ptrs[2] = f->r9;
        ev.arg_count = MAX_ARG_SLOTS;
        for (uint32_t i = 0; i < MAX_ARG_SLOTS; i++) {
            ev.arg_ptr[i] = ptrs[i];
            if (ptrs[i] && safe_read_bytes(ptrs[i], &ev.arg_data[i * 16], 16))
                ev.arg_len[i] = 16;
        }
    }

    if (g_has_trigger_probe) {
        if (!g_triggered) {
            if (flags & PF_TRIGGER) {
                g_triggered = 1;
                g_trigger_probe = id;
                g_trigger_qpc = ev.qpc;
                /* Flush the retained pre-trigger window chronologically. */
                if (g_pre_events && g_pre_capacity && g_pre_count) {
                    uint32_t start_idx = (g_pre_head + g_pre_capacity - g_pre_count) % g_pre_capacity;
                    for (uint32_t k = 0; k < g_pre_count; k++) {
                        uint32_t idx = (start_idx + k) % g_pre_capacity;
                        emit_event_locked(&g_pre_events[idx]);
                    }
                }
                uint32_t seq = emit_event_locked(&ev);
                g_trigger_seq = seq;
            } else {
                store_pre_locked(&ev);
            }
        } else {
            emit_event_locked(&ev);
        }
    } else {
        emit_event_locked(&ev);
    }
    LeaveCriticalSection(&g_cs);
}

/* ------------------------------------------------------------------ */
/* JSON line writer                                                    */
/* ------------------------------------------------------------------ */
struct Line {
    char buf[16384];
    uint32_t len;
};
static void ln_reset(Line* l) { l->len = 0; }
static void ln_str(Line* l, const char* s) {
    while (*s && l->len + 1 < sizeof(l->buf)) l->buf[l->len++] = *s++;
    l->buf[l->len] = 0;
}
static void ln_char(Line* l, char c) {
    if (l->len + 1 < sizeof(l->buf)) { l->buf[l->len++] = c; l->buf[l->len] = 0; }
}
static void ln_u64(Line* l, uint64_t v) {
    char tmp[24]; int n = 0;
    if (v == 0) tmp[n++] = '0';
    while (v && n < 24) { tmp[n++] = (char)('0' + (v % 10)); v /= 10; }
    while (n > 0) ln_char(l, tmp[--n]);
}
static void ln_hex(Line* l, uint64_t v) {
    static const char hx[] = "0123456789abcdef";
    char tmp[17]; int n = 0;
    if (v == 0) tmp[n++] = '0';
    while (v && n < 17) { tmp[n++] = hx[v & 15]; v >>= 4; }
    ln_str(l, "0x");
    while (n > 0) ln_char(l, tmp[--n]);
}
static void ln_hex_bytes(Line* l, const uint8_t* b, uint32_t n) {
    static const char hx[] = "0123456789abcdef";
    for (uint32_t i = 0; i < n; i++) {
        ln_char(l, hx[(b[i] >> 4) & 15]);
        ln_char(l, hx[b[i] & 15]);
    }
}
static void ln_qstr(Line* l, const char* s) {
    ln_char(l, '"');
    while (*s) {
        char c = *s++;
        if (c == '"' || c == '\\') { ln_char(l, '\\'); ln_char(l, c); }
        else if ((unsigned char)c >= 0x20) ln_char(l, c);
    }
    ln_char(l, '"');
}
static void ln_key_str(Line* l, const char* k, const char* v) {
    ln_char(l, ','); ln_qstr(l, k); ln_char(l, ':'); ln_qstr(l, v);
}
static void ln_key_u64(Line* l, const char* k, uint64_t v) {
    ln_char(l, ','); ln_qstr(l, k); ln_char(l, ':'); ln_u64(l, v);
}
static void ln_key_hex(Line* l, const char* k, uint64_t v) {
    ln_char(l, ','); ln_qstr(l, k); ln_char(l, ':'); ln_char(l, '"'); ln_hex(l, v); ln_char(l, '"');
}
static int write_line(HANDLE h, Line* l) {
    ln_char(l, '\n');
    DWORD wrote = 0;
    return WriteFile(h, l->buf, l->len, &wrote, 0) && wrote == l->len;
}

/* ------------------------------------------------------------------ */
/* Config parsing                                                      */
/* ------------------------------------------------------------------ */
static int load_config(void) {
    if (!g_embedded) {
    g_cfg_path[0] = 0;
    if (!g_ctl_view) open_control();
    if (!g_ctl_view) return 0;
    if (*(uint32_t*)(g_ctl_view + CTL_OFF_MAGIC) != CTL_MAGIC ||
        *(uint32_t*)(g_ctl_view + CTL_OFF_VERSION) != CTL_VERSION) return 0;
    const wchar_t* src = (const wchar_t*)(g_ctl_view + CTL_OFF_CONFIG);
    uint32_t i = 0;
    while (i + 1 < CTL_CONFIG_CHARS && src[i]) { g_cfg_path[i] = src[i]; i++; }
    g_cfg_path[i] = 0;
    } else {
        uint32_t i = 0;
        while (i + 1 < CTL_CONFIG_CHARS && g_request_path[i]) { g_cfg_path[i] = g_request_path[i]; ++i; }
        g_cfg_path[i] = 0;
    }
    if (!g_cfg_path[0]) return 0;
    HANDLE h = CreateFileW(g_cfg_path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                          0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE) return 0;
    DWORD got = 0;
    int ok = ReadFile(h, g_cfg_text, sizeof(g_cfg_text) - 1, &got, 0) && got > 0;
    CloseHandle(h);
    if (!ok) return 0;
    g_cfg_text[got] = 0;

    g_probe_count = 0; g_capacity = 32768; g_out_path[0] = 0; g_sha256[0] = 0;
    g_profile[0] = 0; g_clock_path[0] = 0; g_pre_trigger = 0; g_has_trigger_probe = 0;
    g_experiment_allowed = 0; g_switch_speed = 1;
    char* p = g_cfg_text;
    while (*p) {
        char* line = p;
        while (*p && *p != '\n') p++;
        if (*p == '\n') *p++ = 0;
        uint32_t n = zlen(line);
        while (n && (line[n-1] == '\r' || line[n-1] == ' ' || line[n-1] == '\t')) line[--n] = 0;
        if (zstartswith(line, "output=")) {
            int w = MultiByteToWideChar(CP_UTF8, 0, line + 7, -1, g_out_path, 519);
            if (w <= 0) zcopy(g_sha256, "", sizeof(g_sha256));
        } else if (zstartswith(line, "sha256=")) {
            zcopy(g_sha256, line + 7, sizeof(g_sha256));
        } else if (zstartswith(line, "profile=")) {
            zcopy(g_profile, line + 8, sizeof(g_profile));
        } else if (zstartswith(line, "clock_path=")) {
            int w = MultiByteToWideChar(CP_UTF8, 0, line + 11, -1, g_clock_path, 519);
            if (w <= 0) g_clock_path[0] = 0;
        } else if (zstartswith(line, "capacity=")) {
            uint32_t cap = 0;
            if (parse_dec_u32(line + 9, &cap)) {
                if (cap < MIN_EVENTS) cap = MIN_EVENTS;
                if (cap > MAX_EVENTS) cap = MAX_EVENTS;
                g_capacity = cap;
            }
        } else if (zstartswith(line, "switch_speed=")) {
            uint32_t speed=0;
            if (zlen(line+13)!=1 || !parse_dec_u32(line+13,&speed) ||
                speed<1 || speed>camera_switch::max_multiplier) return 0;
            g_switch_speed=speed;
        } else if (zstartswith(line, "allow_experiment=")) {
            uint32_t allowed = 0;
            if (parse_dec_u32(line + 17, &allowed)) g_experiment_allowed = allowed ? 1 : 0;
        } else if (zstartswith(line, "pre_trigger=")) {
            uint32_t pre = 0;
            if (parse_dec_u32(line + 12, &pre)) {
                if (pre > MAX_PRE_TRIGGER) pre = MAX_PRE_TRIGGER;
                g_pre_trigger = pre;
            }
        } else if (zstartswith(line, "probe=")) {
            if (g_probe_count >= MAX_PROBES) return 0;
            ProbeCfg* pc = &g_probes[g_probe_count];
            for (uint32_t z = 0; z < sizeof(ProbeCfg); z++) ((uint8_t*)pc)[z] = 0;
            char* s = line + 6;
            char* f[9]; int nf = 0;
            f[nf++] = s;
            while (*s && nf < 9) { if (*s == '|') { *s = 0; f[nf++] = s + 1; } s++; }
            if (nf != 6 && nf != 9) return 0;
            zcopy(pc->name, f[0], sizeof(pc->name));
            if (zcmp(f[1], "func") == 0) pc->kind = KIND_FUNC;
            else if (zcmp(f[1], "call") == 0) pc->kind = KIND_CALL;
            else if (zcmp(f[1], "jmp") == 0) pc->kind = KIND_JMP;
            else return 0;
            if (!parse_hex_u32(f[2], &pc->rva)) return 0;
            if (!parse_dec_u32(f[3], &pc->steal_len)) return 0;
            if (!parse_hex_u32(f[4], &pc->target_rva)) return 0;
            if (pc->steal_len < 5 || pc->steal_len > 16) return 0;
            if ((pc->kind == KIND_CALL || pc->kind == KIND_JMP) && pc->steal_len != 5) return 0;
            const char* hex = f[5];
            uint32_t hn = zlen(hex);
            if (hn != pc->steal_len * 2) return 0;
            for (uint32_t b = 0; b < pc->steal_len; b++) {
                int hi = hexval(hex[b*2]), lo = hexval(hex[b*2+1]);
                if (hi < 0 || lo < 0) return 0;
                pc->expected[b] = (uint8_t)((hi << 4) | lo);
            }
            if (nf == 9) {
                if (!parse_dec_u32(f[6], &pc->flags)) return 0;
                if (!parse_dec_u32(f[7], &pc->snap_off)) return 0;
                if (!parse_dec_u32(f[8], &pc->snap_len)) return 0;
                if (pc->snap_len > MAX_SNAP) pc->snap_len = MAX_SNAP;
                if (pc->flags & PF_TRIGGER) g_has_trigger_probe = 1;
            }
            pc->expected_len = pc->steal_len;
            g_probe_count++;
        }
    }
    if (g_embedded) {
        if (zcmp(g_profile, "unified") || g_probe_count != 24 || !g_clock_path[0]) return 0;
        g_experiment_allowed = 0; g_pre_trigger = 0; g_has_trigger_probe = 0;
        for (uint32_t i = 0; i < g_probe_count; ++i) g_probes[i].flags &= ~PF_TRIGGER;
    }
    if (!g_embedded && g_switch_speed!=1) return 0;
    if (!g_out_path[0] || !g_probe_count) return 0;
    return 1;
}

/* ------------------------------------------------------------------ */
/* Hook installation / removal                                         */
/* ------------------------------------------------------------------ */
static uint8_t* alloc_near(uint8_t* base, size_t size) {
    SYSTEM_INFO si; GetSystemInfo(&si);
    uintptr_t gran = si.dwAllocationGranularity;
    uintptr_t b = (uintptr_t)base;
    IMAGE_DOS_HEADER* dos = (IMAGE_DOS_HEADER*)base;
    IMAGE_NT_HEADERS* nt = (IMAGE_NT_HEADERS*)(base + dos->e_lfanew);
    uintptr_t image_size = nt->OptionalHeader.SizeOfImage;
    size = (size + gran - 1) & ~(gran - 1);
    for (int pass = 0; pass < 2; pass++) {
        if (pass == 0) {
            uintptr_t start = (b - gran) & ~(gran - 1);
            uintptr_t limit = b > 0x50000000ULL ? b - 0x50000000ULL : gran;
            for (uintptr_t a = start; a > limit; ) {
                MEMORY_BASIC_INFORMATION mbi;
                if (VirtualQuery((LPCVOID)a, &mbi, sizeof(mbi)) == sizeof(mbi) &&
                    mbi.State == MEM_FREE && mbi.RegionSize >= size) {
                    uintptr_t cand = ((uintptr_t)mbi.BaseAddress + gran - 1) & ~(gran - 1);
                    void* mem = VirtualAlloc((LPVOID)cand, size, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
                    if (mem) return (uint8_t*)mem;
                }
                if (a < gran * 2 || a - gran < limit) break;
                a -= gran;
            }
        } else {
            uintptr_t start = (b + image_size + gran - 1) & ~(gran - 1);
            uintptr_t limit = b + 0x50000000ULL;
            for (uintptr_t a = start; a < limit; ) {
                MEMORY_BASIC_INFORMATION mbi;
                if (VirtualQuery((LPCVOID)a, &mbi, sizeof(mbi)) == sizeof(mbi) &&
                    mbi.State == MEM_FREE && mbi.RegionSize >= size) {
                    uintptr_t cand = ((uintptr_t)mbi.BaseAddress + gran - 1) & ~(gran - 1);
                    void* mem = VirtualAlloc((LPVOID)cand, size, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
                    if (mem) return (uint8_t*)mem;
                }
                uintptr_t step = mbi.RegionSize ? (uintptr_t)mbi.RegionSize : gran;
                if (step < gran) step = gran;
                if (a > limit - step) break;
                a += step;
            }
        }
    }
    return 0;
}

static void clear_hook_metadata(void) {
    if (!g_ctl_view) return;
    *(volatile uint32_t*)(g_ctl_view + CTL_OFF_HOOK_META) = 0;
    MemoryBarrier();
}

static void publish_hook_metadata(void) {
    if (!g_ctl_view) return;
    uint8_t* base = (uint8_t*)GetModuleHandleW(NULL);
    if (!base) return;
    HookMetaHeader h;
    memset(&h, 0, sizeof(h));
    h.version = CTL_HOOK_VERSION;
    h.pid = (uint32_t)GetCurrentProcessId();
    h.hook_count = g_probe_count;
    FILETIME created, exited, kernel, user;
    if (GetProcessTimes(GetCurrentProcess(), &created, &exited, &kernel, &user)) {
        h.process_created = ((uint64_t)created.dwHighDateTime << 32) | created.dwLowDateTime;
    }
    h.module_base = (uint64_t)(uintptr_t)base;
    h.tramp_base = (uint64_t)(uintptr_t)g_tramp;
    h.tramp_size = (uint64_t)g_tramp_size;
    h.common_entry = (uint64_t)(uintptr_t)&tracer_common_entry;
    memset(g_ctl_view + CTL_OFF_HOOK_META, 0, sizeof(HookMetaHeader) + (size_t)CTL_HOOK_MAX * sizeof(HookMetaEntry));
    memcpy(g_ctl_view + CTL_OFF_HOOK_META, &h, sizeof(h));
    for (uint32_t i = 0; i < g_probe_count && i < CTL_HOOK_MAX; i++) {
        ProbeCfg* pc = &g_probes[i];
        HookMetaEntry e;
        memset(&e, 0, sizeof(e));
        e.id = i;
        e.kind = pc->kind;
        e.rva = pc->rva;
        e.steal_len = pc->steal_len;
        e.site_va = (uint64_t)(uintptr_t)(base + pc->rva);
        e.entry_stub = g_entry_stub[i];
        e.continuation = g_cont[i];
        e.target_va = (pc->kind == KIND_CALL || pc->kind == KIND_JMP)
            ? (uint64_t)(uintptr_t)(base + pc->target_rva) : 0;
        memcpy(e.expected, pc->expected, 16);
        const uint8_t* site = base + pc->rva;
        for (uint32_t b = 0; b < pc->steal_len && b < 16; b++) e.patch[b] = site[b];
        uint8_t* dst = g_ctl_view + CTL_OFF_HOOK_META + sizeof(HookMetaHeader)
                     + (size_t)i * sizeof(HookMetaEntry);
        memcpy(dst, &e, sizeof(e));
    }
    MemoryBarrier();
    *(volatile uint32_t*)(g_ctl_view + CTL_OFF_HOOK_META) = CTL_HOOK_MAGIC;
    MemoryBarrier();
}

static void restore_all(void) {
    for (uint32_t i = 0; i < g_probe_count; i++) {
        if (!g_patched[i]) continue;
        uint8_t* site = (uint8_t*)((uintptr_t)GetModuleHandleW(NULL) + g_probes[i].rva);
        DWORD oldp = 0;
        if (VirtualProtect(site, g_probes[i].steal_len, PAGE_EXECUTE_READWRITE, &oldp)) {
            for (uint32_t b = 0; b < g_probes[i].steal_len; b++) site[b] = g_orig[i][b];
            DWORD tmp = 0;
            VirtualProtect(site, g_probes[i].steal_len, g_old_protect[i] ? g_old_protect[i] : PAGE_EXECUTE_READ, &tmp);
            FlushInstructionCache(GetCurrentProcess(), site, g_probes[i].steal_len);
        }
        g_patched[i] = 0;
    }
    clear_hook_metadata();
}

static int install_hooks(void) {
    uint8_t* base = (uint8_t*)GetModuleHandleW(NULL);
    if (!base) return 0;
    for (uint32_t i = 0; i < g_probe_count; i++) {
        ProbeCfg* pc = &g_probes[i];
        uint8_t* site = base + pc->rva;
        for (uint32_t b = 0; b < pc->steal_len; b++) {
            if (site[b] != pc->expected[b]) return 0;
        }
        if (pc->kind == KIND_CALL || pc->kind == KIND_JMP) {
            int32_t rel = 0;
            for (int b = 0; b < 4; b++) rel |= ((int32_t)site[1+b]) << (8*b);
            uint64_t target = (uint64_t)(site + 5) + (int64_t)rel;
            if (target != (uint64_t)(base + pc->target_rva)) return 0;
        }
    }
    size_t tramp_size = 256 + (size_t)g_probe_count * 192;
    g_tramp = alloc_near(base, tramp_size);
    if (!g_tramp) return 0;
    g_tramp_size = tramp_size;
    uint8_t* cur = g_tramp;
    for (uint32_t i = 0; i < g_probe_count; i++) {
        ProbeCfg* pc = &g_probes[i];
        uint64_t site_va = (uint64_t)(base + pc->rva);
        uintptr_t e = ((uintptr_t)cur + 15) & ~(uintptr_t)15;
        uint8_t* entry = (uint8_t*)e;
        entry[0] = 0x68;
        *(uint32_t*)(entry + 1) = i;
        entry[5] = 0xFF; entry[6] = 0x25;
        *(uint32_t*)(entry + 7) = 0;
        *(uint64_t*)(entry + 11) = (uint64_t)(uintptr_t)&tracer_common_entry;
        g_entry_stub[i] = (uint64_t)(uintptr_t)entry;
        cur = entry + 19;

        uintptr_t c = ((uintptr_t)cur + 15) & ~(uintptr_t)15;
        uint8_t* cont = (uint8_t*)c;
        if (pc->kind == KIND_FUNC) {
            for (uint32_t b = 0; b < pc->steal_len; b++) cont[b] = pc->expected[b];
            cont[pc->steal_len + 0] = 0xFF;
            cont[pc->steal_len + 1] = 0x25;
            *(uint32_t*)(cont + pc->steal_len + 2) = 0;
            *(uint64_t*)(cont + pc->steal_len + 6) = site_va + pc->steal_len;
            cur = cont + pc->steal_len + 14;
        } else if (pc->kind == KIND_CALL) {
            /* push qword [rip+6] -> ret_va; jmp qword [rip+8] -> target */
            cont[0] = 0xFF; cont[1] = 0x35; *(uint32_t*)(cont + 2) = 6;
            cont[6] = 0xFF; cont[7] = 0x25; *(uint32_t*)(cont + 8) = 8;
            *(uint64_t*)(cont + 12) = site_va + 5;
            *(uint64_t*)(cont + 20) = (uint64_t)(base + pc->target_rva);
            cur = cont + 28;
        } else {
            /* kind jmp: jmp qword [rip+0] -> absolute target */
            cont[0] = 0xFF; cont[1] = 0x25; *(uint32_t*)(cont + 2) = 0;
            *(uint64_t*)(cont + 6) = (uint64_t)(base + pc->target_rva);
            cur = cont + 14;
        }
        g_cont[i] = (uint64_t)(uintptr_t)cont;
        g_tracer_continuations[i] = g_cont[i];
    }
    FlushInstructionCache(GetCurrentProcess(), g_tramp, tramp_size);
    for (uint32_t i = 0; i < g_probe_count; i++) {
        ProbeCfg* pc = &g_probes[i];
        uint8_t* site = base + pc->rva;
        MEMORY_BASIC_INFORMATION mbi;
        if (VirtualQuery(site, &mbi, sizeof(mbi)) != sizeof(mbi)) { restore_all(); return 0; }
        g_old_protect[i] = mbi.Protect;
        int64_t rel = (int64_t)g_entry_stub[i] - (int64_t)((uintptr_t)site + 5);
        if (rel < -0x7fffffffLL || rel > 0x7fffffffLL) { restore_all(); return 0; }
        DWORD oldp = 0;
        if (!VirtualProtect(site, pc->steal_len, PAGE_EXECUTE_READWRITE, &oldp)) { restore_all(); return 0; }
        for (uint32_t b = 0; b < pc->steal_len; b++) g_orig[i][b] = site[b];
        site[0] = 0xE9;
        *(int32_t*)(site + 1) = (int32_t)rel;
        DWORD tmp = 0;
        VirtualProtect(site, pc->steal_len, g_old_protect[i], &tmp);
        FlushInstructionCache(GetCurrentProcess(), site, pc->steal_len);
        g_patched[i] = 1;
    }
    return 1;
}

/* ------------------------------------------------------------------ */
/* Export: start                                                       */
/* ------------------------------------------------------------------ */
extern "C" __declspec(dllexport) uint32_t __stdcall TracerStart(void* unused) {
    (void)unused;
    if (!g_cs_ready) {
        static LONG init = 0;
        if (InterlockedCompareExchange(&init, 1, 0) == 0) {
            InitializeCriticalSection(&g_cs);
            g_cs_ready = 1;
        } else {
            while (!g_cs_ready) Sleep(0);
        }
    }
    if (g_active || g_export_pending) { set_error("already running or exporting"); return 1; }
    if (!load_config()) { set_error("config load/parse failed"); return 2; }
    g_switch_applied=0; g_switch_already=0; g_switch_rejected=0; g_switch_restore=0;
    g_switch_module=0; g_switch_tid=0; g_switch_identity=0; g_switch_last_seen=0;
    InterlockedExchange64(&g_switch_input_qpc,0); g_switch_consumed_qpc=0;
    g_exp_active = 0; g_exp_module = 0; g_exp_vtable = 0;
    g_exp_orig_duration_bits = 0; g_exp_scaled_duration_bits = 0; g_cmd_seq_seen = 0;
    clear_hook_metadata();
    if (g_ctl_view) {
        for (uint32_t z = CTL_OFF_LIVE_STRUCT; z < CTL_OFF_EXP_ACTIVE + 4; z++)
            g_ctl_view[z] = 0;
        *(volatile uint32_t*)(g_ctl_view + CTL_OFF_EXP_ALLOWED) =
            g_experiment_allowed ? 1u : 0u;
    }
    if (g_events) { VirtualFree(g_events, 0, MEM_RELEASE); g_events = 0; }
    g_input_count = 0; g_input_dropped = 0; g_input_available = 0;
    g_count = 0; g_dropped = 0; g_attempted = 0; g_thread_count = 0; g_thread_overflow = 0;
    for (uint32_t i = 0; i < MAX_PROBES; i++) { g_probe_total[i] = 0; g_patched[i] = 0; }
    g_pre_capacity = 0; g_pre_count = 0; g_pre_head = 0; g_pre_dropped = 0;
    g_triggered = 0; g_trigger_seq = 0; g_trigger_probe = 0; g_trigger_qpc = 0;
    if (g_pre_events) { VirtualFree(g_pre_events, 0, MEM_RELEASE); g_pre_events = 0; }
    size_t bytes = (size_t)g_capacity * sizeof(TraceEvent);
    g_events = (TraceEvent*)VirtualAlloc(0, bytes, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!g_events) { set_error("event buffer allocation failed"); return 3; }
    if (g_has_trigger_probe && g_pre_trigger > 0) {
        uint32_t pre_cap = g_pre_trigger;
        if (pre_cap > g_capacity / 2) pre_cap = g_capacity / 2;
        if (pre_cap < 1) pre_cap = 1;
        g_pre_events = (TraceEvent*)VirtualAlloc(0, (size_t)pre_cap * sizeof(TraceEvent),
                                                 MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (!g_pre_events) { set_error("pre-trigger buffer allocation failed"); return 3; }
        g_pre_capacity = pre_cap;
    }
    if (!install_hooks()) { set_error("hook validation or installation failed"); return 4; }
    publish_hook_metadata();
    LARGE_INTEGER q, pf;
    QueryPerformanceCounter(&q); QueryPerformanceFrequency(&pf);
    g_start_qpc = (uint64_t)q.QuadPart; g_qpc_freq = (uint64_t)pf.QuadPart;
    now_filetime(&g_start_ft);
    if (!start_clock()) { restore_all(); stop_clock(); set_error("shared clock file start failed"); return 5; }
    InterlockedExchange((volatile LONG*)&g_active, 1);
    set_error("");
    set_status(STATUS_RUNNING);
    return 0;
}

/* ------------------------------------------------------------------ */
/* Export: stop, restore and write JSONL                               */
/* ------------------------------------------------------------------ */
static int write_output(void) {
    HANDLE h = CreateFileW(g_out_path, GENERIC_WRITE, 0, 0, g_embedded ? CREATE_NEW : CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE) return 0;
    static Line l;
    int ok = 1;
    /* header */
    ln_reset(&l);
    ln_str(&l, "{\"kind\":\"header\",\"schema\":\"unrealprobe-native-trace-v1\"");
    ln_key_u64(&l, "pid", (uint64_t)GetCurrentProcessId());
    ln_key_hex(&l, "module_base", (uint64_t)(uintptr_t)GetModuleHandleW(NULL));
    ln_key_str(&l, "exe_sha256", g_sha256);
    ln_key_str(&l, "profile", g_profile);
    ln_key_u64(&l, "qpc_freq", g_qpc_freq);
    ln_key_u64(&l, "start_qpc", g_start_qpc);
    ln_key_u64(&l, "start_utc_ft", g_start_ft);
    ln_key_u64(&l, "capacity", g_capacity);
    ln_key_u64(&l, "pre_trigger_capacity", g_pre_capacity);
    ln_key_u64(&l, "trigger_mode", g_has_trigger_probe ? 1 : 0);
    ln_key_u64(&l, "probe_count", g_probe_count);
    ln_key_u64(&l, "switch_speed", g_switch_speed);
    ln_char(&l, ','); ln_qstr(&l, "probes"); ln_str(&l, ":[");
    for (uint32_t i = 0; i < g_probe_count; i++) {
        if (i) ln_char(&l, ',');
        ln_char(&l, '{');
        ln_qstr(&l, "id"); ln_char(&l, ':'); ln_u64(&l, i);
        ln_key_str(&l, "name", g_probes[i].name);
        ln_key_hex(&l, "rva", g_probes[i].rva);
        ln_key_str(&l, "kind", g_probes[i].kind == KIND_CALL ? "call" :
                   (g_probes[i].kind == KIND_JMP ? "jmp" : "func"));
        ln_key_u64(&l, "steal_len", g_probes[i].steal_len);
        ln_key_u64(&l, "flags", g_probes[i].flags);
        ln_key_hex(&l, "snap_off", g_probes[i].snap_off);
        ln_key_u64(&l, "snap_len", g_probes[i].snap_len);
        ln_char(&l, '}');
    }
    ln_str(&l, "]}");
    ok = ok && write_line(h, &l);

    for (uint32_t i = 0; ok && i < g_count; i++) {
        TraceEvent* e = &g_events[i];
        ln_reset(&l);
        ln_str(&l, "{\"kind\":\"event\"");
        ln_key_u64(&l, "seq", e->seq);
        ln_key_u64(&l, "probe", e->probe_id);
        ln_key_str(&l, "name", g_probes[e->probe_id].name);
        ln_key_u64(&l, "qpc", e->qpc);
        ln_key_u64(&l, "tid", e->tid);
        ln_key_hex(&l, "rsp", e->rsp);
        ln_key_hex(&l, "stack_top", e->stack_top);
        ln_key_hex(&l, "rcx", e->rcx); ln_key_hex(&l, "rdx", e->rdx);
        ln_key_hex(&l, "r8", e->r8); ln_key_hex(&l, "r9", e->r9);
        ln_key_hex(&l, "rax", e->rax); ln_key_hex(&l, "rbx", e->rbx);
        ln_key_hex(&l, "rsi", e->rsi); ln_key_hex(&l, "rdi", e->rdi);
        ln_key_hex(&l, "rbp", e->rbp); ln_key_hex(&l, "r10", e->r10);
        ln_key_hex(&l, "r11", e->r11); ln_key_hex(&l, "r12", e->r12);
        ln_key_hex(&l, "r13", e->r13); ln_key_hex(&l, "r14", e->r14);
        ln_key_hex(&l, "r15", e->r15); ln_key_hex(&l, "rflags", e->rflags);
        for (int x = 0; x < 6; x++) {
            char key[12];
            key[0] = 'x'; key[1] = 'm'; key[2] = 'm'; key[3] = (char)('0' + x);
            key[4] = '_'; key[5] = 'b'; key[6] = 'i'; key[7] = 't'; key[8] = 's'; key[9] = 0;
            ln_char(&l, ','); ln_qstr(&l, key); ln_char(&l, ':');
            ln_char(&l, '"'); ln_hex(&l, e->xmm[x]); ln_char(&l, '"');
        }
        if (e->inv_id || e->struct_ptr) {
            ln_key_u64(&l, "invocation", e->inv_id);
            ln_key_hex(&l, "struct_ptr", e->struct_ptr);
        }
        if (e->snap_len) {
            ln_key_hex(&l, "snap_off", e->snap_off);
            ln_key_u64(&l, "snap_len", e->snap_len);
            ln_char(&l, ','); ln_qstr(&l, "snapshot"); ln_char(&l, ':');
            ln_char(&l, '"'); ln_hex_bytes(&l, e->snap, e->snap_len); ln_char(&l, '"');
        }
        if (e->speed_action) {
            ln_key_u64(&l,"switch_speed_action",e->speed_action);
            ln_key_hex(&l,"speed_before_duration_bits",e->speed_before_duration);
            ln_key_hex(&l,"speed_before_remaining_bits",e->speed_before_remaining);
            ln_key_hex(&l,"speed_after_duration_bits",e->speed_after_duration);
            ln_key_hex(&l,"speed_after_remaining_bits",e->speed_after_remaining);
        }
        if (e->candidate_len) {
            ln_key_hex(&l, "unverified_candidate_ptr", e->candidate_ptr);
            ln_str(&l, ",\"unverified_candidate_hex\":\"");
            ln_hex_bytes(&l, e->candidate, e->candidate_len); ln_char(&l, '"');
        }
        if (e->arg_count >= 3) {
            const char* names[3] = {"arg_rdx", "arg_r8", "arg_r9"};
            for (int a = 0; a < 3; a++) {
                ln_key_hex(&l, names[a], e->arg_ptr[a]);
                if (e->arg_len[a]) {
                    char key[24]; uint32_t k = 0;
                    const char* base = names[a];
                    while (base[k] && k < 20) { key[k] = base[k]; k++; }
                    key[k++] = '_'; key[k++] = 'h'; key[k++] = 'e'; key[k++] = 'x'; key[k] = 0;
                    ln_char(&l, ','); ln_qstr(&l, key); ln_char(&l, ':');
                    ln_char(&l, '"'); ln_hex_bytes(&l, &e->arg_data[a * 16], e->arg_len[a]); ln_char(&l, '"');
                }
            }
        }
        ln_char(&l, '}');
        ok = ok && write_line(h, &l);
    }
    for (uint32_t i = 0; ok && i < g_input_count; ++i) {
        InputEvent* e = &g_inputs[i];
        ln_reset(&l); ln_str(&l, "{\"kind\":\"input\"");
        ln_key_u64(&l, "qpc", e->qpc); ln_key_u64(&l, "pad", e->index);
        ln_key_u64(&l, "connected", e->connected); ln_key_u64(&l, "buttons", e->buttons);
        ln_char(&l, '}'); ok = ok && write_line(h, &l);
    }
    for (uint32_t i = 0; ok && i < g_probe_count; i++) {
        ln_reset(&l);
        ln_str(&l, "{\"kind\":\"summary\"");
        ln_key_u64(&l, "probe", i);
        ln_key_str(&l, "name", g_probes[i].name);
        ln_key_u64(&l, "total", g_probe_total[i]);
        ln_char(&l, ','); ln_qstr(&l, "threads"); ln_str(&l, ":[");
        int first = 1;
        for (uint32_t t = 0; t < g_thread_count; t++) {
            if (!g_threads[t].per_probe[i]) continue;
            if (!first) ln_char(&l, ',');
            first = 0;
            ln_char(&l, '{');
            ln_qstr(&l, "tid"); ln_char(&l, ':'); ln_u64(&l, g_threads[t].tid);
            ln_key_u64(&l, "count", g_threads[t].per_probe[i]);
            ln_char(&l, '}');
        }
        ln_str(&l, "]}");
        ok = ok && write_line(h, &l);
    }
    ln_reset(&l);
    ln_str(&l, "{\"kind\":\"footer\"");
    ln_key_u64(&l, "events_written", g_count);
    ln_key_u64(&l,"switch_speed_applied",g_switch_applied);
    ln_key_u64(&l,"switch_speed_already",g_switch_already);
    ln_key_u64(&l,"switch_speed_rejected",g_switch_rejected);
    ln_key_u64(&l,"switch_speed_restore",g_switch_restore);
    ln_key_u64(&l, "input_events", g_input_count);
    ln_key_u64(&l, "input_dropped", g_input_dropped);
    ln_key_u64(&l, "xinput_available", g_input_available);
    ln_key_u64(&l, "events_dropped_capacity", g_dropped);
    ln_key_u64(&l, "attempted", g_attempted);
    ln_key_u64(&l, "triggered", g_triggered);
    ln_key_u64(&l, "trigger_qpc", g_trigger_qpc);
    ln_key_u64(&l, "trigger_seq", g_trigger_seq);
    ln_key_u64(&l, "trigger_probe", g_trigger_probe);
    ln_key_u64(&l, "pre_trigger_capacity", g_pre_capacity);
    ln_key_u64(&l, "pre_trigger_events_kept", g_pre_count);
    ln_key_u64(&l, "pre_trigger_dropped", g_pre_dropped);
    ln_key_u64(&l, "thread_count", g_thread_count);
    ln_key_u64(&l, "thread_overflow", g_thread_overflow);
    ln_key_u64(&l, "end_qpc", g_end_qpc);
    ln_key_u64(&l, "end_utc_ft", g_end_ft);
    ln_str(&l, "}");
    ok = ok && write_line(h, &l);
    CloseHandle(h);
    return ok;
}

static uint32_t stop_recording(void) {
    if (!g_active) { set_error("not running"); return 1; }
    InterlockedExchange((volatile LONG*)&g_active, 0);
    if (g_experiment_allowed && g_exp_active && g_exp_module) {
        uint64_t base = (uint64_t)(uintptr_t)GetModuleHandleW(NULL);
        uint64_t module = 0;
        if (exp_validate_module(g_exp_module + EXP_STRUCT_TO_MODULE, g_exp_module,
                                g_exp_vtable, base, &module)) {
            uint32_t prog_bits = 0;
            if (!exp_read_u32(module + EXP_MODULE_PROGRESS, &prog_bits)) prog_bits = 0;
            float prog = *(float*)&prog_bits;
            if (!(prog >= 0.0f && prog <= 1.0f)) prog = 0.0f;
            float orig = 0.0f;
            memcpy(&orig, &g_exp_orig_duration_bits, 4);
            float rem = (1.0f - prog) * orig;
            uint32_t rem_bits = 0;
            memcpy(&rem_bits, &rem, 4);
            exp_write_u32(module + EXP_MODULE_DURATION, g_exp_orig_duration_bits);
            exp_write_u32(module + EXP_MODULE_REMAINING, rem_bits);
        }
        g_exp_active = 0;
        if (g_ctl_view) *(volatile uint32_t*)(g_ctl_view + CTL_OFF_EXP_ACTIVE) = 0;
    }
    EnterCriticalSection(&g_cs);
    switch_speed_restore();
    LeaveCriticalSection(&g_cs);
    restore_all();
    LARGE_INTEGER q;
    QueryPerformanceCounter(&q);
    g_end_qpc = (uint64_t)q.QuadPart;
    now_filetime(&g_end_ft);
    stop_clock();
    for (uint32_t i = 0; i < g_probe_count; ++i) {
        uint8_t* site = (uint8_t*)GetModuleHandleW(NULL) + g_probes[i].rva;
        for (uint32_t b = 0; b < g_probes[i].steal_len; ++b)
            if (site[b] != g_probes[i].expected[b]) { set_error("restore verification failed"); return 3; }
    }
    return 0;
}
static uint32_t finish_output(void) {
    if (!write_output()) { set_error("output write failed"); return 2; }
    if (g_pre_events) { VirtualFree(g_pre_events, 0, MEM_RELEASE); g_pre_events = 0; g_pre_capacity = 0; }
    set_error("");
    set_status(STATUS_STOPPED);
    return 0;
}

extern "C" __declspec(dllexport) uint32_t __stdcall TracerStopAndWrite(void*) {
    uint32_t result = stop_recording();
    return result ? result : finish_output();
}

extern "C" __declspec(dllexport) uint32_t __stdcall TracerGetState(void* unused) {
    (void)unused;
    if (!g_ctl_view) return (uint32_t)-1;
    return *(volatile uint32_t*)(g_ctl_view + CTL_OFF_STATUS);
}

// Embedded Lua entrypoints use a tiny file handshake, avoiding dependency on
// a particular UE4SS Lua C ABI beyond the standard lua_CFunction convention.
static int adjacent(wchar_t* path, const wchar_t* filename) {
    DWORD n = GetModuleFileNameW(g_self, path, 520);
    if (!n || n >= 520) return 0;
    while (n && path[n-1] != L'\\') --n;
    uint32_t i = 0;
    while (filename[i] && n + 1 < 512) path[n++] = filename[i++];
    path[n] = 0;
    return !filename[i];
}
static void embedded_status(const char* value) {
    HANDLE h = CreateFileW(g_status_path, GENERIC_WRITE, FILE_SHARE_READ, 0,
                           CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    if (h != INVALID_HANDLE_VALUE) {
        DWORD written; WriteFile(h, value, zlen(value), &written, 0); CloseHandle(h);
    }
}
static int embedded_fingerprint(void) {
    static const char expected[] = "752807180c4ed919667ff0ec163046410187e873888dd75248e78aaa72e363dc";
    wchar_t path[520];
    DWORD n = GetModuleFileNameW(0, path, 520);
    if (!n || n >= 520) return 0;
    HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, 0, 0);
    if (f == INVALID_HANDLE_VALUE) return 0;
    HCRYPTPROV prov = 0; HCRYPTHASH hash = 0;
    int ok = CryptAcquireContextW(&prov, 0, 0, PROV_RSA_AES, CRYPT_VERIFYCONTEXT)
        && CryptCreateHash(prov, CALG_SHA_256, 0, 0, &hash);
    while (ok) {
        DWORD got = 0;
        if (!ReadFile(f, g_hash_buffer, sizeof(g_hash_buffer), &got, 0)) { ok = 0; break; }
        if (!got) break;
        if (!CryptHashData(hash, g_hash_buffer, got, 0)) ok = 0;
    }
    BYTE digest[32]; DWORD len = 32;
    if (ok) ok = CryptGetHashParam(hash, HP_HASHVAL, digest, &len, 0) && len == 32;
    if (ok) for (uint32_t i = 0; i < 32; ++i)
        if (digest[i] != (hexval(expected[2*i])*16 + hexval(expected[2*i+1]))) ok = 0;
    if (hash) CryptDestroyHash(hash);
    if (prov) CryptReleaseContext(prov, 0);
    CloseHandle(f);
    return ok;
}
static DWORD WINAPI embedded_export(void*) {
    uint32_t result = finish_output();
    embedded_status(result ? "export_failed" : (g_switch_restore==2 ? "restart_required" : "exported"));
    InterlockedExchange(&g_export_pending, 0);
    return result;
}
extern "C" __declspec(dllexport) int UnrealProbeRecordingStart(void*) {
    if (!adjacent(g_request_path, L"unified.request.txt") ||
        !adjacent(g_status_path, L"unified.status.txt")) return 0;
    if (g_active || g_export_pending) { embedded_status("busy"); return 0; }
    if (g_switch_restore==2) { embedded_status("restart_required"); return 0; }
    if (!embedded_fingerprint()) { embedded_status("fingerprint_failed"); return 0; }
    // Pin the DLL; stale callbacks must never enter an unloaded DLL.
    HMODULE pinned;
    if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_PIN,
        (LPCWSTR)(uintptr_t)&UnrealProbeRecordingStart, &pinned)) {
        embedded_status("pin_failed"); return 0;
    }
    g_embedded = 1;
    uint32_t result = TracerStart(0);
    embedded_status(result ? "start_failed" : "recording");
    return 0;
}
extern "C" __declspec(dllexport) int UnrealProbeRecordingStop(void*) {
    if (!g_embedded || !g_active) return 0;
    uint32_t result = stop_recording();
    if (result) { embedded_status("restore_failed"); return 0; }
    InterlockedExchange(&g_export_pending, 1);
    embedded_status("exporting");
    HANDLE worker = CreateThread(0, 0, embedded_export, 0, 0, 0);
    if (worker) CloseHandle(worker);
    else { embedded_status("export_failed"); InterlockedExchange(&g_export_pending, 0); }
    return 0;
}

BOOL WINAPI DllMain(HINSTANCE hinst, DWORD reason, LPVOID reserved) {
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        g_self = hinst;
        DisableThreadLibraryCalls(hinst);
        open_control();
    } else if (reason == DLL_PROCESS_DETACH) {
        if (!reserved) stop_clock();
        if (g_ctl_view) { UnmapViewOfFile(g_ctl_view); g_ctl_view = 0; }
        if (g_ctl_handle) { CloseHandle(g_ctl_handle); g_ctl_handle = 0; }
    }
    return TRUE;
}

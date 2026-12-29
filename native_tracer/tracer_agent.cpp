// UnrealProbe standalone native execution tracer (x64, reversible inline hooks).
// Built as a small DLL, injected locally by tools/native_trace.py. No game data
// is modified. Hooks are installed only on explicit TracerStart and every
// patched byte is restored on TracerStopAndWrite before any disk output.
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdint.h>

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
#define STATUS_IDLE 0
#define STATUS_RUNNING 1
#define STATUS_STOPPED 2
#define STATUS_ERROR 3

#define KIND_FUNC 0
#define KIND_CALL 1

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
    uint8_t expected[16];
};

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
    uint32_t reserved;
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
static ThreadCounts g_threads[MAX_THREADS];
static uint32_t g_thread_count = 0;
static uint64_t g_thread_overflow = 0;
static uint8_t* g_tramp = 0;
static uint8_t g_orig[MAX_PROBES][16];
static uint32_t g_old_protect[MAX_PROBES];
static uint32_t g_patched[MAX_PROBES];
static uint64_t g_cont[MAX_PROBES];
static uint64_t g_entry_stub[MAX_PROBES];
static uint64_t g_start_qpc = 0, g_end_qpc = 0;
static uint64_t g_start_ft = 0, g_end_ft = 0;
static uint64_t g_qpc_freq = 0;
static wchar_t g_out_path[520];
static char g_sha256[80];
static wchar_t g_cfg_path[CTL_CONFIG_CHARS];
static char g_cfg_text[65536];
static HANDLE g_ctl_handle = 0;
static uint8_t* g_ctl_view = 0;
static int g_init_error = 0;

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
        return t;
    }
    g_thread_overflow++;
    return 0;
}

extern "C" void tracer_record(uint32_t id, void* frame_ptr) {
    if (!g_active || id >= g_probe_count || !g_events) return;
    LARGE_INTEGER qpc;
    QueryPerformanceCounter(&qpc);
    uint32_t tid = (uint32_t)GetCurrentThreadId();
    SavedFrame* f = (SavedFrame*)frame_ptr;
    uint64_t orig_rsp = (uint64_t)frame_ptr + 0xE8;
    /* orig_rsp is the live stack pointer immediately above the probe frame on
       the current thread, so the top slot is always mapped stack memory. */
    uint64_t stack_top = *(volatile uint64_t*)orig_rsp;
    EnterCriticalSection(&g_cs);
    g_attempted++;
    g_probe_total[id]++;
    ThreadCounts* t = thread_slot(tid);
    if (t) { t->total++; t->per_probe[id]++; }
    if (g_count < g_capacity) {
        TraceEvent* e = &g_events[g_count];
        e->qpc = (uint64_t)qpc.QuadPart;
        e->rsp = orig_rsp;
        e->stack_top = stack_top;
        e->rcx = f->rcx; e->rdx = f->rdx; e->r8 = f->r8; e->r9 = f->r9;
        e->rax = f->rax; e->rbx = f->rbx; e->rsi = f->rsi; e->rdi = f->rdi;
        e->rbp = f->rbp; e->r10 = f->r10; e->r11 = f->r11; e->r12 = f->r12;
        e->r13 = f->r13; e->r14 = f->r14; e->r15 = f->r15; e->rflags = f->rflags;
        for (int i = 0; i < 6; i++) e->xmm[i] = *(uint32_t*)((uint8_t*)frame_ptr + i * 16);
        e->probe_id = id;
        e->tid = tid;
        e->seq = g_count + 1;
        e->reserved = 0;
        g_count++;
    } else {
        g_dropped++;
    }
    LeaveCriticalSection(&g_cs);
}

/* ------------------------------------------------------------------ */
/* JSON line writer                                                    */
/* ------------------------------------------------------------------ */
struct Line {
    char buf[2048];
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
    g_cfg_path[0] = 0;
    if (!g_ctl_view) open_control();
    if (!g_ctl_view) return 0;
    if (*(uint32_t*)(g_ctl_view + CTL_OFF_MAGIC) != CTL_MAGIC ||
        *(uint32_t*)(g_ctl_view + CTL_OFF_VERSION) != CTL_VERSION) return 0;
    const wchar_t* src = (const wchar_t*)(g_ctl_view + CTL_OFF_CONFIG);
    uint32_t i = 0;
    while (i + 1 < CTL_CONFIG_CHARS && src[i]) { g_cfg_path[i] = src[i]; i++; }
    g_cfg_path[i] = 0;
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
        } else if (zstartswith(line, "capacity=")) {
            uint32_t cap = 0;
            if (parse_dec_u32(line + 9, &cap)) {
                if (cap < MIN_EVENTS) cap = MIN_EVENTS;
                if (cap > MAX_EVENTS) cap = MAX_EVENTS;
                g_capacity = cap;
            }
        } else if (zstartswith(line, "probe=")) {
            if (g_probe_count >= MAX_PROBES) return 0;
            ProbeCfg* pc = &g_probes[g_probe_count];
            for (uint32_t z = 0; z < sizeof(ProbeCfg); z++) ((uint8_t*)pc)[z] = 0;
            char* s = line + 6;
            char* f[6]; int nf = 0;
            f[nf++] = s;
            while (*s && nf < 6) { if (*s == '|') { *s = 0; f[nf++] = s + 1; } s++; }
            if (nf != 6) return 0;
            zcopy(pc->name, f[0], sizeof(pc->name));
            if (zcmp(f[1], "func") == 0) pc->kind = KIND_FUNC;
            else if (zcmp(f[1], "call") == 0) pc->kind = KIND_CALL;
            else return 0;
            if (!parse_hex_u32(f[2], &pc->rva)) return 0;
            if (!parse_dec_u32(f[3], &pc->steal_len)) return 0;
            if (!parse_hex_u32(f[4], &pc->target_rva)) return 0;
            if (pc->steal_len < 5 || pc->steal_len > 16) return 0;
            if (pc->kind == KIND_CALL && pc->steal_len != 5) return 0;
            const char* hex = f[5];
            uint32_t hn = zlen(hex);
            if (hn != pc->steal_len * 2) return 0;
            for (uint32_t b = 0; b < pc->steal_len; b++) {
                int hi = hexval(hex[b*2]), lo = hexval(hex[b*2+1]);
                if (hi < 0 || lo < 0) return 0;
                pc->expected[b] = (uint8_t)((hi << 4) | lo);
            }
            pc->expected_len = pc->steal_len;
            g_probe_count++;
        }
    }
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
        if (pc->kind == KIND_CALL) {
            int32_t rel = 0;
            for (int b = 0; b < 4; b++) rel |= ((int32_t)site[1+b]) << (8*b);
            uint64_t target = (uint64_t)(site + 5) + (int64_t)rel;
            if (target != (uint64_t)(base + pc->target_rva)) return 0;
        }
    }
    size_t tramp_size = 256 + (size_t)g_probe_count * 192;
    g_tramp = alloc_near(base, tramp_size);
    if (!g_tramp) return 0;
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
        } else {
            /* push qword [rip+6] -> ret_va; jmp qword [rip+8] -> target */
            cont[0] = 0xFF; cont[1] = 0x35; *(uint32_t*)(cont + 2) = 6;
            cont[6] = 0xFF; cont[7] = 0x25; *(uint32_t*)(cont + 8) = 8;
            *(uint64_t*)(cont + 12) = site_va + 5;
            *(uint64_t*)(cont + 20) = (uint64_t)(base + pc->target_rva);
            cur = cont + 28;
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
    if (g_active) { set_error("already running"); return 1; }
    if (!load_config()) { set_error("config load/parse failed"); return 2; }
    if (g_events) { VirtualFree(g_events, 0, MEM_RELEASE); g_events = 0; }
    g_count = 0; g_dropped = 0; g_attempted = 0; g_thread_count = 0; g_thread_overflow = 0;
    for (uint32_t i = 0; i < MAX_PROBES; i++) { g_probe_total[i] = 0; g_patched[i] = 0; }
    size_t bytes = (size_t)g_capacity * sizeof(TraceEvent);
    g_events = (TraceEvent*)VirtualAlloc(0, bytes, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!g_events) { set_error("event buffer allocation failed"); return 3; }
    if (!install_hooks()) { set_error("hook validation or installation failed"); return 4; }
    LARGE_INTEGER q, pf;
    QueryPerformanceCounter(&q); QueryPerformanceFrequency(&pf);
    g_start_qpc = (uint64_t)q.QuadPart; g_qpc_freq = (uint64_t)pf.QuadPart;
    now_filetime(&g_start_ft);
    InterlockedExchange((volatile LONG*)&g_active, 1);
    set_error("");
    set_status(STATUS_RUNNING);
    return 0;
}

/* ------------------------------------------------------------------ */
/* Export: stop, restore and write JSONL                               */
/* ------------------------------------------------------------------ */
static int write_output(void) {
    HANDLE h = CreateFileW(g_out_path, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE) return 0;
    Line l;
    int ok = 1;
    /* header */
    ln_reset(&l);
    ln_str(&l, "{\"kind\":\"header\",\"schema\":\"unrealprobe-native-trace-v1\"");
    ln_key_u64(&l, "pid", (uint64_t)GetCurrentProcessId());
    ln_key_hex(&l, "module_base", (uint64_t)(uintptr_t)GetModuleHandleW(NULL));
    ln_key_str(&l, "exe_sha256", g_sha256);
    ln_key_u64(&l, "qpc_freq", g_qpc_freq);
    ln_key_u64(&l, "start_qpc", g_start_qpc);
    ln_key_u64(&l, "start_utc_ft", g_start_ft);
    ln_key_u64(&l, "capacity", g_capacity);
    ln_key_u64(&l, "probe_count", g_probe_count);
    ln_char(&l, ','); ln_qstr(&l, "probes"); ln_str(&l, ":[");
    for (uint32_t i = 0; i < g_probe_count; i++) {
        if (i) ln_char(&l, ',');
        ln_char(&l, '{');
        ln_qstr(&l, "id"); ln_char(&l, ':'); ln_u64(&l, i);
        ln_key_str(&l, "name", g_probes[i].name);
        ln_key_hex(&l, "rva", g_probes[i].rva);
        ln_key_str(&l, "kind", g_probes[i].kind == KIND_CALL ? "call" : "func");
        ln_key_u64(&l, "steal_len", g_probes[i].steal_len);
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
        ln_char(&l, '}');
        ok = ok && write_line(h, &l);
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
    ln_key_u64(&l, "events_dropped_capacity", g_dropped);
    ln_key_u64(&l, "attempted", g_attempted);
    ln_key_u64(&l, "thread_count", g_thread_count);
    ln_key_u64(&l, "thread_overflow", g_thread_overflow);
    ln_key_u64(&l, "end_qpc", g_end_qpc);
    ln_key_u64(&l, "end_utc_ft", g_end_ft);
    ln_str(&l, "}");
    ok = ok && write_line(h, &l);
    CloseHandle(h);
    return ok;
}

extern "C" __declspec(dllexport) uint32_t __stdcall TracerStopAndWrite(void* unused) {
    (void)unused;
    if (!g_active) { set_error("not running"); return 1; }
    InterlockedExchange((volatile LONG*)&g_active, 0);
    restore_all();
    LARGE_INTEGER q;
    QueryPerformanceCounter(&q);
    g_end_qpc = (uint64_t)q.QuadPart;
    now_filetime(&g_end_ft);
    if (!write_output()) { set_error("output write failed"); return 2; }
    set_error("");
    set_status(STATUS_STOPPED);
    return 0;
}

extern "C" __declspec(dllexport) uint32_t __stdcall TracerGetState(void* unused) {
    (void)unused;
    if (!g_ctl_view) return (uint32_t)-1;
    return *(volatile uint32_t*)(g_ctl_view + CTL_OFF_STATUS);
}

BOOL WINAPI DllMain(HINSTANCE hinst, DWORD reason, LPVOID reserved) {
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hinst);
        open_control();
    } else if (reason == DLL_PROCESS_DETACH) {
        if (g_ctl_view) { UnmapViewOfFile(g_ctl_view); g_ctl_view = 0; }
        if (g_ctl_handle) { CloseHandle(g_ctl_handle); g_ctl_handle = 0; }
    }
    return TRUE;
}

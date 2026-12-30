// Standalone in-process FF7 Rebirth camera timing mod.
// Native adapter derived from the verified UnrealProbe 6651c63 implementation.
// Only the three initialization sites are installed. No recording or external controller.
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdint.h>
#include <wincrypt.h>
#include <xinput.h>
#include "switch_context.h"

#define MAX_PROBES 3
#define KIND_FUNC 0
#define KIND_CALL 1
#define KIND_JMP 2
extern "C" int _fltused = 1;
extern "C" {
void tracer_common_entry(void);
uint64_t g_tracer_continuations[MAX_PROBES];
}
struct ProbeCfg {
    uint32_t rva, kind, steal_len, target_rva;
    uint8_t expected[16];
};
static ProbeCfg g_probes[MAX_PROBES] = {
    {camera_switch::entry_rva,KIND_FUNC,7,0,{0x48,0x8b,0xc4,0x48,0x89,0x58,0x08}},
    {camera_switch::pre_init_rva,KIND_CALL,5,0xD4AD88,{0xe8,0x41,0x5e,0x9c,0xff}},
    {camera_switch::post_init_rva,KIND_JMP,5,0x1384AE2,{0xe9,0x96,0xfb,0xff,0xff}}
};
static constexpr uint32_t g_probe_count=MAX_PROBES;
static uint8_t* g_tramp;
static size_t g_tramp_size;
static uint8_t g_orig[MAX_PROBES][16];
static uint32_t g_old_protect[MAX_PROBES],g_patched[MAX_PROBES];
static uint64_t g_cont[MAX_PROBES],g_entry_stub[MAX_PROBES];
static HMODULE g_self;
static uint8_t g_hash_buffer[65536];
static wchar_t g_status_path[520];
static CRITICAL_SECTION g_cs;
static volatile LONG g_active, g_started;
static volatile LONG64 g_switch_input_qpc;
static uint64_t g_switch_consumed_qpc,g_qpc_freq;
static uint32_t g_switch_speed;
struct ThreadSlot { DWORD tid; fast_switch::Context context; };
static fast_switch::Owners g_owners;
static ThreadSlot g_threads[128];
typedef DWORD (WINAPI *GetPad)(DWORD, XINPUT_STATE*);
static GetPad g_get_pad;
static uint32_t zlen(const char* s) { uint32_t n = 0; while (s && s[n]) n++; return n; }
static int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}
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
static int exp_write_u32(uint64_t addr, uint32_t value) {
    if (!range_writable(addr, 4)) return 0;
    *(volatile uint32_t*)(uintptr_t)addr = value;
    return 1;
}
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
        speed_bits(live.progress)!=speed_bits(before.progress) ||
        speed_bits(live.progress_copy)!=speed_bits(before.progress_copy) ||
        speed_bits(live.normalized)!=speed_bits(before.normalized)) return false;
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
        if (!range_readable((uint64_t)(uintptr_t)site,pc->steal_len)) return 0;
        for (uint32_t b = 0; b < pc->steal_len; b++) {
            if (site[b] != pc->expected[b]) return 0;
        }
        if (pc->kind == KIND_CALL || pc->kind == KIND_JMP) {
            int32_t rel = 0;
            memcpy(&rel,site+1,4);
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
        // Recheck immediately before modifying each site, in case another mod
        // installed an overlapping hook since the initial all-sites check.
        for (uint32_t b=0;b<pc->steal_len;b++) {
            if (site[b]!=pc->expected[b]) { restore_all(); return 0; }
        }
        g_old_protect[i] = mbi.Protect;
        int64_t rel = (int64_t)g_entry_stub[i] - (int64_t)((uintptr_t)site + 5);
        if (rel < -0x7fffffffLL || rel > 0x7fffffffLL) { restore_all(); return 0; }
        DWORD oldp = 0;
        if (!VirtualProtect(site, pc->steal_len, PAGE_EXECUTE_READWRITE, &oldp)) { restore_all(); return 0; }
        for (uint32_t b = 0; b < pc->steal_len; b++) g_orig[i][b] = site[b];
        site[0] = 0xE9;
        *(int32_t*)(site + 1) = (int32_t)rel;
        DWORD tmp = 0;
        g_patched[i] = 1;
        if (!VirtualProtect(site, pc->steal_len, g_old_protect[i], &tmp) ||
            !FlushInstructionCache(GetCurrentProcess(), site, pc->steal_len)) {
            restore_all(); return 0;
        }
    }
    return 1;
}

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

// The same rising-edge observation as the recorded trial; no input buffers.
static DWORD WINAPI poll_input(void*) {
    HMODULE winmm=LoadLibraryExW(L"winmm.dll",0,LOAD_LIBRARY_SEARCH_SYSTEM32);
    typedef UINT (WINAPI *Period)(UINT);
    Period begin=winmm?(Period)(void*)GetProcAddress(winmm,"timeBeginPeriod"):0;
    if (begin) begin(1);
    uint32_t prior[4]={0xffffffffu,0xffffffffu,0xffffffffu,0xffffffffu};
    for (;;) {
        for (DWORD i=0;i<4;++i) {
            XINPUT_STATE pad;
            uint32_t connected=g_get_pad(i,&pad)==ERROR_SUCCESS;
            uint32_t buttons=connected?pad.Gamepad.wButtons:0;
            uint32_t old=prior[i];
            prior[i]=buttons|(connected<<16);
            if (connected && old!=0xffffffffu && (old&0x10000u) && (buttons&~old&0xCu)) {
                LARGE_INTEGER q; QueryPerformanceCounter(&q);
                InterlockedExchange64(&g_switch_input_qpc,q.QuadPart);
            }
        }
        Sleep(8);
    }
}
static ThreadSlot* thread_slot() {
    DWORD tid=GetCurrentThreadId();
    for (auto& slot:g_threads) {
        if (slot.tid==tid) return &slot;
        if (!slot.tid) { slot.tid=tid; return &slot; }
    }
    return nullptr;
}
struct SavedFrame {
    uint64_t xmm[6][2];
    uint64_t r15,r14,r13,r12,r11,r10,r9,r8;
    uint64_t rbp,rdi,rsi,rdx,rcx,rbx,rax,rflags,probe_id;
};
static_assert(sizeof(SavedFrame)==0xe8,"assembly frame layout");
static void observe(uint32_t id, SavedFrame* f, ThreadSlot& slot) {
    using namespace camera_switch;
    auto& c=slot.context;
    if (id==0) {
        uint64_t base=(uint64_t)(uintptr_t)GetModuleHandleW(NULL);
        uint64_t ret=*(uint64_t*)((uint8_t*)f+sizeof(SavedFrame));
        uint64_t candidate=entry_module(ret,base,f->rcx,f->r14,f->rbx), token=0;
        if (!candidate || !switch_identity(candidate,&token)) candidate=0;
        c.entry(candidate,token);
        return;
    }
    if (id==1) {
        uint8_t flag=1;
        if (c.module && f->rcx==c.module+state_offset)
            switch_read(f->rcx+0x90,&flag,1);
        c.pre(f->rcx,f->rbx,flag);
        return;
    }
    if (!c.paired) return;
    uint8_t flag=0; uint64_t token=0;
    if (f->rbx!=c.module+state_offset || !switch_identity(c.module,&token) ||
        !switch_read(f->rbx+0x90,&flag,1)) { c.paired=false; return; }
    if (!c.post(f->rbx,token,flag) || !g_owners.accepts(slot.tid)) return;
    Timing before,after;
    if (!switch_timing(c.module,before)) return;
    LARGE_INTEGER now; QueryPerformanceCounter(&now);
    uint64_t edge=(uint64_t)InterlockedCompareExchange64(&g_switch_input_qpc,0,0);
    bool fresh=fast_switch::fresh_edge(edge,g_switch_consumed_qpc,now.QuadPart,g_qpc_freq);
    auto* owner=g_owners.find(c);
    if (owner && before.duration==original_duration) { *owner={}; owner=nullptr; }
    if (fresh) {
        // A newly created module is eligible only at a verified fresh native init.
        // Never follow or write a former module pointer.
        g_switch_consumed_qpc=edge;
        auto* available=g_owners.available(c);
        if (available && plan(before,g_switch_speed,after) && switch_write_pair(c.module,before,after)) {
            available->remember(c);
            g_owners.thread=slot.tid;
        }
    } else if (owner && restore(before,g_switch_speed,after)) {
        if (switch_write_pair(c.module,before,after)) *owner={};
    }
}
extern "C" void tracer_record(uint32_t id,void* raw) {
    if (!InterlockedCompareExchange(&g_active,0,0) || id>=MAX_PROBES) return;
    EnterCriticalSection(&g_cs);
    if (auto* slot=thread_slot()) observe(id,(SavedFrame*)raw,*slot);
    LeaveCriticalSection(&g_cs);
}

static void start(unsigned speed) {
    if (!adjacent(g_status_path,L"startup.status.txt")) return;
    if (InterlockedCompareExchange(&g_started,1,0)) { embedded_status("already_started_restart_required"); return; }
    if (speed==1) { embedded_status("disabled_1x"); return; }
    if (speed<2 || speed>camera_switch::max_multiplier) { embedded_status("invalid_speed"); return; }
    // The old recorder cannot coexist, even if no F8 has been pressed.
    if (GetModuleHandleW(L"UnrealProbeNativeTracer.dll")) { embedded_status("UnrealProbe_conflict"); return; }
    if (!embedded_fingerprint()) { embedded_status("fingerprint_failed"); return; }
    auto* base=(uint8_t*)GetModuleHandleW(NULL);
    auto* dos=(IMAGE_DOS_HEADER*)base;
    auto* nt=(IMAGE_NT_HEADERS*)(base+dos->e_lfanew);
    if (dos->e_magic!=IMAGE_DOS_SIGNATURE || nt->Signature!=IMAGE_NT_SIGNATURE ||
        nt->FileHeader.Machine!=IMAGE_FILE_MACHINE_AMD64 ||
        nt->FileHeader.TimeDateStamp!=0x6a16ced2 || nt->OptionalHeader.SizeOfImage!=0x99d9000) {
        embedded_status("image_identity_failed"); return;
    }
    HMODULE xi=LoadLibraryExW(L"xinput1_4.dll",0,LOAD_LIBRARY_SEARCH_SYSTEM32);
    g_get_pad=xi?(GetPad)(void*)GetProcAddress(xi,"XInputGetState"):0;
    if (!g_get_pad) { embedded_status("XInput_unavailable"); return; }
    LARGE_INTEGER freq;
    if (!QueryPerformanceFrequency(&freq) || freq.QuadPart<=0) { embedded_status("clock_unavailable"); return; }
    g_qpc_freq=freq.QuadPart; g_switch_speed=speed;
    // Process-lifetime installation: no asynchronous unhook or stale heap restore.
    HMODULE pinned;
    if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS|GET_MODULE_HANDLE_EX_FLAG_PIN,
                           (LPCWSTR)(uintptr_t)&start,&pinned)) { embedded_status("pin_failed"); return; }
    InitializeCriticalSection(&g_cs);
    if (!install_hooks()) { embedded_status("signature_or_hook_failed"); return; }
    HANDLE thread=CreateThread(0,0,poll_input,0,0,0);
    if (!thread) { restore_all(); embedded_status("input_thread_failed"); return; }
    CloseHandle(thread);
    InterlockedExchange(&g_active,1);
    embedded_status("active");
}
#define START_EXPORT(N) extern "C" __declspec(dllexport) int FastCombatSwitchingStart##N(void*) { start(N); return 0; }
START_EXPORT(1) START_EXPORT(2) START_EXPORT(3) START_EXPORT(4)
START_EXPORT(5) START_EXPORT(6) START_EXPORT(7) START_EXPORT(8)
BOOL WINAPI DllMain(HINSTANCE hinst,DWORD reason,LPVOID) {
    if (reason==DLL_PROCESS_ATTACH) { g_self=hinst; DisableThreadLibraryCalls(hinst); }
    return TRUE;
}

// RebirthStartupProbe shared clock writer.
// Exported as a standard lua_CFunction (no Lua API dependency): called from Lua as
//   local tick = package.loadlib(".../StartupClock.dll", "StartupClockTick")
//   tick()
// It writes a 64-byte QPC + UTC seqlock file next to the DLL (clock_shared.bin),
// using the same layout as the UnrealProbe native tracer clock file, so probe events
// and external ETW/launcher events share one machine-wide QPC timebase.
#include <windows.h>

#pragma pack(push, 8)
struct StartupClockFile {
    volatile unsigned long long seq;
    unsigned long long qpc;
    unsigned long long utc_ft;
    unsigned long long qpc_freq;
    unsigned int magic;
    unsigned int version;
    unsigned long long pid;
    unsigned char padding[16];
};
#pragma pack(pop)

static_assert(sizeof(StartupClockFile) == 64, "clock file must be 64 bytes");

static const unsigned int kMagic = 0x434C4B31u; // "CLK1"

static bool clock_path(wchar_t* out, DWORD chars) {
    HMODULE self = nullptr;
    if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                                GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                            (LPCWSTR)&clock_path, &self)) {
        return false;
    }
    DWORD n = GetModuleFileNameW(self, out, chars);
    if (n == 0 || n >= chars) return false;
    // replace file name with clock_shared.bin
    DWORD slash = n;
    while (slash > 0 && out[slash - 1] != L'\\' && out[slash - 1] != L'/') --slash;
    const wchar_t* name = L"clock_shared.bin";
    DWORD need = slash + (DWORD)wcslen(name) + 1;
    if (need > chars) return false;
    for (DWORD i = 0; name[i]; ++i) out[slash + i] = name[i];
    out[slash + wcslen(name)] = 0;
    return true;
}

static bool write_clock_file() {
    wchar_t path[1024];
    if (!clock_path(path, 1024)) return false;
    LARGE_INTEGER qpc, freq, ft;
    FILETIME utc;
    QueryPerformanceCounter(&qpc);
    QueryPerformanceFrequency(&freq);
    GetSystemTimePreciseAsFileTime(&utc);
    ft.LowPart = utc.dwLowDateTime;
    ft.HighPart = utc.dwHighDateTime;

    StartupClockFile f{};
    f.seq = 2;
    f.qpc = (unsigned long long)qpc.QuadPart;
    f.utc_ft = (unsigned long long)ft.QuadPart;
    f.qpc_freq = (unsigned long long)freq.QuadPart;
    f.magic = kMagic;
    f.version = 1;
    f.pid = (unsigned long long)GetCurrentProcessId();

    HANDLE h = CreateFileW(path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD written = 0;
    BOOL ok = WriteFile(h, &f, sizeof(f), &written, nullptr);
    CloseHandle(h);
    return ok && written == sizeof(f);
}

extern "C" __declspec(dllexport) int StartupClockTick(void*) {
    write_clock_file();
    return 0; // lua_CFunction: no return values
}

BOOL WINAPI DllMain(HINSTANCE, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) write_clock_file();
    return TRUE;
}

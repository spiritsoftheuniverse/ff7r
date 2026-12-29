// Local mock target used by tests/test_native_tracer_integration.py.
// No CRT: a tiny entry point exercises a probe function and a call site.
#include <windows.h>
#include <stdint.h>

volatile uint64_t g_sink = 0;

extern "C" __declspec(dllexport) __declspec(noinline)
uint64_t probe_target(uint64_t a, uint64_t b, uint64_t c, uint64_t d) {
    uint64_t v = a * 3 + b * 5 + c * 7 + d * 11;
    g_sink = v;
    return v ^ 0x55AA;
}

extern "C" __declspec(dllexport) __declspec(noinline)
uint64_t run_loop(uint64_t iterations) {
    uint64_t acc = 0;
    for (uint64_t i = 0; i < iterations; i++) {
        acc += probe_target(i, i + 1, i + 2, i + 3);
    }
    g_sink = acc;
    return acc;
}

extern "C" void entryPoint(void) {
    /* Run long enough for the controller to attach and capture events. */
    ULONGLONG start = GetTickCount64();
    uint64_t iter = 0;
    while (GetTickCount64() - start < 4000) {
        run_loop(64);
        iter++;
    }
    ExitProcess((UINT)(iter & 1));
}

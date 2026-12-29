// Local mock target used by tests/test_native_tracer_integration.py.
// No CRT: a tiny entry point exercises function probes, a callsite hook,
// pre/post call snapshots, valid/invalid memory snapshots and checksum exit.
#include <windows.h>
#include <stdint.h>

volatile uint64_t g_sink = 0;

struct MockState {
    uint64_t a;
    uint64_t b;
};

extern "C" __declspec(dllexport) __declspec(noinline)
uint64_t probe_target(uint64_t a, uint64_t b, uint64_t c, uint64_t d) {
    uint64_t v = a * 3 + b * 5 + c * 7 + d * 11;
    g_sink = v;
    return v ^ 0x55AA;
}

extern "C" __declspec(dllexport) __declspec(noinline)
void init_state(MockState* s) {
    s->a = 0x1122334455667788ULL;
    s->b = 0x99AABBCCDDEEFF00ULL;
}

extern "C" __declspec(dllexport) __declspec(noinline)
uint64_t state_probe(MockState* s, uint64_t x) {
    uint64_t v = s->a ^ s->b ^ x;
    g_sink = v;
    return v;
}

extern "C" __declspec(dllexport) __declspec(noinline)
uint64_t run_loop(uint64_t iterations) {
    MockState s;
    s.a = 0;
    s.b = 0;
    init_state(&s);
    uint64_t acc = state_probe(&s, iterations);
    for (uint64_t i = 0; i < iterations; i++) {
        acc += probe_target(i, i + 1, i + 2, i + 3);
        acc ^= state_probe(&s, i);
    }
    g_sink = acc;
    return acc;
}

extern "C" __declspec(dllexport) void entryPoint(void) {
    ULONGLONG start = GetTickCount64();
    uint64_t ok = 1;
    uint64_t iter = 0;
    while (GetTickCount64() - start < 1500) {
        uint64_t r = run_loop(64);
        /* Reference computation for the first state_probe and first loop item. */
        uint64_t s = 0x1122334455667788ULL ^ 0x99AABBCCDDEEFF00ULL;
        uint64_t expected = s ^ 64ULL;
        for (uint64_t i = 0; i < 64; i++) {
            uint64_t pv = (i * 3 + (i + 1) * 5 + (i + 2) * 7 + (i + 3) * 11) ^ 0x55AA;
            expected += pv;
            expected ^= (s ^ i);
        }
        if (r != expected) ok = 0;
        iter++;
    }
    ExitProcess(ok ? 0 : 2);
}

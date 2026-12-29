#pragma once
#include <stdint.h>

// Fingerprinted Rebirth build, independently observed in unified capture.
namespace camera_switch {
constexpr uint32_t entry_rva = 0x1384A40;
constexpr uint32_t pre_init_rva = 0x1384F42;
constexpr uint32_t post_init_rva = 0x1384F47;
constexpr uint32_t caller_rva = 0xD51048;
constexpr uint32_t consecutive_caller_rva = 0xD49ED3;
constexpr uint32_t vtable_rva = 0x5B4B690;
constexpr uint32_t state_offset = 0x218;
constexpr float original_duration = 0.75f;
constexpr uint32_t max_multiplier = 8;

// Each observed caller has its own register contract; never accept arbitrary callers.
inline uint64_t entry_module(uint64_t ret, uint64_t base, uint64_t state,
                             uint64_t r14, uint64_t rbx) {
    if (state <= state_offset || ret < base) return 0;
    uint64_t candidate = state - state_offset;
    uint64_t rva = ret - base;
    if (rva == caller_rva && r14 == candidate) return candidate;
    if (rva == consecutive_caller_rva && rbx == candidate) return candidate;
    return 0;
}

inline float absf(float n) { return n < 0.0f ? -n : n; }
inline bool within_tolerance(float a, float b, float epsilon) { return absf(a-b) <= epsilon; }
struct Timing { float duration, progress, progress_copy, remaining, normalized; };
inline bool coherent(const Timing& t) {
    return t.duration > 0.0f && t.duration <= original_duration &&
           t.progress >= 0.0f && t.progress <= 1.0f &&
           t.remaining >= 0.0f && t.remaining <= t.duration + 0.0001f &&
           within_tolerance(t.progress, t.progress_copy, 0.0001f) &&
           within_tolerance(t.remaining, (1.0f-t.progress)*t.duration, 0.0002f) &&
           within_tolerance(t.normalized, 1.0f-t.progress, 0.0002f);
}
// Only fresh init, never repeatedly divide a value already scaled.
inline bool plan(const Timing& t, uint32_t speed, Timing& out) {
    if (speed < 2 || speed > max_multiplier || !coherent(t) ||
        t.duration != original_duration || t.progress > 0.10f) return false;
    out=t;
    out.duration=original_duration / float(speed);
    out.remaining=t.remaining / float(speed);
    return true;
}
inline bool restore(const Timing& t, uint32_t speed, Timing& out) {
    if (speed < 2 || speed > max_multiplier || !coherent(t) ||
        t.duration != original_duration / float(speed)) return false;
    out=t;
    out.duration=original_duration;
    out.remaining=(1.0f-t.progress)*original_duration;
    return true;
}
}

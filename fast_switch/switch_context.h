#pragma once
#include "../native_tracer/camera_switch_speed.h"

namespace fast_switch {
// Per-thread pairing. Entry always invalidates an abandoned pre-init.
struct Context {
    uint64_t module, identity;
    bool paired;
    void entry(uint64_t candidate, uint64_t token) {
        module=candidate; identity=token; paired=false;
    }
    void pre(uint64_t rcx, uint64_t rbx, uint8_t flag) {
        paired=module && rcx==module+camera_switch::state_offset && rbx==rcx && flag==0;
    }
    bool post(uint64_t rbx, uint64_t token, uint8_t flag) {
        bool valid=paired && module && rbx==module+camera_switch::state_offset &&
                   token==identity && flag==1;
        paired=false;
        return valid;
    }
};
inline bool fresh_edge(uint64_t edge, uint64_t consumed, uint64_t now, uint64_t frequency) {
    return edge>consumed && edge<=now && now-edge<=frequency/4;
}
struct Owner {
    uint64_t module, identity;
    bool matches(const Context& c) const { return module==c.module && identity==c.identity; }
    void remember(const Context& c) { module=c.module; identity=c.identity; }
};
// Keep ownership of old modules without dereferencing them. A new identity at
// the same address supersedes the prior token only at a verified live callback.
struct Owners {
    uint32_t thread;
    Owner slots[32];
    bool accepts(uint32_t tid) const { return tid && (!thread || tid==thread); }
    Owner* find(const Context& c) {
        for (auto& slot:slots) if (slot.matches(c)) return &slot;
        return nullptr;
    }
    Owner* available(const Context& c) {
        if (auto* owned=find(c)) return owned;
        for (auto& slot:slots) if (slot.module==c.module) return &slot;
        for (auto& slot:slots) if (!slot.module) return &slot;
        return nullptr;
    }
};
}

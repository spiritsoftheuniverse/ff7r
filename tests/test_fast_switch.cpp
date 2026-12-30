#include "../fast_switch/switch_context.h"
#include <cassert>
using namespace camera_switch;
using namespace fast_switch;
int main() {
    constexpr uint64_t base=0x140000000, mod=0x7fff00000000, other=mod+0x1000;
    Context c{}; Owner owner{};
    for (unsigned i=0;i<49;i++) {
        auto path=i%2?consecutive_caller_rva:caller_rva;
        auto candidate=entry_module(base+path,base,mod+state_offset,i%2?other:mod,i%2?mod:other);
        assert(candidate==mod);
        c.entry(candidate,17);
        c.pre(mod+state_offset,mod+state_offset,0);
        assert(c.post(mod+state_offset,17,1));
        assert(!c.post(mod+state_offset,17,1));
        Timing before{.75f,.02f,.02f,.75f*.98f,.98f},after{};
        assert(plan(before,4,after) && after.duration==.1875f);
        assert(!plan(after,4,before));
        owner.remember(c); assert(owner.matches(c));
    }
    c.entry(mod,17); c.pre(mod+state_offset,mod+state_offset,0);
    assert(!c.post(mod+state_offset,18,1)); // changed identity
    c.entry(mod,17); c.pre(mod+state_offset,other+state_offset,0);
    assert(!c.post(mod+state_offset,17,1));
    c.entry(mod,17); c.pre(mod+state_offset,mod+state_offset,1);
    assert(!c.post(mod+state_offset,17,1));
    c.entry(mod,17); c.pre(mod+state_offset,mod+state_offset,0);
    c.entry(other,23); // new entry invalidates prior pairing
    assert(!c.post(other+state_offset,23,1));
    assert(!owner.matches(c));
    c.pre(other+state_offset,other+state_offset,0);
    assert(c.post(other+state_offset,23,1));
    owner.remember(c); assert(owner.matches(c));
    Owners owners{};
    assert(owners.accepts(100));
    owners.thread=100;
    assert(owners.accepts(100) && !owners.accepts(101));
    assert(owners.available(c)); owners.available(c)->remember(c);
    Context new_c{}; new_c.entry(mod,33);
    owners.available(new_c)->remember(new_c);
    assert(owners.find(c) && owners.find(new_c));
    Context reuse{}; reuse.entry(mod,34);
    assert(!owners.find(reuse)); owners.available(reuse)->remember(reuse);
    assert(!owners.find(new_c) && owners.find(reuse));
    assert(fresh_edge(1000,999,1250,1000));
    assert(!fresh_edge(1000,1000,1250,1000));
    assert(!fresh_edge(1000,999,1251,1000));
    assert(!fresh_edge(1000,999,999,1000));
    for (unsigned speed=2;speed<=8;speed++) {
        Timing before{.75f,0,0,.75f,1},after{};
        assert(plan(before,speed,after));
        assert(after.duration==.75f/float(speed));
        assert(after.remaining==after.duration);
        assert(restore(after,speed,before) && before.duration==.75f);
    }
}

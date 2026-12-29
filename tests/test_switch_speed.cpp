// Simulate the legacy Windows SDK macro before the production header.
#ifndef near
#define near
#endif
#include "../native_tracer/camera_switch_speed.h"
#include <cassert>
#include <cmath>
#include <limits>
using namespace camera_switch;
int main() {
    constexpr uint64_t base=0x7ff7822a0000ULL, module=0x7fee87564900ULL;
    constexpr uint64_t state=module+state_offset, other=0x7fef274fa840ULL;
    assert(entry_module(base+caller_rva,base,state,module,other)==module);
    assert(entry_module(base+consecutive_caller_rva,base,state,other,module)==module);
    assert(!entry_module(base+caller_rva,base,state,other,module));
    assert(!entry_module(base+consecutive_caller_rva,base,state,module,other));
    assert(!entry_module(base+0x1234,base,state,module,module));
    assert(!entry_module(base+caller_rva,base,0,module,module));
    Timing before{.75f,.03347f,.03347f,.75f*(1-.03347f),1-.03347f}, after{};
    assert(coherent(before));
    assert(plan(before,4,after));
    assert(after.duration==.1875f);
    assert(after.remaining==before.remaining/4);
    assert(after.progress==before.progress && after.progress_copy==before.progress_copy);
    assert(after.normalized==before.normalized);
    assert(coherent(after));
    Timing unused{};
    assert(!plan(after,4,unused)); // never divide twice
    assert(!plan(before,1,unused));
    assert(!plan(before,9,unused));
    assert(restore(after,4,unused));
    assert(unused.duration==.75f && within_tolerance(unused.remaining,before.remaining,.00001f));
    auto invalid=before; invalid.progress=.5f; assert(!plan(invalid,4,unused));
    invalid=before; invalid.remaining=std::numeric_limits<float>::quiet_NaN();
    assert(!plan(invalid,4,unused));
    invalid=before; invalid.duration=.5f; assert(!plan(invalid,4,unused));
    Timing done{.1875f,1,1,0,0}; assert(restore(done,4,unused) && unused.remaining==0);
    // The next native step advances 4x without changing normalized progress.
    float dt=.016f;
    assert(within_tolerance(dt*(1-before.progress)/after.remaining,
                4*dt*(1-before.progress)/before.remaining,.00001f));
}

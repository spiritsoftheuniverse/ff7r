"""Audit original unified evidence for the exact guarded switch boundary."""
import argparse
import json
import struct
from collections import Counter
from pathlib import Path

def audit(path):
    rows=[json.loads(line) for line in Path(path).read_text(encoding="utf-8").splitlines()]
    h=rows[0]; base=int(h["module_base"],16); frequency=h["qpc_freq"]
    events=[e for e in rows if e["kind"]=="event"]
    entries={e["invocation"]:e for e in events if e["name"]=="transition_func_entry"}
    pre={e["invocation"]:e for e in events if e["name"]=="transition_pre_init"}
    post={e["invocation"]:e for e in events if e["name"]=="transition_post_init"}
    assert set(pre)==set(post) and set(pre)<=set(entries)
    durations=Counter(); callers=Counter(); vtables=Counter()
    for e in entries.values():
        raw=bytes.fromhex(e["unverified_candidate_hex"])
        pointer=int(e["unverified_candidate_ptr"],16)
        assert int(e["struct_ptr"],16)-pointer==0x218 and int(e["r14"],16)==pointer
        vtables[hex(struct.unpack_from("<Q",raw)[0]-base)]+=1
        callers[hex(int(e["stack_top"],16)-base)]+=1
        d,p,p2,r,n=struct.unpack_from("<5f",raw,0x18)
        assert abs(p-p2)<.0001 and abs(r-d*(1-p))<.0002 and abs(n-(1-p))<.0002
        durations[d]+=1
    edges=[]; previous={}
    for e in sorted((e for e in rows if e["kind"]=="input"),key=lambda e:e["qpc"]):
        old=previous.get(e["pad"])
        if old is not None and e["connected"] and e["buttons"] & ~old & 12: edges.append(e["qpc"])
        previous[e["pad"]]=e["buttons"] if e["connected"] else None
    delays=[]
    for k,p in pre.items():
        q=post[k]; e=entries[k]
        assert p["snapshot"].startswith("00") and q["snapshot"].startswith("01")
        assert e["struct_ptr"]==p["struct_ptr"]==q["struct_ptr"]==p["rcx"]==p["rbx"]==q["rbx"]
        assert e["tid"]==p["tid"]==q["tid"] and e["qpc"]<=p["qpc"]<=q["qpc"]
        edge=max(t for t in edges if t<=q["qpc"])
        delays.append((q["qpc"]-edge)*1000/frequency)
    assert set(callers)=={"0xd51048"} and set(vtables)=={"0x5b4b690"} and set(durations)=={.75}
    assert max(delays)<250
    return {"entries":len(entries),"init_pairs":len(pre),"callers":dict(callers),
            "vtables":dict(vtables),"durations":dict(durations),"dpad_to_post_init_ms":[min(delays),max(delays)]}

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__); p.add_argument("native")
    print(json.dumps(audit(p.parse_args().native),indent=2))

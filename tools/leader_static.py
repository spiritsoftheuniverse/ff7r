"""Offline, read-only PE registration/vtable evidence for Iceman.

Byte-pattern hits are candidates; only decoded instruction boundaries corroborate
code references. No process access, executable modification, or inferred offsets.
"""
import argparse
import bisect
import hashlib
import json
from pathlib import Path
import re
import struct

ANCHORS = ("EndLeaderChangeCameraModule", "EndSimpleLeaderChangeCameraModule",
           "DefaultLeaderChange", "CameraLeapTimeScale", "AimLeapTime", "EyeLeapTime",
           "CameraLeapTime")
SEEDS = (0x52E6CD, 0x52E718, 0x52E91C, 0xB43BD9, 0xB43ED6, 0x10DE3D9,
         0x14EB8C3, 0x3FF7195, 0x3FFC26F, 0x3FFDEEB)
RIP = re.compile(rb"(?=([\x48-\x4f][\x8b\x8d\x89][\x05\x0d\x15\x1d\x25\x2d\x35\x3d].{4}))", re.S)
MAX_IMAGE = 512 * 1024 * 1024


def require(ok, message):
    if not ok:
        raise ValueError(message)


class PE:
    def __init__(self, data):
        self.data = data
        require(64 <= len(data) <= MAX_IMAGE and data[:2] == b"MZ", "invalid MZ")
        pe, = struct.unpack_from("<I", data, 0x3c)
        require(data[pe:pe+4] == b"PE\0\0", "invalid PE")
        machine, count, self.stamp, _, _, opt_size, _ = struct.unpack_from("<HHIIIHH", data, pe+4)
        opt = pe+24
        require(machine == 0x8664 and 0 < count <= 96 and opt_size >= 144
                and opt+opt_size+40*count <= len(data) and
                struct.unpack_from("<H", data, opt)[0] == 0x20b, "invalid x64 PE")
        self.base, = struct.unpack_from("<Q", data, opt+24)
        self.size, = struct.unpack_from("<I", data, opt+56)
        self.sections = []
        for i in range(count):
            at = opt+opt_size+40*i
            name, virtual, rva, raw, offset = struct.unpack_from("<8sIIII", data, at)
            flags, = struct.unpack_from("<I", data, at+36)
            require(offset+raw <= len(data) and rva+max(virtual,raw) <= self.size,
                    "invalid section bounds")
            self.sections.append((name.rstrip(b"\0").decode("ascii"), rva, raw, offset, flags))
        # Exception directory / RUNTIME_FUNCTION records, not heuristic prologues.
        self.functions = []
        dirs, = struct.unpack_from("<I", data, opt+108)
        if dirs > 3:
            pdata, length = struct.unpack_from("<II", data, opt+112+3*8)
            if length:
                require(length%12 == 0 and length <= 16*1024*1024, "invalid pdata size")
                for start,end,unwind in struct.iter_unpack("<III", self.read(pdata,length)):
                    if start < end and self.executable(start) and self.executable(end-1):
                        self.functions.append((start,end,unwind))
        self.functions.sort()
        self.starts=[f[0] for f in self.functions]

    def section(self, rva, n=1):
        return next((s for s in self.sections if s[1] <= rva and rva+n <= s[1]+s[2]),None)

    def read(self,rva,n):
        s=self.section(rva,n)
        require(s is not None,"unmapped RVA")
        return self.data[s[3]+rva-s[1]:s[3]+rva-s[1]+n]

    def executable(self,rva):
        s=self.section(rva)
        return bool(s and s[4]&0x20000000)

    def readonly(self,rva,n=1):
        s=self.section(rva,n)
        return bool(s and s[4]&0x40000000 and not s[4]&0xa0000000)

    def function(self,rva):
        i=bisect.bisect_right(self.starts,rva)-1
        if i>=0 and self.functions[i][0]<=rva<self.functions[i][1]:
            return self.functions[i]
        return None

    def search(self, needle, *, code=False, limit=128):
        hits=[]
        for _,rva,size,offset,flags in self.sections:
            if bool(flags&0x20000000)!=code or not flags&0x40000000:
                continue
            pos=offset
            while len(hits)<limit:
                pos=self.data.find(needle,pos,offset+size)
                if pos<0: break
                hits.append(rva+pos-offset)
                pos+=1
        return hits

    def slots(self,rva,limit=64):
        if rva%8 or not self.readonly(rva,8): return []
        slots=[]
        for i in range(limit):
            if not self.readonly(rva+i*8,8): break
            target=struct.unpack("<Q",self.read(rva+i*8,8))[0]-self.base
            if not self.executable(target): break
            slots.append(target)
        return slots


def hits_for_names(pe):
    result=[]
    for name in ANCHORS:
        for enc in ("ascii","utf-16-le"):
            needle=(name+"\0").encode(enc)
            for rva in pe.search(needle,limit=32):
                result.append({"name":name,"encoding":enc,"rva":rva})
    return result


def rip_hits(pe,targets,near=128,limit=256):
    # Exact anchors/pointer slots outrank nearby string-table references.
    exact=[]; nearby=[]
    sorted_targets=sorted(targets)
    for _,rva,size,off,flags in pe.sections:
        if not flags&0x20000000: continue
        for m in RIP.finditer(pe.data,off,off+size):
            at=rva+m.start()-off
            target=at+7+struct.unpack_from("<i",m[1],3)[0]
            if target in targets:
                if len(exact)<limit: exact.append((at,target,target))
            elif near and len(nearby)<limit:
                i=bisect.bisect_left(sorted_targets,target)
                neighbors=sorted_targets[max(0,i-1):i+1]
                if neighbors:
                    nearest=min(neighbors,key=lambda a:abs(a-target))
                    if abs(nearest-target)<=near and pe.section(target)==pe.section(nearest):
                        nearby.append((at,target,nearest))
    return (exact+nearby)[:limit], len(exact)+len(nearby)>=limit


def nearby_code_pointers(pe,slot):
    s=pe.section(slot,8)
    if not s: return []
    out=[]
    for at in range(max(s[1],slot-64), min(s[1]+s[2]-7,slot+72),8):
        target=struct.unpack("<Q",pe.read(at,8))[0]-pe.base
        if pe.executable(target):
            out.append({"slot_rva":at,"target_rva":target,"function":pe.function(target)})
    return out


def rtti_candidates(pe):
    """MSVC x64 RTTI TypeDescriptor -> COL -> table; no RTTI is also evidence."""
    result=[]
    for name in ANCHORS[:2]:
        for prefix in (".?AV", ".?AU", ".?AVU", ".?AUU"):
            for hit in pe.search((prefix+name+"@@\0").encode(),limit=16):
                td=hit-16
                section=pe.section(td,16)
                if not section or not section[4]&0x40000000 or section[4]&0x20000000: continue
                for p in pe.search(struct.pack("<I",td),limit=128):
                    col=p-12
                    if not pe.readonly(col,24): continue
                    sig,off,cd,typ,hierarchy,self_rva=struct.unpack("<6I",pe.read(col,24))
                    if sig!=1 or self_rva!=col or typ!=td or not pe.readonly(hierarchy,16):
                        continue
                    for ptr in pe.search(struct.pack("<Q",pe.base+col),limit=32):
                        slots=pe.slots(ptr+8)
                        if len(slots)>=3:
                            result.append({"name":name,"type_descriptor_rva":td,
                                           "locator_rva":col,"vtable_rva":ptr+8,
                                           "object_offset":off,"constructor_displacement":cd,
                                           "slots":slots})
    return result


def analyze(pe, decoder=None):
    names=hits_for_names(pe)
    target={}
    refs=[]
    roots={}
    def add_root(rva,reason):
        f=pe.function(rva)
        if f:
            reasons=roots.setdefault(f[0],[])
            if len(reasons)<16 and reason not in reasons: reasons.append(reason)
        return f
    for at in SEEDS:
        add_root(at,"Iceman supplied site")
    for name in names:
        rva=name["rva"]
        target.setdefault(rva,[]).append(name["name"])
        for slot in pe.search(struct.pack("<Q",pe.base+rva),limit=32):
            target.setdefault(slot,[]).append(name["name"]+" pointer")
            pointers=nearby_code_pointers(pe,slot)
            refs.append({"name":name["name"],"anchor_rva":rva,"pointer_rva":slot,
                         "nearby_code_pointers":pointers})
            for p in pointers:
                add_root(p["target_rva"],"adjacent data pointer: "+name["name"])
    hits,capped=rip_hits(pe,target)
    code=[]
    for at,dst,anchor in hits:
        f=add_root(at,"RIP candidate: "+"/".join(target[anchor]))
        code.append({"instruction_rva":at,"target_rva":dst,"anchor_rva":anchor,
                     "names":target[anchor],"exact":dst==anchor,"function":f,
                     "bytes":pe.read(at,7).hex(),"boundary_verified":False})
    rtti=rtti_candidates(pe)
    reports=[]; vtables={r["vtable_rva"]:r["slots"] for r in rtti}; seen=set()
    for row in rtti:
        target.setdefault(row["vtable_rva"],[]).append(row["name"]+" RTTI table")
    if rtti:
        # Search references to actual structurally corroborated tables too.
        thits,_=rip_hits(pe,{r["vtable_rva"] for r in rtti},near=0)
        for at,dst,anchor in thits:
            f=add_root(at,"RTTI table reference")
            code.append({"instruction_rva":at,"target_rva":dst,"anchor_rva":anchor,
                         "names":target[anchor],"exact":True,"function":f,
                         "bytes":pe.read(at,7).hex(),"boundary_verified":False})
    if decoder:
        # One call/registration-pointer hop, bounded. Decode from unwind start.
        from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_OP_REG, X86_REG_RIP
        direct={r["instruction_rva"]:r for r in code}
        priority=[r["function"][0] for r in code if r["exact"] and r["function"]]
        priority += [f[0] for at in SEEDS if (f:=pe.function(at))]
        queue=[(start,0) for start in dict.fromkeys(priority+list(roots))][:96]
        for start,depth in queue:
            if start in seen or len(seen)>=128: continue
            seen.add(start)
            f=pe.function(start)
            if not f or f[1]-f[0]>65536: continue
            insns=[]; calls=[]; tables=[]; pending={}; stores=[]; ordinal=0
            for ins in decoder.disasm(pe.read(start,f[1]-start),pe.base+start):
                at=ins.address-pe.base
                ordinal+=1
                pending={reg:v for reg,v in pending.items() if ordinal-v[2]<=6}
                if ins.mnemonic=="mov" and len(ins.operands)==2:
                    dest,src=ins.operands
                    if dest.type==X86_OP_MEM and dest.mem.base not in (0,X86_REG_RIP) and src.type==X86_OP_REG and src.reg in pending:
                        site,table,_=pending[src.reg]
                        stores.append({"lea_site":site,"store_site":at,"table_rva":table,
                                       "destination_base":ins.reg_name(dest.mem.base),
                                       "destination_displacement":dest.mem.disp,
                                       "status":"possible_vptr_store"})
                _,written=ins.regs_access()
                for reg in written: pending.pop(reg,None)
                if ins.group(1) or ins.mnemonic in ("call","ret"): pending.clear()
                if at in direct and ins.size==7 and any(
                    op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP and
                    at+ins.size+op.mem.disp==direct[at]["target_rva"] for op in ins.operands):
                    direct[at]["boundary_verified"]=True
                if ins.mnemonic=="call" and ins.operands and ins.operands[0].type==X86_OP_IMM:
                    dst=ins.operands[0].imm-pe.base
                    if pe.executable(dst):
                        calls.append({"site":at,"target":dst})
                        if depth==0 and len(queue)<128:
                            callee=add_root(dst,"direct callee of "+hex(start))
                            if callee: queue.append((callee[0],1))
                for op in ins.operands:
                    if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
                        dst=at+ins.size+op.mem.disp
                        if ins.mnemonic=="lea":
                            slots=pe.slots(dst)
                            if len(slots)>=3:
                                tables.append({"site":at,"table_rva":dst,
                                               "status":"code_pointer_table_candidate"})
                                vtables.setdefault(dst,slots)
                                if ins.operands[0].type==X86_OP_REG:
                                    pending[ins.operands[0].reg]=(at,dst,ordinal)
                        if ins.mnemonic=="lea" and pe.executable(dst) and depth==0 and len(queue)<128:
                            callee=add_root(dst,"address taken by "+hex(start))
                            if callee: queue.append((callee[0],1))
                if len(insns)<768:
                    insns.append({"rva":at,"bytes":ins.bytes.hex(),"asm":ins.mnemonic+" "+ins.op_str})
            reports.append({"range":f,"depth":depth,"reasons":roots[start],
                            "instructions":insns,"calls":calls,"tables":tables,"possible_vptr_stores":stores})
    return {"anchors":names,"data_pointer_refs":refs,"rip_candidates":code,"rip_capped":capped,
            "function_roots":[{"rva":a,"reasons":rs} for a,rs in roots.items()],
            "decoded_functions":reports,"possible_vtables":[{"rva":a,"slots":b} for a,b in vtables.items()],
            "rtti_candidates":rtti,"decoder_available":decoder is not None,
            "note":"String/table proximity and code-pointer tables are hypotheses, not proven class constructors or vtables."}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--exe",type=Path,required=True)
    p.add_argument("--fingerprint",type=Path,required=True,help="v10 vtables JSONL header")
    p.add_argument("--out",type=Path,required=True)
    args=p.parse_args()
    require(args.exe.stat().st_size<=MAX_IMAGE,"executable too large")
    data=args.exe.read_bytes()
    with args.fingerprint.open(encoding="utf-8-sig") as f:
        expected=json.loads(f.readline())
    digest=hashlib.sha256(data).hexdigest()
    require(expected.get("kind")=="header" and expected.get("exe_sha256")==digest,
            "executable fingerprint differs from v10 capture; do not reuse Iceman RVAs")
    pe=PE(data)
    decoder=None
    try:
        import capstone
        decoder=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
        decoder.detail=True
    except ImportError:
        print("Capstone not installed: generating raw candidate evidence only",flush=True)
    print("Scanning offline PE registration anchors...",flush=True)
    report=analyze(pe,decoder)
    report["fingerprint"]={"sha256":digest,"image_base":pe.base,"pe_timestamp":pe.stamp,"image_size":pe.size}
    with args.out.open("x",encoding="utf-8") as f:
        json.dump(report,f,indent=2)
    print(f"{len(report['anchors'])} anchors; {len(report['rip_candidates'])} RIP candidates; "
          f"{len(report['possible_vtables'])} potential tables. {args.out}")


if __name__=="__main__":
    main()

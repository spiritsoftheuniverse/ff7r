"""UnrealProbe v12: fingerprint-pinned, opt-in one-byte camera trial."""
import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import struct
import sys

from leader_vtables import pe_layout, require, windows_process

SHA256 = "752807180c4ed919667ff0ec163046410187e873888dd75248e78aaa72e363dc"
STAMP, SIZE, PREFERRED_BASE = 0x6A16CED2, 0x99D9000, 0x140000000
ROOT = 0x91D8580
# Exact contiguous instructions from the v11 report. The additional divisor
# and call-site bytes are from Iceman's subsequent static disassembly.
SIGNATURES = {
    0x10D2E69: bytes.fromhex(
        "488b0510571008 c5f857c0 488b8800010000 488b4128 "
        "0fbe4845 c5fa2ac1 c5fa59c1 4883c448 c3"),
    0x10D1280: bytes.fromhex("e89b1b0000 c5a25ec8"),
    0xD4A9FD: bytes.fromhex("e81e843800"),
}
SCHEMA = "unrealprobe-camera-leap-v12"


def disk_rva(data, rva, n):
    pe, = struct.unpack_from("<I", data, 0x3c)
    count, = struct.unpack_from("<H", data, pe+6)
    opt_size, = struct.unpack_from("<H", data, pe+20)
    for i in range(count):
        at = pe+24+opt_size+40*i
        _, _, start, raw, offset = struct.unpack_from("<8sIIII", data, at)
        if start <= rva and rva+n <= start+raw:
            return data[offset+rva-start:offset+rva-start+n]
    raise ValueError("signature RVA not backed by disk data")


def fingerprint(data):
    require(hashlib.sha256(data).hexdigest()==SHA256, "unsupported executable SHA256")
    stamp,size,sections=pe_layout(data)
    pe, = struct.unpack_from("<I",data,0x3c)
    base, = struct.unpack_from("<Q",data,pe+24+24)
    require((stamp,size,base)==(STAMP,SIZE,PREFERRED_BASE), "disk PE identity mismatch")
    for rva,sig in SIGNATURES.items():
        require(any(s[1]<=rva and rva+len(sig)<=s[2] and s[3]&0x20000000 for s in sections)
                and disk_rva(data,rva,len(sig))==sig, f"disk signature mismatch at {rva:#x}")
    require(any(s[1]<=ROOT and ROOT+8<=s[2] and s[3]&0x40000000 and
                not s[3]&0x20000000 for s in sections), "global not in image data")
    return stamp,size,sections


def exact(read, at, n):
    require(0x10000<=at and at+n<=0x800000000000, "invalid address")
    b=read(at,n)
    require(len(b)==n,"short read")
    return b


def verify_live(read, base, size, layout):
    require(size==SIZE and pe_layout(exact(read,base,4096))==layout,
            "loaded PE identity mismatch")
    for rva,sig in SIGNATURES.items():
        require(exact(read,base+rva,len(sig))==sig, f"live signature mismatch at {rva:#x}")


def resolve(read, base, region):
    def ptr(at):
        p,=struct.unpack("<Q",exact(read,at,8))
        require(0x10000<=p<0x800000000000 and p%8==0,"null/invalid chain pointer")
        return p
    root=base+ROOT
    a=ptr(root)
    b=ptr(a+0x100)
    c=ptr(b+0x28)
    target=c+0x45
    require(not base<=target<base+SIZE,"target inside executable image")
    allocation=region(target)
    value,=struct.unpack("<b",exact(read,target,1))
    return {"chain":[root,a,b,c,target],"region":allocation},value


def observe(read, base, region):
    a,v=resolve(read,base,region)
    require(resolve(read,base,region)==(a,v),"unstable pointer chain or value")
    return a,v


def save_journal(path, record):
    # Never overwrite a prior recovery record. Persist before any attempted write.
    with path.open("x",encoding="utf-8") as f:
        json.dump(record,f,indent=2)
        f.write("\n")
        f.flush()
        os.fsync(f.fileno())


def run(read, base, region, identity, validate, write, pid, exe, mode="inspect", state=None):
    def current():
        validate()
        return observe(read,base,region)
    owner={"pid":pid,"created_filetime":identity(),"exe":str(exe),
           "exe_sha256":SHA256,"module_base":base}
    chain, value=current()
    original={"schema":SCHEMA,"process":owner,"location":chain,"original":3,"trial":1}
    if mode=="inspect":
        return {"status":"read_only","process":owner,"location":chain,"live_value":value,
                "eligible_for_trial":value==3}
    require(mode in ("apply","restore") and state is not None and write is not None,
            "explicit write mode and state required")
    if mode=="apply":
        require(value==3, f"expected live original 3, got {value}")
        save_journal(state,original)
        before,after=3,1
    else:
        with state.open("rb") as f:
            raw=f.read(16385)
        require(len(raw)<=16384,"oversized restoration journal")
        require(json.loads(raw)==original,"restoration identity or chain mismatch")
        require(value in (1,3),f"refusing to restore unexpected value {value}")
        if value==3:
            require(identity()==owner["created_filetime"] and current()==(chain,3),
                    "process, pointer chain or value changed during restoration check")
            return {"status":"already_restored","live_value":3,"state":str(state)}
        before,after=1,3
    # Journal creation and parsing may take time. Revalidate the native bytes,
    # process and all pointers, allocation and value immediately before write.
    require(identity()==owner["created_filetime"] and current()==(chain,before),
            "process, pointer chain or value changed before write")
    write(chain["chain"][-1],bytes([after]))
    require(identity()==owner["created_filetime"] and current()==(chain,after),
            "readback failed or pointer chain changed after write; journal retained")
    return {"status":"applied" if mode=="apply" else "restored","live_value":after,
            "state":str(state),"location":chain}


def parse(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--pid",type=int,required=True)
    p.add_argument("--exe",type=Path,required=True)
    g=p.add_mutually_exclusive_group()
    g.add_argument("--apply",type=int,choices=[1],help="explicit 3-to-1 trial only")
    g.add_argument("--restore",action="store_true",help="restore original 3 in same process")
    p.add_argument("--state",type=Path,help="new recovery journal for apply; existing for restore")
    a=p.parse_args(argv)
    if bool(a.apply or a.restore)!=bool(a.state):
        p.error("--state is required only with --apply 1 or --restore")
    if a.pid<=0:
        p.error("PID must be positive")
    return a


def main():
    a=parse()
    try:
        require(os.name=="nt" and ctypes.sizeof(ctypes.c_void_p)==8,"64-bit Windows Python required")
        exe=a.exe.resolve(strict=True)
        require(exe.name.lower()=="ff7rebirth_.exe","expected Rebirth executable")
        require(exe.stat().st_size<=512*1024*1024,"oversized executable")
        layout=fingerprint(exe.read_bytes())
        mode="apply" if a.apply else "restore" if a.restore else "inspect"
        read,base,size,close,identity,region,write=windows_process(
            a.pid,exe,camera_access=True,writable=mode!="inspect")
        try:
            result=run(read,base,region,identity,lambda:verify_live(read,base,size,layout),
                       write,a.pid,exe,mode,a.state)
            print(json.dumps(result,indent=2))
        finally:
            close()
    except (OSError,ValueError,struct.error) as e:
        print(f"Rejected or incomplete: {e}",file=sys.stderr)
        if a.apply or a.restore:
            print("If a write was attempted, retain journal; inspect before restoring. "
                  "If restoration is unsafe, exit without saving.",file=sys.stderr)
        return 1
    return 0


if __name__=="__main__":
    sys.exit(main())

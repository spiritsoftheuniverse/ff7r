"""Read-only Windows companion for fresh UnrealProbe v10 leader sidecars.

The vtable CLI performs no injection, process writes, pointer scans, or calls into the game. A result
validates a contemporaneous vptr candidate, not UObject lifetime or identity.
"""
import argparse
import ctypes as C
import hashlib
import json
import os
from pathlib import Path
import struct
import time

CLASSES = {"EndLeaderChangeCameraModule", "EndSimpleLeaderChangeCameraModule"}
MAX_ROWS = 192  # 12 scans * 2 classes * 8 instances
CAMERA_ORIGINALS = (3, 4)
CAMERA_TRIAL = 1
CAMERA_WRITE_BYTES = tuple(bytes([v]) for v in (CAMERA_TRIAL, *CAMERA_ORIGINALS))


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def pe_layout(data):
    require(data[:2] == b"MZ", "not MZ")
    pe, = struct.unpack_from("<I", data, 0x3c)
    require(data[pe:pe+4] == b"PE\0\0", "not PE")
    machine, count, stamp, _, _, opt_size, _ = struct.unpack_from("<HHIIIHH", data, pe+4)
    opt = pe+24
    require(machine == 0x8664 and struct.unpack_from("<H", data, opt)[0] == 0x20b, "not x64 PE")
    size, = struct.unpack_from("<I", data, opt+56)
    require(0 < count <= 96 and size > 0, "invalid PE layout")
    sections = []
    for i in range(count):
        at = opt+opt_size+40*i
        name, virtual, rva, raw = struct.unpack_from("<8sIII", data, at)
        flags, = struct.unpack_from("<I", data, at+36)
        end = rva + max(virtual, raw)
        require(rva < end <= size, "invalid section range")
        sections.append((name.rstrip(b"\0").decode("ascii"), rva, end, flags))
    return stamp, size, sections


def validate_vptr(read, base, sections, obj):
    """Microsoft x64 primary vptr candidate: readonly image table + code slot."""
    require(0x10000 <= obj < 0x800000000000 and obj % 8 == 0, "invalid object address")
    def q(at):
        b = read(at, 8)
        require(len(b) == 8, "short read")
        return struct.unpack("<Q", b)[0]
    def section(ptr):
        rva = ptr-base
        return next((s for s in sections if s[1] <= rva and rva+8 <= s[2]), None)
    ptr = q(obj)
    sec = section(ptr)
    require(ptr % 8 == 0 and sec and sec[3] & 0x40000000 and not sec[3] & 0xa0000000,
            "vptr not in read-only executable-image data")
    slots = []
    for i in range(4):
        if not section(ptr+8*i) == sec:
            break
        fn = q(ptr+8*i)
        target = section(fn)
        if not target or not target[3] & 0x20000000:
            break
        slots.append(hex(fn-base))
    require(slots, "no executable image slot")
    require(q(obj) == ptr, "vptr changed during read")
    return {"vtable_va":hex(ptr), "vtable_rva":hex(ptr-base), "section":sec[0], "slot_rvas":slots}


def observe(row, read, base, sections, now):
    require(row.get("requested_class") in CLASSES and row.get("address_status") == "ue4ss_observed",
            "not an accepted UE4SS address observation")
    cls = row["requested_class"]
    require(row["class"].endswith("."+cls) and row["object"].startswith(cls+" ") and
            "Default__" not in row["object"], "wrong class identity")
    require(0 <= now-row["observed_unix_s"] <= 3, "stale or future observation")
    addr, class_addr = (int(row[k],16) for k in ("address","class_address"))
    require(addr != class_addr, "object is class")
    # Validate the UClass address separately, not assume a ClassPrivate offset.
    klass = validate_vptr(read, base, sections, class_addr)
    obj = validate_vptr(read, base, sections, addr)
    return {"status":"validated_vptr_candidate", **obj, "class_vptr":klass,
            "identity_note":"UE4SS identity at emission; external read cannot prove lifetime"}


def watch_files(capture_dir, existing, read, base, sections, deadline, emit):
    offsets = {}
    total = 0
    while time.monotonic() < deadline and total < MAX_ROWS:
        for path in sorted(capture_dir.glob("leader_*.jsonl")):
            if path in existing or path.is_symlink():
                continue
            with path.open("rb") as f:
                f.seek(offsets.get(path,0))
                while total < MAX_ROWS:
                    line=f.readline(8193)
                    if not line or not line.endswith(b"\n"):
                        break
                    offsets[path]=f.tell()
                    total+=1
                    row={}
                    try:
                        require(len(line)<=8192,"oversized sidecar line")
                        row=json.loads(line)
                        require(row["capture_id"]==path.stem.removeprefix("leader_"),"capture id mismatch")
                        result=observe(row,read,base,sections,time.time())
                    except (ValueError,KeyError,TypeError,OSError,struct.error) as exc:
                        result={"status":"rejected","reason":str(exc)}
                    emit({"source":path.name,"observation":row,**result})
        time.sleep(.02)
    return total


def windows_process(pid, exe, *, camera_access=False, writable=False):
    """Default legacy reader; opt-in extended handle for the v13 camera tool."""
    require(not writable or camera_access, "write access requires camera backend")
    from ctypes import wintypes as W
    k=C.WinDLL("kernel32",use_last_error=True)
    def bind(name, restype, *args):
        fn=getattr(k,name); fn.restype=restype; fn.argtypes=args; return fn
    handle=bind("OpenProcess",W.HANDLE,W.DWORD,W.BOOL,W.DWORD)((0x1438 if writable else 0x1410) if camera_access else 0x1010,False,pid)
    if not handle: raise C.WinError(C.get_last_error())
    close=bind("CloseHandle",W.BOOL,W.HANDLE)
    try:
        query=bind("QueryFullProcessImageNameW",W.BOOL,W.HANDLE,W.DWORD,W.LPWSTR,C.POINTER(W.DWORD))
        buf=C.create_unicode_buffer(32768); n=W.DWORD(len(buf))
        require(query(handle,0,buf,C.byref(n)), "cannot identify process")
        require(os.path.normcase(os.path.realpath(buf.value))==os.path.normcase(os.path.realpath(exe)),
                "PID image does not match expected executable")
        class MODULEENTRY32W(C.Structure):
            _fields_=[("dwSize",W.DWORD),("th32ModuleID",W.DWORD),("th32ProcessID",W.DWORD),
                      ("GlblcntUsage",W.DWORD),("ProccntUsage",W.DWORD),("modBaseAddr",C.c_void_p),
                      ("modBaseSize",W.DWORD),("hModule",W.HMODULE),("szModule",W.WCHAR*256),
                      ("szExePath",W.WCHAR*260)]
        snapshot=bind("CreateToolhelp32Snapshot",W.HANDLE,W.DWORD,W.DWORD)(0x8,pid)
        require(snapshot and snapshot!=C.c_void_p(-1).value,"module snapshot failed")
        try:
            ent=MODULEENTRY32W(); ent.dwSize=C.sizeof(ent)
            first=bind("Module32FirstW",W.BOOL,W.HANDLE,C.POINTER(MODULEENTRY32W))
            nxt=bind("Module32NextW",W.BOOL,W.HANDLE,C.POINTER(MODULEENTRY32W))
            ok=first(snapshot,C.byref(ent))
            base=size=None
            while ok:
                if os.path.normcase(os.path.realpath(ent.szExePath))==os.path.normcase(os.path.realpath(exe)):
                    base,size=ent.modBaseAddr,ent.modBaseSize; break
                ok=nxt(snapshot,C.byref(ent))
            require(base and size,"main module not found")
        finally:
            close(snapshot)
        rpm=bind("ReadProcessMemory",W.BOOL,W.HANDLE,C.c_void_p,C.c_void_p,C.c_size_t,C.POINTER(C.c_size_t))
        def read(at,length):
            require(0 < length <= 65536,"read limit")
            data=C.create_string_buffer(length); got=C.c_size_t()
            if not rpm(handle,at,data,length,C.byref(got)) or got.value!=length:
                raise OSError(f"ReadProcessMemory failed at {at:#x}")
            return data.raw
        if not camera_access:
            return read,base,size,lambda:close(handle)
        times=bind("GetProcessTimes",W.BOOL,W.HANDLE,*([C.POINTER(W.FILETIME)]*4))
        exited=bind("GetExitCodeProcess",W.BOOL,W.HANDLE,C.POINTER(W.DWORD))
        def identity():
            created,ended,kernel,user=(W.FILETIME() for _ in range(4))
            code=W.DWORD()
            require(times(handle,C.byref(created),C.byref(ended),C.byref(kernel),C.byref(user))
                    and exited(handle,C.byref(code)) and code.value==259,
                    "process is not live")
            return (created.dwHighDateTime<<32)|created.dwLowDateTime
        identity()
        class MBI(C.Structure):
            _fields_=[("BaseAddress",C.c_void_p),("AllocationBase",C.c_void_p),
                      ("AllocationProtect",W.DWORD),("PartitionId",W.WORD),
                      ("RegionSize",C.c_size_t),("State",W.DWORD),
                      ("Protect",W.DWORD),("Type",W.DWORD)]
        vq=bind("VirtualQueryEx",C.c_size_t,W.HANDLE,C.c_void_p,C.POINTER(MBI),C.c_size_t)
        def private_region(at, length=1, *, allow_execute=False):
            require(type(at) is int and type(length) is int and length > 0,
                    "invalid memory region query")
            m=MBI()
            if vq(handle,at,C.byref(m),C.sizeof(m))!=C.sizeof(m):
                raise ValueError("VirtualQueryEx failed")
            end=m.RegionSize and (m.BaseAddress+m.RegionSize)
            allowed=(4,8,0x40,0x80) if allow_execute else (4,)
            require(m.State==0x1000 and m.Type==0x20000 and m.Protect in allowed
                    and m.BaseAddress and m.AllocationBase
                    and m.BaseAddress<=at and end
                    and at+length<=end,
                    "target is not committed private PAGE_READWRITE memory")
            return [m.AllocationBase,m.BaseAddress,m.RegionSize]
        write=None
        if writable:
            wpm=bind("WriteProcessMemory",W.BOOL,W.HANDLE,C.c_void_p,C.c_void_p,C.c_size_t,C.POINTER(C.c_size_t))
            def write(at, value):
                require(value in CAMERA_WRITE_BYTES,"only camera trial bytes allowed")
                private_region(at)
                data=C.create_string_buffer(value); got=C.c_size_t()
                require(wpm(handle,at,data,1,C.byref(got)) and got.value==1,
                        "one-byte WriteProcessMemory failed")
        return read,base,size,lambda:close(handle),identity,private_region,write
    except BaseException:
        close(handle)
        raise


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--pid",type=int,required=True)
    p.add_argument("--exe",type=Path,required=True)
    p.add_argument("--captures",type=Path,required=True)
    p.add_argument("--seconds",type=int,default=120)
    args=p.parse_args()
    require(os.name=="nt" and C.sizeof(C.c_void_p)==8,"64-bit Windows Python required")
    require(1<=args.seconds<=300 and args.captures.is_dir(),"invalid duration or capture directory")
    require(args.exe.name.lower()=="ff7rebirth_.exe","expected Rebirth executable")
    # Ignore files already present before attaching. Start companion before F8.
    existing=set(args.captures.glob("leader_*.jsonl"))
    disk=args.exe.read_bytes()
    stamp,size,sections=pe_layout(disk)
    read,base,module_size,close=windows_process(args.pid,args.exe)
    try:
        remote_stamp,remote_size,remote_sections=pe_layout(read(base,4096))
        require((stamp,size,sections)==(remote_stamp,remote_size,remote_sections) and size==module_size,
                "loaded image headers differ from on-disk PE")
        path=args.captures/f"leader_vtables_{args.pid}_{time.time_ns()}.jsonl"
        # Output filename must not match leader_*.jsonl ingestion glob.
        path=path.with_name(path.name.replace("leader_vtables_","vtables_"))
        with path.open("x",encoding="utf-8") as f:
            def emit(row):
                f.write(json.dumps(row,separators=(",",":"))+"\n"); f.flush()
            emit({"kind":"header","pid":args.pid,"image_base":hex(base),"image_size":size,
                  "exe_sha256":hashlib.sha256(disk).hexdigest(),"pe_timestamp":stamp})
            print(f"Ready: press F8 in game; logging to {path}",flush=True)
            total=watch_files(args.captures,existing,read,base,sections,time.monotonic()+args.seconds,emit)
            emit({"kind":"footer","observations":total})
            print(f"Finished: {total} observations")
    finally:
        close()


if __name__=="__main__":
    main()

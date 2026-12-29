import hashlib
import json
import struct
import sys
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"tools"))
from leader_static import PE, analyze, rtti_candidates, rip_hits


def make_pe():
    base=0x140000000
    data=bytearray(0x1400)
    data[:2]=b"MZ";struct.pack_into("<I",data,0x3c,0x80)
    data[0x80:0x84]=b"PE\0\0"
    struct.pack_into("<HHIIIHH",data,0x84,0x8664,3,44,0,0,0xf0,0)
    opt=0x98
    struct.pack_into("<H",data,opt,0x20b)
    struct.pack_into("<Q",data,opt+24,base)
    struct.pack_into("<I",data,opt+56,0x4000)
    struct.pack_into("<I",data,opt+108,16)
    struct.pack_into("<II",data,opt+112+24,0x3000,24)
    for i,(name,rva,size,offset,flags) in enumerate([
        (b".text",0x1000,0x400,0x400,0x60000000),
        (b".rdata",0x2000,0x800,0x800,0x40000000),
        (b".pdata",0x3000,0x400,0x1000,0x40000000)]):
        at=opt+0xf0+40*i
        struct.pack_into("<8sIIII",data,at,name,size,rva,size,offset)
        struct.pack_into("<I",data,at+36,flags)
    # lea rax,[rip+name]; lea rax,[rip+vtable]; mov [rcx],rax; ret
    data[0x400:0x407]=b"\x48\x8d\x05"+struct.pack("<i",0x2000-0x1007)
    data[0x407:0x40e]=b"\x48\x8d\x05"+struct.pack("<i",0x2408-0x100e)
    data[0x40e:0x412]=b"\x48\x89\x01\xc3"
    data[0x430]=0xc3
    name=b"EndLeaderChangeCameraModule\0"
    data[0x800:0x800+len(name)]=name
    # Registration pointer and adjacent code pointer
    struct.pack_into("<QQ",data,0x880,base+0x2000,base+0x1000)
    # TypeDescriptor, complete object locator, hierarchy and vtable
    rtti=b".?AVUEndLeaderChangeCameraModule@@\0"
    data[0x910:0x910+len(rtti)]=rtti
    struct.pack_into("<6I",data,0xa00,1,0,0,0x2100,0x2300,0x2200)
    struct.pack_into("<4Q",data,0xc00,base+0x2200,base+0x1000,base+0x1030,base+0x1000)
    struct.pack_into("<6I",data,0x1000,0x1000,0x1012,0x2500,0x1030,0x1031,0x2510)
    return bytes(data)


class StaticTests(unittest.TestCase):
    def test_pe_and_xref(self):
        pe=PE(make_pe())
        self.assertEqual(pe.function(0x1007)[:2],(0x1000,0x1012))
        self.assertEqual(pe.slots(0x2408),[0x1000,0x1030,0x1000])
        refs,_=rip_hits(pe,{0x2000},near=0)
        self.assertIn((0x1000,0x2000,0x2000),refs)
        r=analyze(pe)
        self.assertTrue(any(x["pointer_rva"]==0x2080 for x in r["data_pointer_refs"]))
        self.assertTrue(any(x["instruction_rva"]==0x1000 and not x["boundary_verified"] for x in r["rip_candidates"]))
        self.assertEqual(r["possible_vtables"][0]["rva"],0x2408)

    def test_rtti_and_bad_self_pointer(self):
        pe=PE(make_pe())
        self.assertEqual(rtti_candidates(pe)[0]["vtable_rva"],0x2408)
        data=bytearray(make_pe())
        struct.pack_into("<I",data,0xa14,0xdead)
        self.assertEqual(rtti_candidates(PE(data)),[])

    def test_bad_pe(self):
        with self.assertRaises(ValueError): PE(b"bad")

    def test_decoded_constructor_candidate(self):
        try:
            import capstone
        except ImportError:
            self.skipTest("optional Capstone not installed")
        d=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
        d.detail=True
        r=analyze(PE(make_pe()),d)
        self.assertTrue(any(x["boundary_verified"] for x in r["rip_candidates"]))
        self.assertTrue(any(s["table_rva"]==0x2408 for f in r["decoded_functions"] for s in f["possible_vptr_stores"]))

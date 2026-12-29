import struct
import sys
import time
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"tools"))
from leader_vtables import validate_vptr, observe, pe_layout


class VtableTests(unittest.TestCase):
    def setUp(self):
        self.base=0x140000000
        self.sections=[(".rdata",0x2000,0x3000,0x40000000),(".text",0x1000,0x2000,0x60000000)]
        self.mem={0x30000:self.base+0x2000,0x20000:self.base+0x2040}
        for offset in (0x2000,0x2040):
            for i in range(4):
                self.mem[self.base+offset+i*8]=self.base+0x1100+i*8
        self.row=dict(requested_class="EndLeaderChangeCameraModule",class_address="0x20000",
                      address="0x30000",address_status="ue4ss_observed",
                      object="EndLeaderChangeCameraModule /Game/Test.Module",
                      **{"class":"Class /Script/End.EndLeaderChangeCameraModule"},
                      observed_unix_s=100)

    def read(self,a,n):
        if a not in self.mem: raise OSError("unmapped")
        return struct.pack("<Q",self.mem[a])

    def test_valid(self):
        result=observe(self.row,self.read,self.base,self.sections,101)
        self.assertEqual(result["vtable_rva"],"0x2000")
        self.assertEqual(result["slot_rvas"][0],"0x1100")

    def test_reject_stale_and_wrong_class(self):
        with self.assertRaisesRegex(ValueError,"stale"):
            observe(self.row,self.read,self.base,self.sections,104)
        with self.assertRaisesRegex(ValueError,"wrong class"):
            observe(dict(self.row,object="Other /Game/Test"),self.read,self.base,self.sections,101)

    def test_reject_invalid_vptr(self):
        self.mem[0x30000]=self.base+0x1000
        with self.assertRaisesRegex(ValueError,"read-only"):
            validate_vptr(self.read,self.base,self.sections,0x30000)

    def test_changed_vptr(self):
        reads=0
        def read(a,n):
            nonlocal reads
            if a==0x30000:
                reads+=1
                if reads>1: return struct.pack("<Q",self.base+0x2040)
            return self.read(a,n)
        with self.assertRaisesRegex(ValueError,"changed"):
            validate_vptr(read,self.base,self.sections,0x30000)

    def test_pe_layout(self):
        data=bytearray(512)
        data[:2]=b"MZ"; struct.pack_into("<I",data,0x3c,0x80)
        data[0x80:0x84]=b"PE\0\0"
        struct.pack_into("<HHIIIHH",data,0x84,0x8664,1,44,0,0,0xf0,0)
        struct.pack_into("<H",data,0x98,0x20b)
        struct.pack_into("<I",data,0x98+56,0x5000)
        struct.pack_into("<8sIII",data,0x188,b".rdata",0x1000,0x2000,0x1000)
        struct.pack_into("<I",data,0x188+36,0x40000000)
        self.assertEqual(pe_layout(data),(44,0x5000,[(".rdata",0x2000,0x3000,0x40000000)]))

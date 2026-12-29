import argparse
import contextlib
import io
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"tools"))
import camera_leap_runtime as c


class RuntimeTrial(unittest.TestCase):
    def setUp(self):
        self.base=0x7ff732770000
        self.a,self.b,self.cfg=0x20000,0x30000,0x40000
        self.target=self.cfg+0x45
        self.mem={self.base+c.ROOT:struct.pack("<Q",self.a),
                  self.a+0x100:struct.pack("<Q",self.b),
                  self.b+0x28:struct.pack("<Q",self.cfg),self.target:b"\x03"}
        self.created=42
        self.writes=[]
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.state=Path(self.tmp.name)/"journal.json"

    def read(self,at,n):
        return self.mem[at]
    def region(self,at):
        return [at&~0xfff,at&~0xfff,4096]
    def write(self,at,v):
        self.assertTrue(self.state.exists())
        self.writes.append((at,v))
        self.mem[at]=v
    def run_mode(self,mode="inspect",write=None):
        return c.run(self.read,self.base,self.region,lambda:self.created,lambda:None,
                     (write or self.write) if mode!="inspect" else None,
                     17,Path("ff7rebirth_.exe"),mode,self.state if mode!="inspect" else None)

    def test_inspect_and_signed(self):
        self.assertEqual(self.run_mode()["live_value"],3)
        self.mem[self.target]=b"\xff"
        self.assertEqual(self.run_mode()["live_value"],-1)
        self.assertFalse(self.writes)
        self.assertFalse(self.state.exists())

    def test_apply_restore_and_idempotent(self):
        self.assertEqual(self.run_mode("apply")["live_value"],1)
        j=json.loads(self.state.read_text())
        self.assertEqual(j["process"]["created_filetime"],42)
        self.assertEqual(j["location"]["chain"],[self.base+c.ROOT,self.a,self.b,self.cfg,self.target])
        self.assertEqual(self.run_mode("restore")["live_value"],3)
        self.assertEqual(self.run_mode("restore")["status"],"already_restored")
        self.assertEqual(self.writes,[(self.target,b"\x01"),(self.target,b"\x03")])

    def test_original_must_be_three(self):
        for v in (0,1,2,4,255):
            self.mem[self.target]=bytes([v])
            with self.assertRaisesRegex(ValueError,"expected live original"):
                self.run_mode("apply")
        self.assertFalse(self.writes)
        self.assertFalse(self.state.exists())

    def test_existing_journal(self):
        self.state.write_text("keep")
        with self.assertRaises(FileExistsError):
            self.run_mode("apply")
        self.assertEqual(self.state.read_text(),"keep")
        self.assertFalse(self.writes)

    def test_stale_identity(self):
        self.run_mode("apply")
        self.created+=1
        with self.assertRaisesRegex(ValueError,"identity or chain"):
            self.run_mode("restore")
        self.assertEqual(len(self.writes),1)

    def test_stale_chain(self):
        self.run_mode("apply")
        self.mem[self.b+0x28]=struct.pack("<Q",0x50000)
        self.mem[0x50045]=b"\x01"
        with self.assertRaisesRegex(ValueError,"identity or chain"):
            self.run_mode("restore")
        self.assertEqual(len(self.writes),1)

    def test_unknown_restore_value(self):
        self.run_mode("apply")
        self.mem[self.target]=b"\x02"
        with self.assertRaisesRegex(ValueError,"unexpected value"):
            self.run_mode("restore")
        self.assertEqual(len(self.writes),1)

    def test_chain_change_after_journal(self):
        real=c.save_journal
        def mutate(path,record):
            real(path,record)
            self.mem[self.b+0x28]=struct.pack("<Q",0x50000)
            self.mem[0x50045]=b"\x03"
        with patch.object(c,"save_journal",mutate):
            with self.assertRaisesRegex(ValueError,"changed before write"):
                self.run_mode("apply")
        self.assertTrue(self.state.exists())
        self.assertFalse(self.writes)

    def test_readback_failure(self):
        with self.assertRaisesRegex(ValueError,"readback"):
            self.run_mode("apply",lambda at,v:None)
        self.assertTrue(self.state.exists())

    def test_null_and_short(self):
        self.mem[self.base+c.ROOT]=bytes(8)
        with self.assertRaisesRegex(ValueError,"invalid chain"):
            self.run_mode()
        self.mem[self.base+c.ROOT]=b"x"
        with self.assertRaisesRegex(ValueError,"short read"):
            self.run_mode()

    def test_fingerprint_and_signatures(self):
        with self.assertRaisesRegex(ValueError,"SHA256"):
            c.fingerprint(b"not exe")
        layout=(c.STAMP,c.SIZE,[])
        for rva,sig in c.SIGNATURES.items():
            self.mem[self.base+rva]=sig
        self.mem[self.base]=bytes(4096)
        with patch.object(c,"pe_layout",return_value=layout):
            c.verify_live(self.read,self.base,c.SIZE,layout)
            self.mem[self.base+0x10D2E69]=bytes(len(c.SIGNATURES[0x10D2E69]))
            with self.assertRaisesRegex(ValueError,"live signature"):
                c.verify_live(self.read,self.base,c.SIZE,layout)
        sig=c.SIGNATURES[0x10D2E69]
        self.assertEqual(0x10D2E69+7+struct.unpack_from("<i",sig,3)[0],c.ROOT)

    def test_cli_explicit(self):
        arguments=["--pid","17","--exe","ff7rebirth_.exe"]
        self.assertIsNone(c.parse(arguments).apply)
        with contextlib.redirect_stderr(io.StringIO()):
            for tail in (["--apply","0","--state","x"],["--apply","3","--state","x"],
                         ["--apply","1"],["--restore"],["--state","x"]):
                with self.assertRaises(SystemExit):
                    c.parse(arguments+tail)

if __name__=="__main__":
    unittest.main()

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
from leader_vtables import CAMERA_WRITE_BYTES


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
    def run_mode(self,mode="inspect",write=None,expected=3):
        return c.run(self.read,self.base,self.region,lambda:self.created,lambda:None,
                     (write or self.write) if mode!="inspect" else None,
                     17,Path("ff7rebirth_.exe"),mode,self.state if mode!="inspect" else None,
                     expected_original=expected if mode=="apply" else None)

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

    def test_four_to_one_restore_and_idempotent(self):
        self.mem[self.target]=b"\x04"
        result=self.run_mode()
        self.assertEqual(result["live_value"],4)
        self.assertTrue(result["eligible_for_trial"])
        self.assertEqual(self.run_mode("apply",expected=4)["live_value"],1)
        j=json.loads(self.state.read_text())
        self.assertEqual((j["schema"],j["original"],j["trial"]),(c.SCHEMA,4,1))
        self.assertEqual(self.run_mode("restore")["live_value"],4)
        self.assertEqual(self.run_mode("restore")["status"],"already_restored")
        self.assertEqual(self.writes,[(self.target,b"\x01"),(self.target,b"\x04")])

    def test_expected_four_must_match_live(self):
        for v in (0,1,2,3,5,255):
            self.mem[self.target]=bytes([v])
            with self.assertRaisesRegex(ValueError,"expected live original 4"):
                self.run_mode("apply",expected=4)
        self.assertFalse(self.state.exists())
        self.assertFalse(self.writes)

    def test_invalid_expected(self):
        for v in (None,0,1,2,5,True,4.0):
            with self.assertRaisesRegex(ValueError,"explicit expected original"):
                self.run_mode("apply",expected=v)
        self.assertFalse(self.state.exists())
        self.assertFalse(self.writes)

    def test_legacy_journal(self):
        self.run_mode("apply")
        j=json.loads(self.state.read_text())
        j["schema"]=c.LEGACY_SCHEMA
        self.state.write_text(json.dumps(j))
        self.assertEqual(self.run_mode("restore")["live_value"],3)

    def test_invalid_journal_original_or_schema(self):
        self.mem[self.target]=b"\x04"
        self.run_mode("apply",expected=4)
        j=json.loads(self.state.read_text())
        for change in ({"original":0},{"original":1},{"original":5},
                       {"original":4.0},{"original":True},{"trial":True},
                       {"trial":0},{"schema":c.LEGACY_SCHEMA},{"schema":"unknown"}):
            self.state.write_text(json.dumps(dict(j,**change)))
            with self.assertRaises(ValueError):
                self.run_mode("restore")
        self.assertEqual(self.writes,[(self.target,b"\x01")])

    def test_four_restore_refuses_three(self):
        self.mem[self.target]=b"\x04"
        self.run_mode("apply",expected=4)
        self.mem[self.target]=b"\x03"
        with self.assertRaisesRegex(ValueError,"unexpected value"):
            self.run_mode("restore")
        self.assertEqual(len(self.writes),1)

    def test_four_restore_refuses_changed_region(self):
        self.mem[self.target]=b"\x04"
        self.run_mode("apply",expected=4)
        self.region=lambda at:[at&~0xfff,at&~0xfff,8192]
        with self.assertRaisesRegex(ValueError,"identity or chain"):
            self.run_mode("restore")
        self.assertEqual(len(self.writes),1)

    def test_backend_byte_allowlist(self):
        self.assertEqual(set(CAMERA_WRITE_BYTES),{b"\x01",b"\x03",b"\x04"})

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
        for original in (3,4):
            a=c.parse(arguments+["--apply","1","--expected-original",str(original),"--state","x"])
            self.assertEqual(a.expected_original,original)
        self.assertTrue(c.parse(arguments+["--restore","--state","x"]).restore)
        with contextlib.redirect_stderr(io.StringIO()):
            for tail in (["--apply","0","--expected-original","4","--state","x"],
                         ["--apply","3","--state","x"],["--apply","1","--state","x"],
                         ["--apply","1","--expected-original","0","--state","x"],
                         ["--apply","1","--expected-original","5","--state","x"],
                         ["--expected-original","4"],["--restore","--expected-original","4","--state","x"],
                         ["--apply","1"],["--restore"],["--state","x"]):
                with self.assertRaises(SystemExit):
                    c.parse(arguments+tail)

if __name__=="__main__":
    unittest.main()

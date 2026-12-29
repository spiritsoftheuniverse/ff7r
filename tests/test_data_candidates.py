import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from parse_sdk import analyze


class DataCandidatesTest(unittest.TestCase):
    def test_typed_fields_exact_dump_and_helper(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "EndGame.hpp").write_text("""
struct FEndDataTablePartyEntry
{
    uint8 NoCameraInterpolationChangeLeader;
};
struct FEndCameraOverrideParam
{
    float OverrideFollowSpeed;
};
struct FContainer
{
    FEndCameraOverrideParam Override;
};
class UEndCameraData
{
    TArray<FEndDataTablePartyEntry> Entries;
    FContainer Config;
    TMap<FName, FEndDataTablePartyEntry> RowMap;
    void Consume(FEndCameraOverrideParam Param);
};
class UDataTableFunctionLibrary
{
    void GetDataTableRowNames(class UDataTable* Table, TArray<FName>& OutRowNames);
};
""", encoding="utf-8")
            dump = root / "objects.txt"
            dump.write_text(
                "[0001] EndCameraData /Game/Test.CameraData [n: 0]\n"
                "[0002] EndCameraData /Game/Test.Default__CameraData [n: 0]\n"
                "[0003] DataTable /Game/Test.PartyEntry [n: 0]\n"
                "[0004] Function /Script/Engine.DataTableFunctionLibrary:GetDataTableRowNames [n: 0]\n"
                "[0005] Function /Script/EndGame.EndCameraData:Consume [n: 0]\n", encoding="utf-8")
            report, plan = analyze(root, dump)
            self.assertIn(("data_object", "EndCameraData", "/Game/Test.CameraData", "-"), plan)
            self.assertIn(("data_struct", "EndCameraData", "Config.Override", "FEndCameraOverrideParam"), plan)
            self.assertIn(("data_array", "EndCameraData", "Entries", "FEndDataTablePartyEntry"), plan)
            self.assertIn(("data_map", "EndCameraData", "RowMap", "FEndDataTablePartyEntry"), plan)
            self.assertIn(("data_table", "DataTable", "/Game/Test.PartyEntry", "-"), plan)
            self.assertIn(("data_api", "DataTableFunctionLibrary", "GetDataTableRowNames", "-"), plan)
            self.assertFalse(any("Default__" in row[2] for row in plan))
            self.assertIn("/Script/EndGame.EndCameraData:Consume", report["data_discovery"]["loaded_accessor_paths"])
            self.assertNotIn("0001", str(report))
            header = root / "EndGame.hpp"
            header.write_text(header.read_text().replace("TArray<FName>& OutRowNames", "int OutRowNames"))
            _, wrong_signature = analyze(root, dump)
            self.assertFalse(any(row[0] == "data_api" for row in wrong_signature))
            _, no_dump = analyze(root)
            self.assertFalse(any(row[0].startswith("data_") for row in no_dump))

    def test_resident_priority_typed_owners_and_accessor_identity(self):
        from data_candidates import PRIORITY, OVERRIDES
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            header = """
struct FEndCameraOverrideParam
{
    bool bOverrideFollowSpeed;
    float OverrideFollowSpeed;
};
class UEndDataObject
{
    TMap<FName, FUnknownRow> RowMap;
    int32 RowCount;
};
class UEndDataObjectMiddle : public UEndDataObject
{
};
class UEndDataObjectIntermediate : public UEndDataObjectMiddle
{
};
class UEndDataObjectDeep : public UEndDataObjectIntermediate
{
};
class UAnimNotify_FalsePositive
{
    float BlendInTime;
    float OverrideFollowSpeed;
};
class UEndDataObjectPartyEntryBlueprint
{
    uint8 GetFlag(const FEndDataObjectPartyEntryAccessor& Instance);
    void SetFlag(uint8 Flag);
};
"""
            for kind in PRIORITY:
                header += f"class U{kind} : public UEndDataObjectDeep\n{{\n}};\n"
            for kind in OVERRIDES:
                header += f"class U{kind}\n{{\n    FEndCameraOverrideParam OverrideParameters;\n    float BlendInTime;\n}};\n"
            (root / "EndGame.hpp").write_text(header)
            dump = root / "objects.txt"
            records = [f"AnimNotify_FalsePositive /Game/False.Asset{i}" for i in range(100)]
            records += [f"{kind} /Game/DataObject/Resident/{kind}.{kind}" for kind in PRIORITY]
            for kind in OVERRIDES:
                records += [f"{kind} /Game/Motion/Player/PC{pc:04}/Battle00/Asset{i}.Asset{i}:{kind}" for pc in range(4) for i in range(30)]
            records += ["Function /Script/EndGame.EndDataObjectPartyEntryBlueprint:GetFlag",
                        "Function /Script/EndGame.EndDataObjectPartyEntryBlueprint:SetFlag"]
            dump.write_text("".join(f"[{i+1:08X}] {line} [n: 0]\n" for i, line in enumerate(records)))
            report, plan = analyze(root, dump)
            d = report["data_discovery"]
            identities = [r for r in plan if r[0] == "data_object"]
            self.assertEqual([r[1] for r in identities[:5]], list(PRIORITY))
            self.assertNotIn("AnimNotify_FalsePositive", d["declared_owners"])
            self.assertFalse(any(r[0] == "data_scalar" for r in plan))
            for kind in OVERRIDES:
                selected = [r[2] for r in identities if r[1] == kind]
                self.assertEqual(len(selected), 8)
                self.assertEqual(len({p.split("/")[4] for p in selected}), 4)
                self.assertIn(("data_struct", kind, "OverrideParameters", "FEndCameraOverrideParam"), plan)
            for kind in PRIORITY:
                self.assertEqual(len(d["priority_storage"][kind]["chain"]), 5)
                self.assertIn(("data_storage", kind, "RowMap", "UEndDataObject|TMap<FName, FUnknownRow>"), plan)
                self.assertIn(("data_read", kind, "RowCount", "UEndDataObject|int32"), plan)
            self.assertIn(("data_accessor", "Function", "/Script/EndGame.EndDataObjectPartyEntryBlueprint:GetFlag", "-"), plan)
            self.assertFalse(any(r[0] == "data_accessor" and r[2].endswith(":SetFlag") for r in plan))
            self.assertTrue(all(not f["runtime_call_allowed"] for f in d["accessor_candidates"]))
            self.assertLessEqual(d["plan_rows"], 128)


if __name__ == "__main__":
    unittest.main()

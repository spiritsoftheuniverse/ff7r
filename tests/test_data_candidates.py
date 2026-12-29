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


if __name__ == "__main__":
    unittest.main()

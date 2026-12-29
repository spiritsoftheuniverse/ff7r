import sys
import tempfile
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from parse_sdk import ACTOR, analyze


class SDKTest(unittest.TestCase):
    def test_exact_generator_shapes_and_dump(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Engine.hpp").write_text("""class APlayerCameraManager
{
    float BlendTimeToGo; // 0x0004 (size: 0x4)
    void SetViewTargetWithBlend(class AActor* Target, float BlendTime);
};
class AEndPlayerCameraManager : public APlayerCameraManager
{
    float SwitchInterpolationSpeed;
    char padding_0[0x4];
}; // Size: 0x10
class UCameraComponent
{
    float FieldOfView;
    uint8 bEnableCameraLag : 1;
    class UObject* CameraObject;
};
""", encoding="utf-16")
            obj = root / "objects.txt"
            obj.write_text(f"[0000000000000001] CameraActor {ACTOR} [n: 1] [c: 0000000000000010] [or: 0000000000000011]\n"
                           f"[0000000000000002] CameraComponent {ACTOR}.CameraComponent [n: 2] [c: 0000000000000010] [or: 0000000000000001]\n"
                           "[0000000000000003] Function /Script/Engine.PlayerCameraManager:SetViewTargetWithBlend [n: 3] [c: 0000000000000010] [or: 0000000000000011]\n"
                           "[0000000000000004] FloatProperty /Script/Engine.PlayerCameraManager:SetViewTargetWithBlend:BlendTime [o: 4] [n: 3] [c: 0000000000000010] [owr: 0000000000000003]\n",
                           encoding="utf-8")
            report, plan = analyze(root, obj)
            self.assertEqual(report["header_class_count"], 3)
            self.assertEqual(len(report["targets"]["EndPlayerCameraManager"]["chain"]), 2)
            self.assertIn(("field", "manager", "EndPlayerCameraManager", "BlendTimeToGo"), plan)
            self.assertIn(("field", "camera_component", "CameraComponent", "bEnableCameraLag"), plan)
            self.assertNotIn(("field", "camera_component", "CameraComponent", "CameraObject"), plan)
            self.assertIn(("object", "camera_component", "CameraComponent", ACTOR + ".CameraComponent"), plan)
            self.assertEqual(len(report["function_paths"]), 1)
            self.assertEqual(len(report["dump_properties"]), 1)
            self.assertNotIn("0000000000000001", str(report))


if __name__ == "__main__":
    unittest.main()

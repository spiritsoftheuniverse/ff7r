"""Prepare the fingerprint-validated native probe template for deployment."""
import argparse
from pathlib import Path
from native_trace import validate_disk, write_config
from native_probe_specs import PROFILES

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--exe", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--switch-speed", type=int, choices=range(1, 9), default=1)
    a = p.parse_args()
    validate_disk(a.exe, profile="unified")
    dest = Path(a.out)
    write_config(dest, dest.parent / "unused.jsonl", 65536,
                 PROFILES["unified"], profile="unified")
    lines = dest.read_text(encoding="utf-8").splitlines()
    dest.write_text("\n".join(x for x in lines if not x.startswith("output=")) + f"\nswitch_speed={a.switch_speed}\n",
                    encoding="utf-8")

if __name__ == "__main__":
    main()

"""Build and invoke the .NET ETL extraction utility (TraceEvent based)."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PROJECT_DIR = Path(__file__).resolve().parent / "EtlExtractor"
PROJECT = PROJECT_DIR / "EtlExtractor.csproj"
DLL_CANDIDATES = [
    PROJECT_DIR / "bin" / "Release" / "net10.0" / "EtlExtractor.dll",
    PROJECT_DIR / "bin" / "Debug" / "net10.0" / "EtlExtractor.dll",
]


def find_dotnet() -> str | None:
    for name in ("dotnet.exe", "dotnet"):
        from shutil import which
        p = which(name)
        if p:
            return p
    return None


def ensure_built(force: bool = False) -> tuple[bool, str, float]:
    """Build the extractor if the DLL is missing or older than its sources."""
    dotnet = find_dotnet()
    if not dotnet:
        return False, "dotnet SDK not found on PATH", 0.0
    srcs = [PROJECT, PROJECT_DIR / "Program.cs"]
    newest_src = max((p.stat().st_mtime for p in srcs if p.exists()), default=0)
    dll = next((p for p in DLL_CANDIDATES if p.exists()), None)
    if dll and not force and dll.stat().st_mtime >= newest_src:
        return True, str(dll), 0.0
    t0 = time.perf_counter()
    try:
        r = subprocess.run(
            [dotnet, "build", str(PROJECT), "-c", "Release", "-v", "q", "--nologo"],
            cwd=str(PROJECT_DIR), capture_output=True, text=True, timeout=240, check=False,
        )
    except Exception as e:
        return False, f"dotnet build failed: {type(e).__name__}: {e}", time.perf_counter() - t0
    elapsed = time.perf_counter() - t0
    dll = next((p for p in DLL_CANDIDATES if p.exists()), None)
    if r.returncode != 0 or not dll:
        tail = ((r.stdout or "") + "\n" + (r.stderr or ""))[-2000:]
        return False, f"dotnet build failed ({r.returncode}): {tail}", elapsed
    return True, str(dll), elapsed


def extract(etl_path: str | os.PathLike, events_path: str | os.PathLike, meta_path: str | os.PathLike,
            pid: int, since_utc_ns: int, until_utc_ns: int, timeout: int = 1200) -> dict:
    """Run the extractor offline.  Returns a status dict (never raises)."""
    result = {"ok": False, "etl": str(etl_path), "events": str(events_path), "meta": str(meta_path)}
    etl = Path(etl_path)
    if not etl.exists() or etl.stat().st_size == 0:
        result["error"] = "etl_missing_or_empty"
        return result
    built, info, build_s = ensure_built()
    result["build_seconds"] = round(build_s, 2)
    if not built:
        result["error"] = info
        return result
    dll = info
    dotnet = find_dotnet()
    cmd = [dotnet, dll, "--etl", str(etl), "--out", str(events_path), "--meta", str(meta_path),
           "--pid", str(pid), "--since-utc-ns", str(since_utc_ns), "--until-utc-ns", str(until_utc_ns)]
    t0 = time.perf_counter()
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
    except Exception as e:
        result["error"] = f"extractor failed: {type(e).__name__}: {e}"
        return result
    result["seconds"] = round(time.perf_counter() - t0, 2)
    result["returncode"] = r.returncode
    result["stdout"] = (r.stdout or "")[-2000:]
    result["stderr"] = (r.stderr or "")[-2000:]
    if r.returncode != 0:
        result["error"] = f"extractor exit code {r.returncode}"
        return result
    meta = {}
    try:
        meta = json.loads(Path(meta_path).read_text(encoding="utf-8"))
    except Exception:
        pass
    result["ok"] = True
    result["counts"] = meta.get("counts", {})
    result["events_lost"] = meta.get("events_lost")
    result["stack_coverage"] = meta.get("stack_coverage")
    result["events_written"] = meta.get("events_written")
    result["meta"] = meta
    return result

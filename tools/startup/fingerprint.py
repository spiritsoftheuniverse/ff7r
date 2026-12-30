"""Installed executable fingerprint and environment snapshot helpers.

Hashing happens before launch or after collection stops, never during startup.
"""
from __future__ import annotations

import hashlib
import os
import platform
import shutil
import socket
import struct
import subprocess
from pathlib import Path

DEFAULT_EXE = Path(r"F:\SteamLibrary\steamapps\common\FINAL FANTASY VII REBIRTH\End\Binaries\Win64\ff7rebirth_.exe")
DEFAULT_STEAM_URI = "steam://rungameid/2909400"

# Pinned fingerprint of the locally installed executable.  A mismatch is
# reported and never silently accepted for native instrumentation.
PINNED_SHA256 = "752807180c4ed919667ff0ec163046410187e873888dd75248e78aaa72e363dc"
PINNED_PE_TIMESTAMP = 0x6A16CED2
PINNED_PE_SIZE = 0x99D9000
PINNED_IMAGE_FILE_SIZE = 124317952


def sha256_file(path: str | os.PathLike, chunk: int = 8 * 1024 * 1024) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(chunk)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def pe_header_fields(path: str | os.PathLike) -> dict:
    with open(path, "rb") as f:
        head = f.read(4096)
        size = os.fstat(f.fileno()).st_size
        pe = struct.unpack_from("<I", head, 0x3C)[0]
        timestamp, = struct.unpack_from("<I", head, pe + 8)
        opt = pe + 24
        image_size, = struct.unpack_from("<I", head, opt + 56)
    return {"file_size": size, "pe_timestamp": timestamp, "image_size": image_size}


def fingerprint(path: str | os.PathLike) -> dict:
    path = Path(path)
    fields = pe_header_fields(path)
    fields["sha256"] = sha256_file(path)
    fields["matches_pinned"] = (
        fields["sha256"] == PINNED_SHA256
        and fields["pe_timestamp"] == PINNED_PE_TIMESTAMP
        and fields["image_size"] == PINNED_PE_SIZE
    )
    fields["pinned"] = {
        "sha256": PINNED_SHA256,
        "pe_timestamp": PINNED_PE_TIMESTAMP,
        "image_size": PINNED_PE_SIZE,
    }
    return fields


def is_admin() -> bool:
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _run(cmd: list[str], timeout: int = 20) -> str | None:
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
        return (r.stdout or "").strip() or None
    except Exception:
        return None


def environment_snapshot() -> dict:
    env = {
        "os": platform.platform(),
        "os_version": platform.version(),
        "hostname": socket.gethostname(),
        "python": platform.python_version(),
        "admin": is_admin(),
    }
    try:
        total = os.cpu_count()
        env["logical_cpus"] = total
    except Exception:
        pass
    # Memory (global status via ctypes; best-effort).
    try:
        import ctypes

        class MEMORYSTATUSEX(ctypes.Structure):
            _fields_ = [("dwLength", ctypes.c_ulong), ("dwMemoryLoad", ctypes.c_ulong),
                        ("ullTotalPhys", ctypes.c_ulonglong), ("ullAvailPhys", ctypes.c_ulonglong),
                        ("ullTotalPageFile", ctypes.c_ulonglong), ("ullAvailPageFile", ctypes.c_ulonglong),
                        ("ullTotalVirtual", ctypes.c_ulonglong), ("ullAvailVirtual", ctypes.c_ulonglong),
                        ("ullAvailExtendedVirtual", ctypes.c_ulonglong)]

        st = MEMORYSTATUSEX()
        st.dwLength = ctypes.sizeof(st)
        if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(st)):
            env["ram_total_gb"] = round(st.ullTotalPhys / (1024 ** 3), 2)
            env["ram_available_gb"] = round(st.ullAvailPhys / (1024 ** 3), 2)
    except Exception:
        pass
    # GPU/adapter info via CIM (best-effort, bounded).
    out = _run(["powershell", "-NoProfile", "-Command",
                "Get-CimInstance Win32_VideoController | Select-Object Name,DriverVersion,CurrentHorizontalResolution,CurrentVerticalResolution | ConvertTo-Json -Compress"])
    if out:
        env["gpu_raw"] = out[:2000]
    # Storage device for the game volume (best-effort).
    try:
        exe_root = DEFAULT_EXE.drive or "C:"
        out = _run(["powershell", "-NoProfile", "-Command",
                    f"$p=Get-Partition -DriveLetter '{exe_root[0]}' -ErrorAction SilentlyContinue; if($p){{ $d=Get-Disk -Number $p.DiskNumber; [pscustomobject]@{{model=$d.Model;bus=$d.BusType;media=$d.MediaType}} | ConvertTo-Json -Compress }}"])
        if out:
            env["storage_raw"] = out[:1000]
    except Exception:
        pass
    try:
        usage = shutil.disk_usage(str(DEFAULT_EXE.parent))
        env["volume_free_gb"] = round(usage.free / (1024 ** 3), 2)
        env["volume_total_gb"] = round(usage.total / (1024 ** 3), 2)
    except Exception:
        pass
    return env

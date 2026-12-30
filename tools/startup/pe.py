"""Minimal x64 PE image reader: sections, exception-directory function ranges.

Uses only the standard library.  Used offline after capture (PE analysis is never
performed while Rebirth is starting).
"""
from __future__ import annotations

import bisect
import struct
from pathlib import Path

MAX_IMAGE = 512 * 1024 * 1024


class PEError(ValueError):
    pass


class PEFile:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.data = self.path.read_bytes()
        if len(self.data) > MAX_IMAGE:
            raise PEError("PE larger than 512 MiB")
        if len(self.data) < 64 or self.data[:2] != b"MZ":
            raise PEError("invalid MZ header")
        pe, = struct.unpack_from("<I", self.data, 0x3C)
        if pe + 24 > len(self.data) or self.data[pe:pe + 4] != b"PE\0\0":
            raise PEError("invalid PE signature")
        machine, count, self.timestamp, _, _, opt_size, _ = struct.unpack_from("<HHIIIHH", self.data, pe + 4)
        if machine != 0x8664:
            raise PEError("not x86-64")
        opt = pe + 24
        if opt_size < 144 or struct.unpack_from("<H", self.data, opt)[0] != 0x20B:
            raise PEError("not PE32+")
        self.preferred_base, = struct.unpack_from("<Q", self.data, opt + 24)
        self.size = struct.unpack_from("<I", self.data, opt + 56)[0]
        self.entry_point_rva = struct.unpack_from("<I", self.data, opt + 16)[0]
        self.checksum = struct.unpack_from("<I", self.data, opt + 64)[0]
        self.sections = []
        for i in range(count):
            at = opt + opt_size + 40 * i
            if at + 40 > len(self.data):
                raise PEError("truncated section table")
            name, virtual, rva, raw, offset = struct.unpack_from("<8sIIII", self.data, at)
            flags, = struct.unpack_from("<I", self.data, at + 36)
            if offset + raw > len(self.data) or rva + max(virtual, raw) > self.size:
                raise PEError("section outside image")
            self.sections.append({
                "name": name.rstrip(b"\0").decode("ascii", "replace"),
                "rva": rva, "virtual_size": virtual, "raw_size": raw,
                "raw_offset": offset, "flags": flags,
                "executable": bool(flags & 0x20000000),
                "readable": bool(flags & 0x40000000),
            })
        self.directories = []
        ndirs, = struct.unpack_from("<I", self.data, opt + 108)
        for i in range(min(ndirs, 16)):
            at = opt + 112 + i * 8
            if at + 8 <= len(self.data):
                self.directories.append(struct.unpack_from("<II", self.data, at))
            else:
                self.directories.append((0, 0))

        # .pdata gives authoritative runtime-function boundaries for x64.
        self.functions: list[tuple[int, int]] = []
        if len(self.directories) > 3:
            pdata_rva, pdata_len = self.directories[3]
            if pdata_rva and 0 < pdata_len <= 16 * 1024 * 1024 and pdata_len % 12 == 0:
                try:
                    raw = self.read(pdata_rva, pdata_len)
                except PEError:
                    raw = b""
                for start, end, _unwind in struct.iter_unpack("<III", raw):
                    if start < end and self.executable(start) and self.executable(end - 1):
                        self.functions.append((start, end))
        self.functions.sort()
        self.function_starts = [f[0] for f in self.functions]

    # -- address translation -------------------------------------------------
    def section(self, rva: int, n: int = 1):
        for s in self.sections:
            if s["rva"] <= rva and rva + n <= s["rva"] + max(s["virtual_size"], s["raw_size"]):
                return s
        return None

    def executable(self, rva: int) -> bool:
        s = self.section(rva)
        return bool(s and s["executable"])

    def read(self, rva: int, n: int) -> bytes:
        s = self.section(rva, n)
        if s is None:
            raise PEError(f"unmapped RVA {rva:#x} length {n}")
        delta = rva - s["rva"]
        if delta + n > s["raw_size"]:
            raise PEError(f"RVA {rva:#x} length {n} not backed by raw data")
        off = s["raw_offset"] + delta
        return self.data[off:off + n]

    def bytes_at(self, rva: int, n: int) -> bytes | None:
        try:
            return self.read(rva, n)
        except PEError:
            return None

    def function_of(self, rva: int) -> tuple[int, int] | None:
        i = bisect.bisect_right(self.function_starts, rva) - 1
        if i >= 0 and self.functions[i][0] <= rva < self.functions[i][1]:
            return self.functions[i]
        return None

    def describe(self) -> dict:
        return {
            "size": len(self.data),
            "pe_timestamp": self.timestamp,
            "image_size": self.size,
            "preferred_base": self.preferred_base,
            "entry_point_rva": self.entry_point_rva,
            "sections": [{"name": s["name"], "rva": s["rva"], "size": max(s["virtual_size"], s["raw_size"]),
                          "executable": s["executable"]} for s in self.sections],
            "functions_total": len(self.functions),
        }

"""Optional external window observer for the black-screen interval.

Uses GDI BitBlt/PrintWindow (a supported Windows capture mechanism, no game hooks,
no full-resolution frame readback) at ~4 Hz.  Each frame is downsampled to a tiny
64x36 grid before computing luminance statistics, so only a few kilobytes per
second are processed and nothing is retained unless --keep-thumbnails is set.
"""
from __future__ import annotations

import ctypes
from ctypes import wintypes
import json
import struct
import threading
import time
import zlib
from pathlib import Path

from .schema import QPC_FREQ, QpcToUtc, qpc_now

_user32 = ctypes.WinDLL("user32", use_last_error=True)
_gdi32 = ctypes.WinDLL("gdi32", use_last_error=True)

SRCCOPY = 0x00CC0020
CAPTUREBLT = 0x40000000
DIB_RGB_COLORS = 0
BI_RGB = 0
HALFTONE = 4
PW_RENDERFULLCONTENT = 0x00000002

GRID_W = 64
GRID_H = 36
NEAR_BLACK_LUMA = 16.0
NONBLACK_MEAN_LUMA = 2.0
NONBLACK_FRACTION = 0.02
NONBLACK_NEAR_BLACK_MAX = 98.0


class RECT(ctypes.Structure):
    _fields_ = [("left", wintypes.LONG), ("top", wintypes.LONG), ("right", wintypes.LONG), ("bottom", wintypes.LONG)]


class BITMAPINFOHEADER(ctypes.Structure):
    _fields_ = [
        ("biSize", wintypes.DWORD), ("biWidth", wintypes.LONG), ("biHeight", wintypes.LONG),
        ("biPlanes", wintypes.WORD), ("biBitCount", wintypes.WORD), ("biCompression", wintypes.DWORD),
        ("biSizeImage", wintypes.DWORD), ("biXPelsPerMeter", wintypes.LONG), ("biYPelsPerMeter", wintypes.LONG),
        ("biClrUsed", wintypes.DWORD), ("biClrImportant", wintypes.DWORD),
    ]


class BITMAPINFO(ctypes.Structure):
    _fields_ = [("bmiHeader", BITMAPINFOHEADER), ("bmiColors", wintypes.DWORD * 3)]


_user32.GetDC.argtypes = [wintypes.HWND]
_user32.GetDC.restype = wintypes.HDC
_user32.ReleaseDC.argtypes = [wintypes.HWND, wintypes.HDC]
_user32.ReleaseDC.restype = ctypes.c_int
_user32.GetClientRect.argtypes = [wintypes.HWND, ctypes.POINTER(RECT)]
_user32.GetClientRect.restype = wintypes.BOOL
_user32.GetWindowRect.argtypes = [wintypes.HWND, ctypes.POINTER(RECT)]
_user32.GetWindowRect.restype = wintypes.BOOL
_user32.ClientToScreen.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.POINT)]
_user32.ClientToScreen.restype = wintypes.BOOL
_user32.IsWindowVisible.argtypes = [wintypes.HWND]
_user32.IsWindowVisible.restype = wintypes.BOOL
_user32.IsIconic.argtypes = [wintypes.HWND]
_user32.IsIconic.restype = wintypes.BOOL
_user32.GetForegroundWindow.restype = wintypes.HWND
_user32.GetWindowTextW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
_user32.GetWindowTextW.restype = ctypes.c_int
_user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
_user32.GetWindowThreadProcessId.restype = wintypes.DWORD
_user32.PrintWindow.argtypes = [wintypes.HWND, wintypes.HDC, wintypes.UINT]
_user32.PrintWindow.restype = wintypes.BOOL
_gdi32.CreateCompatibleDC.argtypes = [wintypes.HDC]
_gdi32.CreateCompatibleDC.restype = wintypes.HDC
_gdi32.CreateCompatibleBitmap.argtypes = [wintypes.HDC, ctypes.c_int, ctypes.c_int]
_gdi32.CreateCompatibleBitmap.restype = wintypes.HBITMAP
_gdi32.SelectObject.argtypes = [wintypes.HDC, wintypes.HGDIOBJ]
_gdi32.SelectObject.restype = wintypes.HGDIOBJ
_gdi32.DeleteObject.argtypes = [wintypes.HGDIOBJ]
_gdi32.DeleteObject.restype = wintypes.BOOL
_gdi32.DeleteDC.argtypes = [wintypes.HDC]
_gdi32.DeleteDC.restype = wintypes.BOOL
_gdi32.BitBlt.argtypes = [wintypes.HDC, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
                          wintypes.HDC, ctypes.c_int, ctypes.c_int, wintypes.DWORD]
_gdi32.BitBlt.restype = wintypes.BOOL
_gdi32.StretchBlt.argtypes = [wintypes.HDC, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
                              wintypes.HDC, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int, wintypes.DWORD]
_gdi32.StretchBlt.restype = wintypes.BOOL
_gdi32.SetStretchBltMode.argtypes = [wintypes.HDC, ctypes.c_int]
_gdi32.SetStretchBltMode.restype = ctypes.c_int
_gdi32.GetDIBits.argtypes = [wintypes.HDC, wintypes.HBITMAP, wintypes.UINT, wintypes.UINT,
                             ctypes.c_void_p, ctypes.POINTER(BITMAPINFO), wintypes.UINT]
_gdi32.GetDIBits.restype = ctypes.c_int

_ENUMWNDPROC = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
_user32.EnumWindows.argtypes = [_ENUMWNDPROC, wintypes.LPARAM]
_user32.EnumWindows.restype = wintypes.BOOL


def enum_windows_for_pid(pid: int) -> list[dict]:
    found = []

    def cb(hwnd, lparam):
        try:
            p = wintypes.DWORD(0)
            _user32.GetWindowThreadProcessId(hwnd, ctypes.byref(p))
            if p.value != pid:
                return True
            r = RECT()
            if not _user32.GetWindowRect(hwnd, ctypes.byref(r)):
                return True
            w, h = r.right - r.left, r.bottom - r.top
            if w <= 0 or h <= 0:
                return True
            title_buf = ctypes.create_unicode_buffer(256)
            _user32.GetWindowTextW(hwnd, title_buf, 256)
            visible = bool(_user32.IsWindowVisible(hwnd))
            iconic = bool(_user32.IsIconic(hwnd))
            cr = RECT()
            _user32.GetClientRect(hwnd, ctypes.byref(cr))
            tid = _user32.GetWindowThreadProcessId(hwnd, None)
            found.append({
                "hwnd": int(hwnd), "visible": visible, "iconic": iconic,
                "title": title_buf.value, "area": max(0, w * h),
                "rect": [int(r.left), int(r.top), int(r.right), int(r.bottom)],
                "client": [int(cr.left), int(cr.top), int(cr.right), int(cr.bottom)],
                "owner_tid": int(tid), "owner_pid": int(p.value),
            })
        except Exception:
            pass
        return True

    try:
        _user32.EnumWindows(_ENUMWNDPROC(cb), 0)
    except Exception:
        pass
    return found


def pick_main_window(windows: list[dict]) -> dict | None:
    cands = [w for w in windows if w["visible"] and not w["iconic"] and w["area"] > 0]
    if not cands:
        cands = [w for w in windows if w["area"] > 0]
    if not cands:
        return None
    return max(cands, key=lambda w: (w["area"], len(w["title"])))


def _capture_grid(hwnd: int, region: tuple[int, int, int, int], method: str, buf: ctypes.Array) -> bytes | None:
    """Capture `region` (screen coords) into a 64x36 BGRA grid; returns bytes or None."""
    left, top, width, height = region
    if width <= 0 or height <= 0:
        return None
    screen = _user32.GetDC(None)
    if not screen:
        return None
    src_dc = None
    mem_dc = None
    bmp = None
    old = None
    try:
        if method == "printwindow":
            src_dc = _user32.GetDC(hwnd)
            if not src_dc:
                return None
        mem_dc = _gdi32.CreateCompatibleDC(screen)
        bmp = _gdi32.CreateCompatibleBitmap(screen, GRID_W, GRID_H)
        if not mem_dc or not bmp:
            return None
        old = _gdi32.SelectObject(mem_dc, bmp)
        _gdi32.SetStretchBltMode(mem_dc, HALFTONE)
        if method == "printwindow":
            # Capture the whole window full-content, then stretch its client area.
            wr = RECT()
            cr = RECT()
            if not _user32.GetWindowRect(hwnd, ctypes.byref(wr)) or not _user32.GetClientRect(hwnd, ctypes.byref(cr)):
                return None
            ww, wh = wr.right - wr.left, wr.bottom - wr.top
            if ww <= 0 or wh <= 0:
                return None
            full_dc = _gdi32.CreateCompatibleDC(screen)
            full_bmp = _gdi32.CreateCompatibleBitmap(screen, ww, wh)
            if not full_dc or not full_bmp:
                return None
            old_full = _gdi32.SelectObject(full_dc, full_bmp)
            try:
                ok = _user32.PrintWindow(hwnd, full_dc, PW_RENDERFULLCONTENT)
                if not ok:
                    ok = _user32.PrintWindow(hwnd, full_dc, 0)
                if not ok:
                    return None
                # client origin in window coordinates (approx via screen coords)
                pt = wintypes.POINT(0, 0)
                _user32.ClientToScreen(hwnd, ctypes.byref(pt))
                cx = max(0, min(ww - 1, pt.x - wr.left))
                cy = max(0, min(wh - 1, pt.y - wr.top))
                cw = max(1, min(ww - cx, width))
                ch = max(1, min(wh - cy, height))
                if not _gdi32.StretchBlt(mem_dc, 0, 0, GRID_W, GRID_H, full_dc, cx, cy, cw, ch, SRCCOPY):
                    return None
            finally:
                if old_full:
                    _gdi32.SelectObject(full_dc, old_full)
                if full_bmp:
                    _gdi32.DeleteObject(full_bmp)
                if full_dc:
                    _gdi32.DeleteDC(full_dc)
        else:
            if not _gdi32.BitBlt(mem_dc, 0, 0, GRID_W, GRID_H, screen, left, top, width, height, SRCCOPY | CAPTUREBLT):
                # BitBlt to small dc with implicit stretch is not valid; use StretchBlt
                return None
        bi = BITMAPINFO()
        bi.bmiHeader.biSize = ctypes.sizeof(BITMAPINFOHEADER)
        bi.bmiHeader.biWidth = GRID_W
        bi.bmiHeader.biHeight = -GRID_H
        bi.bmiHeader.biPlanes = 1
        bi.bmiHeader.biBitCount = 32
        bi.bmiHeader.biCompression = BI_RGB
        lines = _gdi32.GetDIBits(mem_dc, bmp, 0, GRID_H, buf, ctypes.byref(bi), DIB_RGB_COLORS)
        if lines != GRID_H:
            return None
        return bytes(buf)
    finally:
        if old:
            _gdi32.SelectObject(mem_dc, old)
        if bmp:
            _gdi32.DeleteObject(bmp)
        if mem_dc:
            _gdi32.DeleteDC(mem_dc)
        if src_dc:
            _user32.ReleaseDC(hwnd, src_dc)
        _user32.ReleaseDC(None, screen)


def _capture_screen_stretched(region: tuple[int, int, int, int], buf: ctypes.Array) -> bytes | None:
    left, top, width, height = region
    if width <= 0 or height <= 0:
        return None
    screen = _user32.GetDC(None)
    if not screen:
        return None
    mem_dc = _gdi32.CreateCompatibleDC(screen)
    bmp = _gdi32.CreateCompatibleBitmap(screen, GRID_W, GRID_H)
    if not mem_dc or not bmp:
        if bmp:
            _gdi32.DeleteObject(bmp)
        if mem_dc:
            _gdi32.DeleteDC(mem_dc)
        _user32.ReleaseDC(None, screen)
        return None
    old = _gdi32.SelectObject(mem_dc, bmp)
    try:
        _gdi32.SetStretchBltMode(mem_dc, HALFTONE)
        if not _gdi32.StretchBlt(mem_dc, 0, 0, GRID_W, GRID_H, screen, left, top, width, height, SRCCOPY | CAPTUREBLT):
            return None
        bi = BITMAPINFO()
        bi.bmiHeader.biSize = ctypes.sizeof(BITMAPINFOHEADER)
        bi.bmiHeader.biWidth = GRID_W
        bi.bmiHeader.biHeight = -GRID_H
        bi.bmiHeader.biPlanes = 1
        bi.bmiHeader.biBitCount = 32
        bi.bmiHeader.biCompression = BI_RGB
        if _gdi32.GetDIBits(mem_dc, bmp, 0, GRID_H, buf, ctypes.byref(bi), DIB_RGB_COLORS) != GRID_H:
            return None
        return bytes(buf)
    finally:
        _gdi32.SelectObject(mem_dc, old)
        _gdi32.DeleteObject(bmp)
        _gdi32.DeleteDC(mem_dc)
        _user32.ReleaseDC(None, screen)


def _luma_stats(raw: bytes, prev: bytes | None) -> tuple[list[float], float, float, float]:
    lumas = []
    total = 0.0
    near = 0
    diff_sum = 0.0
    n = GRID_W * GRID_H
    for i in range(n):
        b, g, r = raw[i * 4], raw[i * 4 + 1], raw[i * 4 + 2]
        y = 0.2126 * r + 0.7152 * g + 0.0722 * b
        lumas.append(y)
        total += y
        if y < NEAR_BLACK_LUMA:
            near += 1
        if prev is not None:
            pb, pg, pr = prev[i * 4], prev[i * 4 + 1], prev[i * 4 + 2]
            py = 0.2126 * pr + 0.7152 * pg + 0.0722 * pb
            diff_sum += abs(y - py)
    mean = total / n
    near_pct = 100.0 * near / n
    diff = (diff_sum / n) if prev is not None else 0.0
    return lumas, mean, near_pct, diff


def _write_png(path: Path, raw: bytes, w: int = GRID_W, h: int = GRID_H) -> bool:
    try:
        rows = []
        for y in range(h):
            row = bytearray([0])
            for x in range(w):
                i = (y * w + x) * 4
                row += bytes((raw[i + 2], raw[i + 1], raw[i], 255))
            rows.append(bytes(row))
        def chunk(tag, data):
            return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)
        png = b"\x89PNG\r\n\x1a\n"
        png += chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 6, 0, 0, 0))
        png += chunk(b"IDAT", zlib.compress(b"".join(rows), 9))
        png += chunk(b"IEND", b"")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(png)
        return True
    except Exception:
        return False


class WindowObserver(threading.Thread):
    def __init__(self, pid: int, timeline_path: Path, clock: QpcToUtc, summary_path: Path | None = None,
                 interval_ms: int = 250, window_poll_ms: int = 50, keep_thumbnails: bool = False,
                 thumbnail_dir: Path | None = None):
        super().__init__(name="startup-window-observer", daemon=True)
        self.pid = pid
        self.timeline_path = Path(timeline_path)
        self.summary_path = Path(summary_path) if summary_path else None
        self.clock = clock
        self.interval_s = max(0.1, interval_ms / 1000.0)
        self.window_poll_s = max(0.02, window_poll_ms / 1000.0)
        self.keep_thumbnails = keep_thumbnails
        self.thumbnail_dir = thumbnail_dir
        self.stop_event = threading.Event()
        self.samples = 0
        self.capture_ok = 0
        self.capture_failures = 0
        self.capture_methods: dict[str, int] = {}
        self.method_errors: dict[str, int] = {}
        self.max_lag_ms = 0.0
        self.first_frame_utc_ns = None
        self.last_frame_utc_ns = None
        self.notes: list[str] = []
        self._window = None
        self._window_events = 0
        self.owner_pid_mismatches = 0

    def _write(self, f, rec):
        f.write(json.dumps(rec, separators=(",", ":")) + "\n")
        f.flush()

    def run(self):
        pf = open(self.timeline_path, "a", encoding="utf-8", newline="\n")
        buf = (ctypes.c_ubyte * (GRID_W * GRID_H * 4))()
        prev = None
        seq = 0
        nonblack_streak = 0
        stable_streak = 0
        saved = set()
        last_poll = 0.0
        last_capture = 0.0
        next_capture = time.perf_counter()
        next_poll = time.perf_counter()
        last_window_json = None
        try:
            while not self.stop_event.is_set():
                nowp = time.perf_counter()
                if nowp >= next_poll:
                    next_poll = nowp + self.window_poll_s
                    wins = enum_windows_for_pid(self.pid)
                    main = pick_main_window(wins)
                    key = json.dumps(main, sort_keys=True) if main else None
                    if key != last_window_json:
                        last_window_json = key
                        q = qpc_now()
                        rec = {
                            "cls": "window", "seq": seq, "qpc": q, "qpc_freq": QPC_FREQ,
                            "utc_ns": self.clock.to_utc_ns(q),
                            "event": "window_found" if main else "window_absent",
                            "window": main, "candidates": len(wins),
                            "uncertainty_ms": self.window_poll_s * 1000.0,
                        }
                        seq += 1
                        self._write(pf, rec)
                        self._window = main
                        self._window_events += 1
                    else:
                        self._window = main
                nowp = time.perf_counter()
                if nowp >= next_capture:
                    lag = max(0.0, (nowp - next_capture) * 1000.0)
                    self.max_lag_ms = max(self.max_lag_ms, lag)
                    next_capture = nowp + self.interval_s
                    main = self._window
                    q = qpc_now()
                    utc = self.clock.to_utc_ns(q)
                    rec = {
                        "cls": "frame", "seq": seq, "qpc": q, "qpc_freq": QPC_FREQ, "utc_ns": utc,
                        "interval_target_ms": self.interval_s * 1000.0, "schedule_lag_ms": round(lag, 2),
                    }
                    seq += 1
                    if not main:
                        rec.update({"capture_ok": False, "error": "no_window"})
                        self.capture_failures += 1
                        self._write(pf, rec)
                        continue
                    hwnd = main["hwnd"]
                    if main.get("iconic") or not main.get("visible"):
                        rec.update({"capture_ok": False, "error": "window_not_visible_or_minimized", "hwnd": hwnd})
                        self.capture_failures += 1
                        self._write(pf, rec)
                        continue
                    # Client region in screen coordinates.
                    cr = RECT()
                    if not _user32.GetClientRect(hwnd, ctypes.byref(cr)):
                        rec.update({"capture_ok": False, "error": "get_client_rect_failed", "hwnd": hwnd})
                        self.capture_failures += 1
                        self._write(pf, rec)
                        continue
                    cw, ch = cr.right - cr.left, cr.bottom - cr.top
                    pt = wintypes.POINT(0, 0)
                    if not _user32.ClientToScreen(hwnd, ctypes.byref(pt)):
                        rec.update({"capture_ok": False, "error": "client_to_screen_failed", "hwnd": hwnd})
                        self.capture_failures += 1
                        self._write(pf, rec)
                        continue
                    region = (int(pt.x), int(pt.y), int(cw), int(ch))
                    foreground = int(_user32.GetForegroundWindow() or 0) == hwnd
                    # Screen BitBlt of the window's client region (what is actually
                    # composed on screen, including DWM).  PrintWindow is deliberately
                    # not used: it sends WM_PRINT and blocked for ~20 s during a live
                    # Rebirth loading phase, and returned all-black for D3D content.
                    raw = None
                    errors = []
                    try:
                        raw = _capture_screen_stretched(region, buf)
                    except Exception as e:
                        errors.append(f"screen:{type(e).__name__}")
                        raw = None
                    if raw is None:
                        errors.append("screen:failed")
                    used = "screen_gdi_stretchblt" if raw is not None else None
                    if raw is None:
                        rec.update({"capture_ok": False, "error": "capture_failed", "errors": errors,
                                    "hwnd": hwnd, "region": list(region), "foreground": foreground})
                        self.capture_failures += 1
                        self._write(pf, rec)
                        continue
                    try:
                        lumas, mean, near_pct, diff = _luma_stats(raw, prev)
                    except Exception as e:
                        rec.update({"capture_ok": False, "error": f"stats:{type(e).__name__}"})
                        self.capture_failures += 1
                        self._write(pf, rec)
                        continue
                    rec.update({
                        "capture_ok": True, "method": used, "hwnd": hwnd, "owner_tid": main.get("owner_tid"),
                        "owner_pid": main.get("owner_pid"),
                        "region": list(region), "foreground": foreground,
                        "mean_luma": round(mean, 3), "near_black_pct": round(near_pct, 3),
                        "frame_diff": round(diff, 3),
                        "max_luma": round(max(lumas), 2),
                    })
                    if main.get("owner_pid") not in (None, self.pid):
                        self.owner_pid_mismatches += 1
                        rec["identity_mismatch"] = True
                    self.capture_ok += 1
                    self.capture_methods[used] = self.capture_methods.get(used, 0) + 1
                    self.first_frame_utc_ns = self.first_frame_utc_ns or utc
                    self.last_frame_utc_ns = utc
                    if self.keep_thumbnails and self.thumbnail_dir:
                        is_nonblack = mean > NONBLACK_MEAN_LUMA and near_pct < NONBLACK_NEAR_BLACK_MAX
                        if is_nonblack:
                            nonblack_streak += 1
                        else:
                            nonblack_streak = 0
                        # minimum diff threshold for "stable": 0.35 luma levels on 64x36
                        if is_nonblack and diff < 0.35:
                            stable_streak += 1
                        else:
                            stable_streak = 0
                        if is_nonblack and "first_nonblack" not in saved:
                            saved.add("first_nonblack")
                            if _write_png(self.thumbnail_dir / "first_nonblack.png", raw):
                                rec["thumbnail"] = "first_nonblack.png"
                        if nonblack_streak >= 2 and "sustained_nonblack" not in saved:
                            saved.add("sustained_nonblack")
                            if _write_png(self.thumbnail_dir / "sustained_nonblack.png", raw):
                                rec["thumbnail"] = "sustained_nonblack.png"
                        if stable_streak >= 4 and "stable_nonblack" not in saved:
                            saved.add("stable_nonblack")
                            if _write_png(self.thumbnail_dir / "stable_nonblack.png", raw):
                                rec["thumbnail"] = "stable_nonblack.png"
                    prev = raw
                    self._write(pf, rec)
                    self.samples += 1
                # Sleep until the next poll/capture deadline.
                wait = min(next_poll, next_capture) - time.perf_counter()
                if wait > 0:
                    self.stop_event.wait(wait)
        except Exception as e:  # pragma: no cover
            self.notes.append(f"observer_error:{type(e).__name__}:{e}")
        finally:
            pf.close()
            if self.summary_path:
                summary = {
                    "pid": self.pid,
                    "owner_pid_mismatches": self.owner_pid_mismatches,
                    "samples": self.samples,
                    "capture_ok": self.capture_ok,
                    "capture_failures": self.capture_failures,
                    "capture_methods": self.capture_methods,
                    "method_errors": self.method_errors,
                    "max_schedule_lag_ms": round(self.max_lag_ms, 2),
                    "target_interval_ms": self.interval_s * 1000.0,
                    "first_frame_utc_ns": self.first_frame_utc_ns,
                    "last_frame_utc_ns": self.last_frame_utc_ns,
                    "window_events": self._window_events,
                    "thumbnail_dir": str(self.thumbnail_dir) if (self.keep_thumbnails and self.thumbnail_dir) else None,
                    "capture_mechanism": "GDI StretchBlt from the screen DC of the window client rect, sampled at 64x36 (no PrintWindow, no Present hook)",
                    "notes": self.notes,
                    "thresholds": {"near_black_luma": NEAR_BLACK_LUMA,
                                   "nonblack_mean_luma": NONBLACK_MEAN_LUMA,
                                   "nonblack_near_black_max_pct": NONBLACK_NEAR_BLACK_MAX},
                    "limitations": [
                        "Screen capture may include an occluding window or lose content in exclusive fullscreen; 'foreground' is recorded per frame",
                        "PrintWindow was removed after a live run showed it blocking ~20 s and returning black for D3D content",
                    ],
                }
                try:
                    self.summary_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
                except OSError:
                    pass

    def stop(self, timeout: float = 3.0):
        self.stop_event.set()
        self.join(timeout)

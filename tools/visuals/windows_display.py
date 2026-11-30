#!/usr/bin/env python3
"""Windows display helpers: monitor targeting, console window chrome, launching.

The visualizer is a console application, so to live on the Dell it borrows the
classic console window: the frame is stripped, the window is moved onto the
chosen monitor, the font is enlarged, and the screen buffer is fitted so the
output never scrolls. The window keeps its taskbar entry and stays put until the
user closes it (Esc/q, Alt+F4 or the taskbar).
"""

from __future__ import annotations

import ctypes
import os
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional, Sequence, Tuple

IS_WINDOWS = os.name == "nt"

if IS_WINDOWS:  # pragma: no cover - platform specific
    from ctypes import wintypes

    _user32 = ctypes.windll.user32
    _kernel32 = ctypes.windll.kernel32

    # Keep 64-bit handles intact instead of truncating them to C ints.
    _kernel32.GetStdHandle.restype = ctypes.c_void_p
    _kernel32.GetConsoleWindow.restype = ctypes.c_void_p
    _user32.GetWindowLongW.restype = ctypes.c_long
    _user32.SetWindowPos.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_uint,
    ]
else:  # pragma: no cover
    wintypes = None  # type: ignore[assignment]
    _user32 = None
    _kernel32 = None


@dataclass(frozen=True)
class Monitor:
    index: int
    left: int
    top: int
    right: int
    bottom: int
    work: Tuple[int, int, int, int]
    primary: bool
    device: str
    name: str
    monitor_id: str

    @property
    def width(self) -> int:
        return max(0, self.right - self.left)

    @property
    def height(self) -> int:
        return max(0, self.bottom - self.top)

    @property
    def rect(self) -> Tuple[int, int, int, int]:
        """(left, top, right, bottom) in physical pixels."""
        return (self.left, self.top, self.right, self.bottom)

    @property
    def label(self) -> str:
        tag = "primary" if self.primary else "secondary"
        detail = self.name or ""
        if detail and detail.lower() not in ("generic pnp monitor", "generic monitor"):
            tag += f" · {detail}"
        return tag

    def describe(self) -> str:
        return (
            f"[{self.index}] {self.width}x{self.height} at ({self.left},{self.top}) "
            f"{self.label} · {self.device} · {self.monitor_id}"
        )

    @property
    def rect_arg(self) -> str:
        return f"{self.left},{self.top},{self.right},{self.bottom}"


def parse_rect(text: Optional[str]) -> Optional[Tuple[int, int, int, int]]:
    if not text:
        return None
    try:
        parts = [int(part.strip()) for part in text.split(",")]
    except (TypeError, ValueError):
        return None
    if len(parts) != 4 or parts[2] <= parts[0] or parts[3] <= parts[1]:
        return None
    return (parts[0], parts[1], parts[2], parts[3])


def is_dell(monitor: Monitor) -> bool:
    """Dell panels report EDID ids like ``MONITOR\\DELF135``."""
    identifier = f"{monitor.name} {monitor.monitor_id}".upper()
    return "DELL" in identifier or "MONITOR\\DEL" in identifier


def pick_monitor(monitors: Sequence[Monitor], spec: Optional[str] = None) -> Optional[Monitor]:
    """Resolve a monitor by spec: dell, secondary, primary, index or auto."""
    if not monitors:
        return None
    key = (spec or "auto").strip().lower()
    if key == "auto":
        for monitor in monitors:
            if is_dell(monitor):
                return monitor
        for monitor in monitors:
            if not monitor.primary:
                return monitor
        return monitors[0]
    if key == "dell":
        for monitor in monitors:
            if is_dell(monitor):
                return monitor
        return None
    if key == "secondary":
        for monitor in monitors:
            if not monitor.primary:
                return monitor
        return None
    if key == "primary":
        for monitor in monitors:
            if monitor.primary:
                return monitor
        return None
    if key.isdigit():
        index = int(key)
        for monitor in monitors:
            if monitor.index == index:
                return monitor
        return None
    return None


def _enum_monitors() -> List[Monitor]:
    if not IS_WINDOWS:
        return []

    class RECT(ctypes.Structure):
        _fields_ = [
            ("left", ctypes.c_long),
            ("top", ctypes.c_long),
            ("right", ctypes.c_long),
            ("bottom", ctypes.c_long),
        ]

    class MONITORINFOEXW(ctypes.Structure):
        _fields_ = [
            ("cbSize", ctypes.c_ulong),
            ("rcMonitor", RECT),
            ("rcWork", RECT),
            ("dwFlags", ctypes.c_ulong),
            ("szDevice", ctypes.c_wchar * 32),
        ]

    class DISPLAY_DEVICEW(ctypes.Structure):
        _fields_ = [
            ("cb", ctypes.c_ulong),
            ("DeviceName", ctypes.c_wchar * 32),
            ("DeviceString", ctypes.c_wchar * 128),
            ("StateFlags", ctypes.c_ulong),
            ("DeviceID", ctypes.c_wchar * 128),
            ("DeviceKey", ctypes.c_wchar * 128),
        ]

    proc_type = ctypes.WINFUNCTYPE(
        ctypes.c_int,
        wintypes.HMONITOR,
        wintypes.HDC,
        ctypes.POINTER(RECT),
        ctypes.c_ssize_t,
    )
    found: List[Monitor] = []

    def callback(hmon, hdc, rect_ptr, data):
        info = MONITORINFOEXW()
        info.cbSize = ctypes.sizeof(MONITORINFOEXW)
        if not _user32.GetMonitorInfoW(hmon, ctypes.byref(info)):
            return 1
        device_info = DISPLAY_DEVICEW()
        device_info.cb = ctypes.sizeof(DISPLAY_DEVICEW)
        _user32.EnumDisplayDevicesW(info.szDevice, 0, ctypes.byref(device_info), 0)
        rect = info.rcMonitor
        found.append(
            Monitor(
                index=len(found),
                left=rect.left,
                top=rect.top,
                right=rect.right,
                bottom=rect.bottom,
                work=(info.rcWork.left, info.rcWork.top, info.rcWork.right, info.rcWork.bottom),
                primary=bool(info.dwFlags & 1),
                device=info.szDevice,
                name=device_info.DeviceString,
                monitor_id=device_info.DeviceID,
            )
        )
        return 1

    _user32.EnumDisplayMonitors(None, None, proc_type(callback), 0)
    found.sort(key=lambda monitor: (monitor.left, monitor.top))
    return [
        Monitor(
            index=index,
            left=monitor.left,
            top=monitor.top,
            right=monitor.right,
            bottom=monitor.bottom,
            work=monitor.work,
            primary=monitor.primary,
            device=monitor.device,
            name=monitor.name,
            monitor_id=monitor.monitor_id,
        )
        for index, monitor in enumerate(found)
    ]


def list_monitors() -> List[Monitor]:
    return _enum_monitors()


def enable_dpi_awareness() -> None:
    """Make monitor rectangles and window moves use real pixels."""
    if not IS_WINDOWS:
        return
    try:
        _user32.SetProcessDpiAwarenessContext(ctypes.c_void_p(-4))  # PER_MONITOR_AWARE_V2
        return
    except Exception:  # noqa: BLE001
        pass
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(2)
    except Exception:  # noqa: BLE001
        pass


class Terminal:
    """Console output/input with optional placement on a monitor."""

    def __init__(
        self,
        rect: Optional[Tuple[int, int, int, int]] = None,
        font_size: int = 22,
        title: Optional[str] = None,
        chrome: bool = True,
        maximize: bool = True,
    ) -> None:
        self.rect = rect
        self.font_size = int(font_size)
        self.title = title
        self.chrome = bool(chrome) and IS_WINDOWS
        self.maximize = bool(maximize)
        self._stdout_handle = None
        self._stdin_handle = None
        self._old_out_mode = None
        self._old_in_mode = None
        self._windowed = False

    # -- lifecycle ------------------------------------------------------
    def __enter__(self) -> "Terminal":
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        except Exception:  # noqa: BLE001
            pass
        if IS_WINDOWS:
            self._stdout_handle = _kernel32.GetStdHandle(-11)
            self._stdin_handle = _kernel32.GetStdHandle(-10)
            self._enable_vt()
            self._capture_modes()
            self._raw_input()
            if self.chrome and self.rect:
                self._style_window()
        self._hide_cursor()
        self.write("\033[2J\033[H\033[?25l")
        return self

    def __exit__(self, *exc) -> bool:
        try:
            self.write("\033[0m\033[2J\033[H\033[?25h")
        except Exception:  # noqa: BLE001
            pass
        self._restore_modes()
        return False

    def _enable_vt(self) -> None:
        try:
            mode = ctypes.c_uint32()
            if _kernel32.GetConsoleMode(self._stdout_handle, ctypes.byref(mode)):
                _kernel32.SetConsoleMode(self._stdout_handle, mode.value | 0x0004)
        except Exception:  # noqa: BLE001
            pass

    def _capture_modes(self) -> None:
        try:
            mode = ctypes.c_uint32()
            if _kernel32.GetConsoleMode(self._stdout_handle, ctypes.byref(mode)):
                self._old_out_mode = mode.value
                # disable quick-edit so a stray click cannot pause the show
                _kernel32.SetConsoleMode(self._stdout_handle, (mode.value & ~0x0040) | 0x0080)
            if _kernel32.GetConsoleMode(self._stdin_handle, ctypes.byref(mode)):
                self._old_in_mode = mode.value
        except Exception:  # noqa: BLE001
            pass

    def _raw_input(self) -> None:
        try:
            mode = ctypes.c_uint32()
            if _kernel32.GetConsoleMode(self._stdin_handle, ctypes.byref(mode)):
                _kernel32.SetConsoleMode(self._stdin_handle, mode.value & ~(0x0002 | 0x0004))
        except Exception:  # noqa: BLE001
            pass

    def _restore_modes(self) -> None:
        if not IS_WINDOWS:
            return
        try:
            if self._old_out_mode is not None:
                _kernel32.SetConsoleMode(self._stdout_handle, self._old_out_mode)
            if self._old_in_mode is not None:
                _kernel32.SetConsoleMode(self._stdin_handle, self._old_in_mode)
        except Exception:  # noqa: BLE001
            pass

    def _hide_cursor(self) -> None:
        if not IS_WINDOWS:
            return
        try:
            class CONSOLE_CURSOR_INFO(ctypes.Structure):
                _fields_ = [("dwSize", ctypes.c_ulong), ("bVisible", ctypes.c_int)]

            info = CONSOLE_CURSOR_INFO(25, 0)
            _kernel32.SetConsoleCursorInfo(self._stdout_handle, ctypes.byref(info))
        except Exception:  # noqa: BLE001
            pass

    # -- window chrome --------------------------------------------------
    def _set_font(self) -> None:
        if not IS_WINDOWS:
            return

        class COORD(ctypes.Structure):
            _fields_ = [("X", ctypes.c_short), ("Y", ctypes.c_short)]

        class CONSOLE_FONT_INFOEX(ctypes.Structure):
            _fields_ = [
                ("cbSize", ctypes.c_ulong),
                ("nFont", ctypes.c_ulong),
                ("dwFontSize", COORD),
                ("FontFamily", ctypes.c_ulong),
                ("FontWeight", ctypes.c_ulong),
                ("FaceName", ctypes.c_wchar * 32),
            ]

        for face in ("Cascadia Mono", "Consolas", "Lucida Console"):
            try:
                info = CONSOLE_FONT_INFOEX()
                info.cbSize = ctypes.sizeof(CONSOLE_FONT_INFOEX)
                info.FaceName = face
                info.dwFontSize = COORD(0, self.font_size)
                info.FontWeight = 400
                info.FontFamily = 54
                if _kernel32.SetCurrentConsoleFontEx(self._stdout_handle, 0, ctypes.byref(info)):
                    return
            except Exception:  # noqa: BLE001
                continue

    def _style_window(self) -> None:
        if not IS_WINDOWS or not self.rect:
            return

        class COORD(ctypes.Structure):
            _fields_ = [("X", ctypes.c_short), ("Y", ctypes.c_short)]

        hwnd = _kernel32.GetConsoleWindow()
        if not hwnd:
            return
        if self.title:
            try:
                _kernel32.SetConsoleTitleW(self.title)
            except Exception:  # noqa: BLE001
                pass
        self._set_font()
        try:
            _kernel32.SetConsoleScreenBufferSize(self._stdout_handle, COORD(400, 200))
        except Exception:  # noqa: BLE001
            pass

        left, top, right, bottom = self.rect
        try:
            style = _user32.GetWindowLongW(hwnd, -16)
            style &= ~0x00C00000  # WS_CAPTION
            style &= ~0x00040000  # WS_THICKFRAME
            _user32.SetWindowLongW(hwnd, -16, style)
            _user32.SetWindowPos(
                hwnd,
                0,
                left,
                top,
                max(1, right - left),
                max(1, bottom - top),
                0x0004 | 0x0020 | 0x0040,  # NOZORDER | FRAMECHANGED | SHOWWINDOW
            )
            # A console clamps its own pixel size; maximizing fills the monitor
            # it now sits on (work area, so the taskbar stays reachable).
            # Embedded mode (maximize=False) keeps the exact rect instead.
            _user32.ShowWindow.argtypes = [ctypes.c_void_p, ctypes.c_int]
            if self.maximize:
                _user32.ShowWindow(hwnd, 3)  # SW_MAXIMIZE
            self._windowed = True
            time.sleep(0.12)  # let the console settle into its new font/window size
        except Exception:  # noqa: BLE001
            self._windowed = False

    def _fit_buffer(self, columns: int, lines: int) -> None:
        if not IS_WINDOWS or not self._windowed:
            return

        class COORD(ctypes.Structure):
            _fields_ = [("X", ctypes.c_short), ("Y", ctypes.c_short)]

        try:
            _kernel32.SetConsoleScreenBufferSize(self._stdout_handle, COORD(max(20, columns), max(5, lines)))
        except Exception:  # noqa: BLE001
            pass

    def _console_size(self) -> Optional[Tuple[int, int]]:
        if not IS_WINDOWS:
            return None

        class COORD(ctypes.Structure):
            _fields_ = [("X", ctypes.c_short), ("Y", ctypes.c_short)]

        class SMALL_RECT(ctypes.Structure):
            _fields_ = [
                ("Left", ctypes.c_short),
                ("Top", ctypes.c_short),
                ("Right", ctypes.c_short),
                ("Bottom", ctypes.c_short),
            ]

        class CONSOLE_SCREEN_BUFFER_INFO(ctypes.Structure):
            _fields_ = [
                ("dwSize", COORD),
                ("dwCursorPosition", COORD),
                ("wAttributes", ctypes.c_ushort),
                ("srWindow", SMALL_RECT),
                ("dwMaximumWindowSize", COORD),
            ]

        try:
            info = CONSOLE_SCREEN_BUFFER_INFO()
            if not _kernel32.GetConsoleScreenBufferInfo(self._stdout_handle, ctypes.byref(info)):
                return None
        except Exception:  # noqa: BLE001
            return None
        columns = info.srWindow.Right - info.srWindow.Left + 1
        lines = info.srWindow.Bottom - info.srWindow.Top + 1
        if columns <= 1 or lines <= 1:
            return None
        return columns, lines

    def size(self) -> Tuple[int, int]:
        size = self._console_size()
        if size is None:
            fallback = shutil.get_terminal_size((160, 44))
            size = (max(40, fallback.columns), max(12, fallback.lines))
        return size

    def scene_size(self) -> Tuple[int, int]:
        """Canvas size: one column margin, one row kept for the HUD."""
        columns, lines = self.size()
        return max(20, columns - 1), max(6, lines - 1)

    def sync_buffer(self, columns: int, lines: int) -> None:
        self._fit_buffer(columns + 1, lines + 1)

    # -- io -------------------------------------------------------------
    def write(self, text: str) -> bool:
        try:
            sys.stdout.write(text)
            sys.stdout.flush()
            return True
        except (OSError, ValueError):
            return False

    def draw(self, canvas) -> bool:
        return self.write("\033[H" + canvas.render())

    def read_key(self) -> Optional[str]:
        if IS_WINDOWS:
            try:
                import msvcrt

                if not msvcrt.kbhit():
                    return None
                char = msvcrt.getwch()
                if char in ("\x00", "\xe0"):
                    msvcrt.getwch()
                    return None
            except Exception:  # noqa: BLE001
                return None
        else:  # pragma: no cover
            import select

            if not select.select([sys.stdin], [], [], 0)[0]:
                return None
            char = sys.stdin.read(1)
        mapping = {
            "q": "quit",
            "\x1b": "quit",
            "n": "next",
            "p": "prev",
            "s": "shuffle",
            "h": "hud",
        }
        return mapping.get(char.lower() if isinstance(char, str) else char)


def launch_detached(
    argv: Sequence[str],
    cwd: Optional[os.PathLike] = None,
    python: Optional[str] = None,
) -> Optional[subprocess.Popen]:
    """Open the visualizer in its own console window and return immediately."""
    python = python or sys.executable
    command = [python, *[str(arg) for arg in argv]]
    env = dict(os.environ)
    env.setdefault("PYTHONIOENCODING", "utf-8")
    try:
        if IS_WINDOWS:
            conhost = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "conhost.exe"
            if conhost.exists():
                return subprocess.Popen([str(conhost), "--", *command], cwd=cwd, env=env)
            return subprocess.Popen(command, cwd=cwd, env=env, creationflags=0x00000010)
        return subprocess.Popen(command, cwd=cwd, env=env, start_new_session=True)
    except OSError as exc:  # pragma: no cover - launch failure
        print(f"[visuals] could not launch a window: {exc}", file=sys.stderr)
        return None


__all__ = [
    "IS_WINDOWS",
    "Monitor",
    "Terminal",
    "enable_dpi_awareness",
    "is_dell",
    "launch_detached",
    "list_monitors",
    "parse_rect",
    "pick_monitor",
]

#!/usr/bin/env python3
"""Canvas, ANSI rendering, transitions and the auto-shuffling theme show.

Themes draw into a :class:`Canvas` (character + colour per cell). The show keeps
one theme on screen, then cross-fades / dissolves / wipes into the next one on a
timer, choosing themes in shuffled order so a session never repeats a theme
back-to-back.
"""

from __future__ import annotations

import math
import random
from typing import Callable, Iterable, List, Optional, Sequence, Tuple

Color = Tuple[int, int, int]
RESET = "\033[0m"

TRANSITIONS = ("crossfade", "dissolve", "wipe")


def clamp(value: float, low: float = 0.0, high: float = 1.0) -> float:
    return low if value < low else high if value > high else value


def smoothstep(t: float) -> float:
    t = clamp(t)
    return t * t * (3.0 - 2.0 * t)


def lerp(a: float, b: float, t: float) -> float:
    return a + (b - a) * t


def lerp_color(a: Color, b: Color, t: float) -> Color:
    t = clamp(t)
    return (
        int(round(a[0] + (b[0] - a[0]) * t)),
        int(round(a[1] + (b[1] - a[1]) * t)),
        int(round(a[2] + (b[2] - a[2]) * t)),
    )


def shade(color: Color, factor: float) -> Color:
    factor = max(0.0, float(factor))
    return (
        int(clamp(color[0] * factor, 0, 255)),
        int(clamp(color[1] * factor, 0, 255)),
        int(clamp(color[2] * factor, 0, 255)),
    )


def ramp(t: float, stops: Sequence[Color]) -> Color:
    """Interpolate through a list of colours."""
    if not stops:
        return (0, 0, 0)
    if len(stops) == 1:
        return stops[0]
    t = clamp(t)
    pos = t * (len(stops) - 1)
    i = min(len(stops) - 2, int(pos))
    return lerp_color(stops[i], stops[i + 1], pos - i)


def hsv(hue: float, saturation: float = 1.0, value: float = 1.0) -> Color:
    """HSV (0..1) to RGB, used for neon palettes."""
    hue = hue % 1.0
    saturation = clamp(saturation)
    value = clamp(value)
    i = int(hue * 6.0)
    f = hue * 6.0 - i
    p = value * (1.0 - saturation)
    q = value * (1.0 - saturation * f)
    t = value * (1.0 - saturation * (1.0 - f))
    r, g, b = (
        (value, t, p),
        (q, value, p),
        (p, value, t),
        (p, q, value),
        (t, p, value),
        (value, p, q),
    )[i % 6]
    return (int(r * 255), int(g * 255), int(b * 255))


def resample(values: Sequence[float], count: int) -> List[float]:
    """Linear resample of a band list to ``count`` values."""
    if count <= 0:
        return []
    src = list(values) or [0.0]
    if len(src) == 1:
        return [float(src[0])] * count
    last = len(src) - 1
    out = []
    for i in range(count):
        pos = (i / (count - 1)) * last if count > 1 else 0.0
        low = int(pos)
        high = min(last, low + 1)
        frac = pos - low
        out.append(float(src[low] * (1.0 - frac) + src[high] * frac))
    return out


class Canvas:
    """A grid of characters with one foreground colour per cell."""

    __slots__ = ("width", "height", "chars", "colors")

    def __init__(self, width: int, height: int, background: Color = (0, 0, 0)) -> None:
        self.width = max(1, int(width))
        self.height = max(1, int(height))
        self.chars = [[" "] * self.width for _ in range(self.height)]
        self.colors = [[background] * self.width for _ in range(self.height)]

    def clear(self, background: Color = (0, 0, 0)) -> None:
        for y in range(self.height):
            self.chars[y] = [" "] * self.width
            self.colors[y] = [background] * self.width

    def put(self, x: float, y: float, char: str, color: Color) -> None:
        x = int(x)
        y = int(y)
        if 0 <= x < self.width and 0 <= y < self.height:
            self.chars[y][x] = char[0] if char else " "
            self.colors[y][x] = color

    def put_text(self, x: float, y: float, text: str, color: Color) -> None:
        col = int(x)
        row = int(y)
        if row < 0 or row >= self.height:
            return
        for offset, char in enumerate(text):
            self.put(col + offset, row, char, color)

    def center_text(self, y: float, text: str, color: Color) -> None:
        self.put_text((self.width - len(text)) // 2, y, text, color)

    def render(self, ansi: bool = True) -> str:
        """Render to ANSI text. Space cells skip colour codes (they are blank).

        Colours are packed into one int key and quantised to 5 bits per channel;
        both keep the per-frame cost low enough for a full-screen console.
        """
        rows: List[str] = []
        cache = {}
        reset = RESET
        width = self.width
        for y in range(self.height):
            chars = self.chars[y]
            colors = self.colors[y]
            parts: List[str] = []
            append = parts.append
            current = -1
            for x in range(width):
                char = chars[x]
                if char == " ":
                    append(" ")
                    continue
                if not ansi:
                    append(char)
                    continue
                color = colors[x]
                key = ((color[0] & 0xF8) << 16) | ((color[1] & 0xF8) << 8) | (color[2] & 0xF8)
                if key != current:
                    code = cache.get(key)
                    if code is None:
                        code = f"\033[38;2;{(key >> 16) & 0xFF};{(key >> 8) & 0xFF};{key & 0xFF}m"
                        cache[key] = code
                    append(code)
                    current = key
                append(char)
            append(reset)
            rows.append("".join(parts))
        return "\n".join(rows)


def _cell_noise(x: int, y: int) -> float:
    n = (x * 374761393 + y * 668265263) & 0xFFFFFFFF
    n = ((n ^ (n >> 13)) * 1274126177) & 0xFFFFFFFF
    return ((n ^ (n >> 16)) & 0xFFFF) / 65535.0


def mix_scenes(a: Canvas, b: Canvas, t: float, mode: str = "crossfade") -> Canvas:
    """Blend two rendered canvases for a transition."""
    t = clamp(t)
    if a.width != b.width or a.height != b.height:
        return b
    if t <= 0.0:
        return a
    if t >= 1.0:
        return b
    out = Canvas(a.width, a.height)
    width, height = a.width, a.height

    if mode == "dissolve" and 0.0 < t < 1.0:
        for y in range(height):
            for x in range(width):
                take_b = t > _cell_noise(x, y)
                out.chars[y][x] = b.chars[y][x] if take_b else a.chars[y][x]
                out.colors[y][x] = lerp_color(a.colors[y][x], b.colors[y][x], 0.25 if take_b else 0.0)
        return out

    if mode == "wipe" and 0.0 < t < 1.0:
        edge = t * (width + 1)
        for y in range(height):
            for x in range(width):
                take_b = x < edge - 1
                feather = clamp(edge - x + 1.0)
                out.chars[y][x] = b.chars[y][x] if take_b else a.chars[y][x]
                out.colors[y][x] = lerp_color(a.colors[y][x], b.colors[y][x], feather)
        return out

    # Integer blend, inlined: this runs for every cell of every frame during a fade.
    weight = int(t * 256)
    inverse = 256 - weight
    use_b = t >= 0.5
    a_chars, b_chars = a.chars, b.chars
    a_colors, b_colors = a.colors, b.colors
    out_chars, out_colors = out.chars, out.colors
    for y in range(height):
        row_out_chars = out_chars[y]
        row_out_colors = out_colors[y]
        row_a_chars, row_b_chars = a_chars[y], b_chars[y]
        row_a_colors, row_b_colors = a_colors[y], b_colors[y]
        for x in range(width):
            row_out_chars[x] = row_b_chars[x] if use_b else row_a_chars[x]
            ca = row_a_colors[x]
            cb = row_b_colors[x]
            row_out_colors[x] = (
                (ca[0] * inverse + cb[0] * weight + 128) >> 8,
                (ca[1] * inverse + cb[1] * weight + 128) >> 8,
                (ca[2] * inverse + cb[2] * weight + 128) >> 8,
            )
    return out


class Show:
    """Runs a shuffled playlist of themes with timed fades between them."""

    def __init__(
        self,
        names: Sequence[str],
        factory: Callable[[str, int, int], object],
        width: int,
        height: int,
        hold: float = 48.0,
        fade: float = 2.6,
        shuffle: bool = True,
        transition: Optional[str] = None,
        seed: Optional[int] = None,
    ) -> None:
        if not names:
            raise ValueError("Show needs at least one theme")
        self.names = list(names)
        self.factory = factory
        self.width = max(8, int(width))
        self.height = max(4, int(height))
        self.hold = max(2.0, float(hold))
        self.fade = max(0.15, float(fade))
        self.shuffle = bool(shuffle)
        self.transition = transition
        self._rng = random.Random(seed)
        self._bag: List[str] = []
        self.current_name = self._rng.choice(self.names) if self.shuffle else self.names[0]
        self.scene = self._make(self.current_name)
        self.next_name: Optional[str] = None
        self.next_scene = None
        self.timer = self.hold
        self.fade_progress: Optional[float] = None
        self.fade_mode = "crossfade"
        self._titles = {}

    # -- construction ---------------------------------------------------
    def _make(self, name: str):
        return self.factory(name, self.width, self.height)

    def set_titles(self, titles: dict) -> None:
        self._titles = dict(titles)

    def title(self, name: Optional[str] = None) -> str:
        name = name or self.current_name
        return self._titles.get(name, name.replace("-", " ").title())

    # -- playlist -------------------------------------------------------
    def _pick_next(self) -> str:
        if not self.shuffle:
            index = self.names.index(self.current_name) if self.current_name in self.names else -1
            return self.names[(index + 1) % len(self.names)]
        if not self._bag:
            pool = [n for n in self.names if n != self.current_name] or list(self.names)
            self._rng.shuffle(pool)
            self._bag = pool
        return self._bag.pop()

    def begin_next(self, name: Optional[str] = None) -> None:
        """Start fading into the next theme (or a named one)."""
        if self.fade_progress is not None:
            self._finish_fade()
        target = name or self._pick_next()
        if target == self.current_name and len(self.names) > 1:
            target = self._pick_next()
        self.next_name = target
        self.next_scene = self._make(target)
        self.fade_mode = self.transition or self._rng.choice(TRANSITIONS)
        self.fade_progress = 0.0

    def skip(self, direction: int = 1) -> None:
        if direction < 0 and not self.shuffle:
            index = self.names.index(self.current_name)
            self.begin_next(self.names[(index - 1) % len(self.names)])
        else:
            self.begin_next()

    def _finish_fade(self) -> None:
        if self.next_scene is not None:
            self.scene = self.next_scene
            self.current_name = self.next_name or self.current_name
        self.next_scene = None
        self.next_name = None
        self.fade_progress = None
        self.timer = self.hold

    # -- state ----------------------------------------------------------
    @property
    def fading(self) -> bool:
        return self.fade_progress is not None

    def shown_name(self) -> str:
        if self.fade_progress is not None and self.fade_progress >= 0.5 and self.next_name:
            return self.next_name
        return self.current_name

    def resize(self, width: int, height: int) -> None:
        width = max(8, int(width))
        height = max(4, int(height))
        if width == self.width and height == self.height:
            return
        self.width, self.height = width, height
        self.scene = self.factory(self.current_name, width, height)
        if self.next_name:
            self.next_scene = self.factory(self.next_name, width, height)

    # -- frame ----------------------------------------------------------
    def _render(self, scene, frame) -> Canvas:
        canvas = Canvas(self.width, self.height)
        try:
            scene.draw(canvas, frame)
        except Exception as exc:  # noqa: BLE001 - one broken theme must not kill the show
            canvas.clear()
            canvas.center_text(self.height // 2, f"{self.title(getattr(scene, 'name', '?'))}: {exc}"[: self.width], (255, 90, 90))
        return canvas

    def update(self, dt: float, frame) -> Canvas:
        dt = max(0.0, float(dt))
        if self.fade_progress is None:
            self.timer -= dt
            if self.timer <= 0.0:
                self.begin_next()
        else:
            self.fade_progress += dt / self.fade
            if self.fade_progress >= 1.0:
                self._finish_fade()

        base = self._render(self.scene, frame)
        if self.fade_progress is not None and self.next_scene is not None:
            incoming = self._render(self.next_scene, frame)
            return mix_scenes(base, incoming, smoothstep(self.fade_progress), self.fade_mode)
        return base


def draw_hud(
    canvas: Canvas,
    title: str,
    source_label: str,
    frame,
    seconds_left: Optional[float] = None,
    hint: Optional[str] = None,
) -> None:
    """Small unobtrusive overlay: theme name, audio source and level meter.

    The top row is cleared first so the overlay stays readable over busy themes.
    """
    width = canvas.width
    canvas.put_text(0, 0, " " * width, (0, 0, 0))

    accent = (120, 130, 165)
    hot = (255, 120, 210)
    beat_glow = frame.pulse
    label = title.upper()
    label_width = min(len(label), max(0, width - 2))
    canvas.put_text(1, 0, label[:label_width], lerp_color(accent, hot, beat_glow * 0.65))

    level_cells = 12 if width >= 46 else max(4, width // 4)
    meter_x = max(1, width - level_cells - 1)
    filled = int(round(clamp(frame.level) * level_cells))
    meter = "█" * filled + "░" * (level_cells - filled)
    canvas.put_text(meter_x, 0, meter, lerp_color((70, 80, 110), hot, beat_glow))

    caption = source_label
    if seconds_left is not None:
        caption = f"{source_label} · {int(max(0, seconds_left))}s"
    room = meter_x - 1 - (label_width + 3)
    if room >= 6:
        caption = caption[:room]
        canvas.put_text(meter_x - 1 - len(caption), 0, caption, (95, 100, 125))

    if hint and canvas.height > 2:
        row = canvas.height - 1
        canvas.put_text(0, row, " " * width, (0, 0, 0))
        canvas.put_text(1, row, hint[: max(0, width - 2)], (80, 86, 110))


__all__ = [
    "Canvas",
    "Color",
    "Show",
    "TRANSITIONS",
    "clamp",
    "draw_hud",
    "hsv",
    "lerp",
    "lerp_color",
    "mix_scenes",
    "ramp",
    "resample",
    "shade",
    "smoothstep",
]

#!/usr/bin/env python3
"""Spotify-reactive themes: night city, neon abstracts, tanks, alien world, retro EQ.

Every theme draws into a :class:`visual_core.Canvas` and reads a
:class:`audio_reactive.AudioFrame`, so nothing here knows about windows,
timing or transitions.
"""

from __future__ import annotations

import math
import random
from typing import List

from audio_reactive import AudioFrame
from visual_core import Canvas, Color, clamp, hsv, lerp_color, ramp, resample, shade


class Theme:
    """Base class for a visualizer scene."""

    name = "theme"
    title = "THEME"

    def __init__(self, width: int, height: int) -> None:
        self.width = max(8, int(width))
        self.height = max(4, int(height))
        self._build()

    def _build(self) -> None:
        pass

    def draw(self, canvas: Canvas, frame: AudioFrame) -> None:
        raise NotImplementedError


# ---------------------------------------------------------------------------
# Night city
# ---------------------------------------------------------------------------

CITY_TINTS: List[Color] = [
    (255, 96, 160),
    (96, 208, 255),
    (255, 176, 72),
    (176, 128, 255),
    (120, 255, 200),
]


class NightCity(Theme):
    name = "night-city"
    title = "NIGHT CITY"

    def _build(self) -> None:
        rnd = random.Random(20240501 + self.width * 37 + self.height)
        self.t = 0.0
        self.ground = max(3, self.height - 2)
        self.buildings = []
        x = -rnd.randint(0, 4)
        while x < self.width:
            width = rnd.randint(5, 13)
            height = rnd.randint(3, max(4, int(self.height * 0.52)))
            self.buildings.append({
                "x": x,
                "w": width,
                "h": height,
                "tint": rnd.choice(CITY_TINTS),
                "lit": rnd.uniform(0.25, 0.6),
                "sign": rnd.random() < 0.4,
                "antenna": rnd.random() < 0.3,
                "seed": rnd.randint(0, 9999),
            })
            x += width + rnd.randint(0, 2)
        self.rain = [
            {"x": rnd.randrange(self.width), "y": rnd.uniform(0, self.height), "speed": rnd.uniform(6.0, 13.0)}
            for _ in range(max(6, self.width // 3))
        ]
        self.cars = [
            {
                "x": rnd.uniform(0, self.width),
                "dir": rnd.choice((-1, 1)),
                "speed": rnd.uniform(0.6, 1.6),
                "warm": rnd.random() < 0.5,
                "y": self.height - rnd.randint(1, 2),
            }
            for _ in range(max(3, self.width // 22))
        ]
        self.stars = [
            (rnd.randrange(self.width), rnd.randrange(max(2, int(self.height * 0.4))), rnd.random())
            for _ in range(max(8, self.width // 4))
        ]

    def draw(self, canvas: Canvas, frame: AudioFrame) -> None:
        width, height, ground = self.width, self.height, self.ground
        self.t += 0.02 + frame.level * 0.04

        for sx, sy, phase in self.stars:
            twinkle = 0.35 + 0.65 * abs(math.sin(self.t * 1.7 + phase * 6.0))
            if twinkle + frame.treble * 0.3 > 0.55:
                canvas.put(sx, sy, "·", shade((190, 205, 255), twinkle))

        moon_x, moon_y = int(width * 0.78), max(1, int(height * 0.12))
        glow = 0.45 + frame.treble * 0.55
        for dy in range(-2, 3):
            for dx in range(-4, 5):
                distance = (dx / 4.0) ** 2 + (dy / 2.0) ** 2
                if distance <= 1.0:
                    char = "█" if distance < 0.35 else "▒"
                    canvas.put(moon_x + dx, moon_y + dy, char, shade((240, 238, 210), 0.45 + 0.55 * glow * (1.0 - distance)))

        for y in range(max(1, ground - 3), ground):
            k = (y - (ground - 3)) / 3.0
            colour = lerp_color((40, 16, 60), (130, 34, 96), k * (0.5 + frame.bass))
            for x in range(0, width, 2):
                canvas.put(x, y, "░", shade(colour, 0.55))

        window_boost = 0.35 + frame.bass * 0.65
        for building in self.buildings:
            top = ground - building["h"]
            tint = building["tint"]
            edge = shade(tint, 0.16 + 0.14 * frame.level)
            for x in range(building["x"], min(width, building["x"] + building["w"])):
                canvas.put(x, top, "▔", edge)
            right_edge = min(width - 1, building["x"] + building["w"] - 1)
            for y in range(top + 1, min(ground, height)):
                canvas.put(building["x"], y, "│", edge)
                canvas.put(right_edge, y, "│", edge)
            for wy in range(top + 2, ground - 1, 2):
                for wx in range(building["x"] + 2, min(width, right_edge), 2):
                    lit = ((wx * 73856093) ^ (wy * 19349663) ^ building["seed"]) % 100
                    if lit < building["lit"] * 100:
                        shimmer = 0.55 + 0.45 * math.sin(self.t * 2.0 + wx * 0.6 + wy)
                        canvas.put(wx, wy, "▪", shade(tint, 0.3 + 0.7 * shimmer * window_boost))
            if building["antenna"]:
                antenna_x = building["x"] + building["w"] // 2
                for ay in range(max(0, top - 4), top):
                    canvas.put(antenna_x, ay, "╎", (120, 120, 140))
                canvas.put(
                    antenna_x,
                    max(0, top - 5),
                    "✦",
                    (255, 120, 160) if frame.pulse > 0.4 else (140, 100, 140),
                )
            if building["sign"]:
                sign_x = min(width - 1, building["x"] + max(1, building["w"] - 3))
                for i in range(min(4, max(1, building["h"] - 2))):
                    wave = 0.5 + 0.5 * math.sin(self.t * 6.0 + i + building["seed"])
                    canvas.put(sign_x, top + 1 + i, "▌", shade(tint, 0.4 + 0.6 * wave * window_boost))

        for car in self.cars:
            car["x"] += car["dir"] * car["speed"] * (1.0 + frame.level * 6.0)
            if car["x"] > width + 4:
                car["x"] = -4.0
            elif car["x"] < -4:
                car["x"] = width + 4.0
            colour = (255, 150, 90) if car["warm"] else (210, 230, 255)
            length = 3 if car["warm"] else 2
            for i in range(length):
                canvas.put(car["x"] - i * car["dir"], car["y"], "─", shade(colour, 0.9 - i * 0.28))

        for drop in self.rain:
            drop["y"] += drop["speed"] * (0.35 + frame.treble * 1.6) * 0.12
            if drop["y"] > height:
                drop["y"] = 0.0
                drop["x"] = random.randrange(width)
            canvas.put(drop["x"], drop["y"], "│", shade((96, 140, 200), 0.35 + 0.35 * frame.treble))

        if frame.pulse > 0.55:
            flash = (frame.pulse - 0.55) / 0.45
            for y in range(1, max(2, int(height * 0.25))):
                for x in range(0, width, 3):
                    canvas.put(x, y, "░", shade((200, 170, 255), 0.35 * flash))


# ---------------------------------------------------------------------------
# Abstract neon ribbons
# ---------------------------------------------------------------------------


class NeonRibbons(Theme):
    name = "neon"
    title = "NEON DRIFT"

    def _build(self) -> None:
        rnd = random.Random(99 + self.width * 13 + self.height * 7)
        self.lanes = [
            {
                "phase": rnd.uniform(0, math.tau),
                "speed": rnd.uniform(0.6, 1.5),
                "hue": rnd.random(),
                "band": rnd.randrange(0, 12),
                "y": rnd.uniform(0.12, 0.9),
            }
            for _ in range(6)
        ]

    def draw(self, canvas: Canvas, frame: AudioFrame) -> None:
        width, height = self.width, self.height
        bands = frame.bands or (0.0,)
        for lane in self.lanes:
            energy = bands[lane["band"] % len(bands)]
            amp = height * (0.04 + 0.14 * energy + 0.04 * frame.level)
            base = height * lane["y"]
            hue = (lane["hue"] + frame.clock * (0.01 + frame.bass * 0.05) + frame.bass * 0.15) % 1.0
            freq = 0.045 + energy * 0.05
            core = hsv(hue, 0.7, 0.95)
            halo = hsv(hue, 0.9, 0.22 + 0.28 * energy)
            for x in range(width):
                y = (
                    base
                    + amp * math.sin(x * freq + frame.clock * lane["speed"] + lane["phase"])
                    + amp * 0.4 * math.sin(x * freq * 2.7 - frame.clock * 0.8)
                )
                yi = int(y)
                canvas.put(x, yi, "█", core)
                canvas.put(x, yi - 1, "░", halo)
                canvas.put(x, yi + 1, "░", halo)
            if frame.pulse > 0.45:
                spark = int((frame.clock * 30 + lane["band"] * 7) % width)
                canvas.put(spark, int(base - amp - 1), "✦", (255, 255, 255))


# ---------------------------------------------------------------------------
# Plasma
# ---------------------------------------------------------------------------


class Plasma(Theme):
    name = "plasma"
    title = "PLASMA"

    def draw(self, canvas: Canvas, frame: AudioFrame) -> None:
        width, height = self.width, self.height
        t = frame.clock
        k = 0.16
        hue = (0.58 + frame.bass * 0.25 + t * 0.01) % 1.0
        sin_x = [math.sin(x * k + t * 1.1) for x in range(width)]
        sin_y = [math.sin(y * k * 1.6 - t * 1.4) for y in range(height)]
        diagonal = [math.sin(step * k * 0.7 + t * 0.5) for step in range(width + height)]
        level = 0.55 + frame.level * 0.9

        # Palette lookups instead of an HSV conversion per cell keep this theme
        # inside the frame budget at full screen size.
        palette = [hsv((hue + (i / 63.0) * 0.3) % 1.0, 0.75, 0.14 + (i / 63.0) * 0.86) for i in range(64)]
        chars = canvas.chars
        colors = canvas.colors
        for y in range(height):
            row_chars = chars[y]
            row_colors = colors[y]
            sy = sin_y[y]
            for x in range(width):
                value = (sin_x[x] + sy + diagonal[x + y]) / 3.0
                value = (value + 1.0) * 0.5 * level
                if value < 0.0:
                    value = 0.0
                elif value > 1.0:
                    value = 1.0
                index = int(value * 63)
                row_colors[x] = palette[index]
                row_chars[x] = "░" if index < 18 else "▒" if index < 32 else "▓" if index < 46 else "█"


# ---------------------------------------------------------------------------
# Old-school LED equalizer
# ---------------------------------------------------------------------------


class RetroEQ(Theme):
    name = "eq"
    title = "RETRO EQ"

    def _build(self) -> None:
        self.peaks = None

    def draw(self, canvas: Canvas, frame: AudioFrame) -> None:
        width, height = self.width, self.height
        if height < 8 or width < 24:
            canvas.put_text(1, 1, "EQ: window too small", (255, 120, 120))
            return

        top, bottom = 2, height - 2
        bar_w, gap = 2, 1
        count = max(4, (width - 8) // (2 * (bar_w + gap)))
        if self.peaks is None or len(self.peaks[0]) != count:
            self.peaks = [[0.0] * count for _ in range(2)]
        rows = max(5, (bottom - top) // 2)

        bezel = (62, 74, 92)
        canvas.put_text(0, 1, "╔" + "═" * (width - 2) + "╗", bezel)
        canvas.put_text(0, height - 2, "╚" + "═" * (width - 2) + "╝", bezel)
        for y in range(2, height - 2):
            canvas.put(0, y, "║", bezel)
            canvas.put(width - 1, y, "║", bezel)
        canvas.put_text(2, top, "L", (110, 240, 160))
        canvas.put_text(width - 3, top, "R", (110, 240, 160))

        bands = list(frame.bands) or [0.0]
        # Mirror the same spectrum on both channels, old-school twin VU style.
        left = resample(bands, count)
        right = resample(list(reversed(bands)), count)

        for channel, values in enumerate((left, right)):
            base_x = 4 + channel * (count * (bar_w + gap) + 2)
            for index, value in enumerate(values):
                x0 = base_x + index * (bar_w + gap)
                lit = int(round(clamp(value) * (rows - 1)))
                for row in range(rows):
                    y = bottom - 1 - row * 2
                    fraction = row / max(1, rows - 1)
                    if row <= lit:
                        if fraction > 0.82:
                            colour = (255, 76, 60)
                        elif fraction > 0.6:
                            colour = (255, 190, 64)
                        else:
                            colour = (72, 255, 140)
                        colour = shade(colour, 0.65 + 0.35 * frame.level)
                    else:
                        colour = (20, 26, 30)
                    char = "█" if row <= lit else "─"
                    for dx in range(bar_w):
                        canvas.put(x0 + dx, y, char, colour)

                peak = max(self.peaks[channel][index] - 0.012, value)
                self.peaks[channel][index] = peak
                peak_y = bottom - 1 - int(round(peak * (rows - 1))) * 2
                for dx in range(bar_w):
                    canvas.put(x0 + dx, peak_y, "▀", (245, 245, 255))


# ---------------------------------------------------------------------------
# Oscilloscope
# ---------------------------------------------------------------------------


class Oscilloscope(Theme):
    name = "scope"
    title = "OSCILLOSCOPE"

    def draw(self, canvas: Canvas, frame: AudioFrame) -> None:
        width, height = self.width, self.height
        if height < 6:
            return
        grid = (14, 58, 38)
        for x in range(2, width - 1, 4):
            for y in range(2, height - 2, 2):
                canvas.put(x, y, "·", grid)

        middle = height // 2
        for x in range(2, width - 1, 3):
            canvas.put(x, middle, "─", (18, 88, 54))

        wave = frame.waveform or (0.0,)
        amp = (height * 0.34) * (0.55 + frame.level * 0.75)
        previous = None
        for x in range(2, max(3, width - 2)):
            index = int((x - 2) / max(1, width - 3) * (len(wave) - 1))
            value = wave[index]
            yi = int(round(middle - value * amp))
            if previous is not None:
                low, high = sorted((previous, yi))
                for yy in range(low + 1, high):
                    canvas.put(x, yy, "│", (40, 150, 86))
            canvas.put(x, yi, "█", (120, 255, 160) if abs(value) < 0.7 else (220, 255, 215))
            previous = yi

        sweep_x = 2 + int((frame.clock * 70) % max(1, width - 4))
        for y in range(2, height - 2):
            canvas.put(sweep_x, y, "│", (30, 110, 72))

        if frame.pulse > 0.3:
            canvas.put_text(1, height - 2, f"BEAT {frame.beat_strength:0.2f}"[: width - 2], (80, 220, 130))


# ---------------------------------------------------------------------------
# Aquarium
# ---------------------------------------------------------------------------

FISH_SMALL_RIGHT = "><>"
FISH_SMALL_LEFT = "<><"
FISH_BIG_RIGHT = "><)))>"
FISH_BIG_LEFT = "<(((><"


class Aquarium(Theme):
    name = "aquarium"
    title = "AQUARIUM"

    def _build(self) -> None:
        rnd = random.Random(4242 + self.width * 11 + self.height)
        self.t = 0.0
        self.surface = 2
        self.floor = max(4, self.height - 2)
        self.fish = [
            {
                "x": rnd.uniform(0, self.width),
                "y": rnd.uniform(4, max(5, self.height - 5)),
                "dir": rnd.choice((-1, 1)),
                "speed": rnd.uniform(0.35, 1.1),
                "colour": rnd.choice([(255, 160, 70), (120, 220, 255), (255, 120, 200), (240, 240, 160)]),
                "size": rnd.choice((0, 0, 1)),
            }
            for _ in range(max(3, self.width // 26))
        ]
        self.kelp = [
            {
                "x": rnd.randrange(self.width),
                "h": rnd.randint(3, max(4, self.height // 3)),
                "phase": rnd.uniform(0, math.tau),
                "hue": rnd.uniform(0.25, 0.42),
            }
            for _ in range(max(4, self.width // 16))
        ]
        self.coral = [
            (rnd.randrange(self.width), rnd.choice([(255, 110, 160), (255, 170, 80), (180, 120, 255)]))
            for _ in range(max(5, self.width // 20))
        ]
        self.rays = [{"x": rnd.uniform(0, self.width), "drift": rnd.uniform(0.2, 0.5)} for _ in range(3)]
        self.plankton = [
            (rnd.randrange(self.width), rnd.randrange(3, max(4, self.height - 1)))
            for _ in range(max(12, self.width // 5))
        ]
        self.bubbles: List[List[float]] = []

    def draw(self, canvas: Canvas, frame: AudioFrame) -> None:
        width, height = self.width, self.height
        self.t += 0.02 + frame.level * 0.03

        for ray in self.rays:
            for y in range(1, self.floor):
                x = int(ray["x"] + y * 0.5 * math.sin(self.t * 0.3 + ray["drift"]))
                canvas.put(x, y, "▒", shade((90, 170, 210), 0.06 + 0.12 * frame.treble))

        for px, py in self.plankton:
            canvas.put(px, py, "·", (64, 104, 128))

        for plant in self.kelp:
            sway = math.sin(self.t * (1.0 + frame.mid) + plant["phase"])
            for i in range(plant["h"]):
                y = self.floor - i
                x = int(plant["x"] + sway * (i / max(1, plant["h"])) * 3.5)
                char = "│" if abs(sway) < 0.4 else ("╱" if sway > 0 else "╲")
                canvas.put(x, y, char, hsv(plant["hue"], 0.6, 0.25 + 0.45 * (i / max(1, plant["h"]))))

        for x in range(width):
            sand = 0.5 + 0.5 * math.sin(x * 0.2)
            canvas.put(x, self.floor, "░", shade((96, 84, 62), 0.28 + 0.16 * sand))
            canvas.put(x, min(height - 1, self.floor + 1), "▁", shade((62, 54, 40), 0.45))

        for x, colour in self.coral:
            for i in range(3):
                canvas.put(x + i, self.floor - 1, "▒", shade(colour, 0.45 + frame.bass * 0.55))

        for fish in self.fish:
            fish["x"] += fish["dir"] * fish["speed"] * (1.0 + frame.level * 2.5)
            fish["y"] += math.sin(self.t * 2.0 + fish["x"] * 0.1) * 0.12
            if fish["x"] < -10:
                fish["x"], fish["dir"] = width + 8.0, -1
            elif fish["x"] > width + 10:
                fish["x"], fish["dir"] = -8.0, 1
            if fish["size"]:
                sprite = FISH_BIG_RIGHT if fish["dir"] > 0 else FISH_BIG_LEFT
            else:
                sprite = FISH_SMALL_RIGHT if fish["dir"] > 0 else FISH_SMALL_LEFT
            canvas.put_text(fish["x"], fish["y"], sprite, fish["colour"])

        if frame.beat:
            for _ in range(int(2 + frame.beat_strength * 6)):
                self.bubbles.append([random.randrange(width), float(self.floor - 1), random.uniform(0.2, 0.6)])
        for bubble in self.bubbles:
            bubble[1] -= bubble[2] * (1.0 + frame.treble * 3.0)
            canvas.put(bubble[0], bubble[1], "o", (150, 220, 240))
        self.bubbles = [b for b in self.bubbles if b[1] > self.surface]


# ---------------------------------------------------------------------------
# Shark tank
# ---------------------------------------------------------------------------

SHARK_RIGHT = [
    "        ▄██▄      ",
    "    ▄█████████▄   ",
    " ▄███████████████▌",
    "▐▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓>",
    "  ▀░░░░░░░░░░░▀   ",
]
SHARK_LEFT = [row[::-1] for row in SHARK_RIGHT]


class SharkTank(Theme):
    name = "shark-tank"
    title = "SHARK TANK"

    def _build(self) -> None:
        rnd = random.Random(777 + self.width * 17 + self.height)
        self.t = 0.0
        self.floor = max(3, self.height - 1)
        self.sharks = [
            {
                "x": rnd.uniform(-20, self.width),
                "y": rnd.uniform(3, max(4, self.height - 7)),
                "dir": rnd.choice((-1, 1)),
                "speed": rnd.uniform(0.5, 0.9),
                "phase": rnd.uniform(0, 6.0),
            }
            for _ in range(2)
        ]
        self.shafts = [
            {"x": rnd.uniform(0, self.width), "lean": rnd.uniform(0.2, 0.5)}
            for _ in range(4)
        ]
        self.plankton = [
            (rnd.randrange(self.width), rnd.randrange(1, self.floor))
            for _ in range(max(20, self.width // 4))
        ]
        self.minnows = [
            {"x": rnd.uniform(0, self.width), "y": rnd.uniform(2, max(3, self.height - 3)), "dir": 1}
            for _ in range(max(3, self.width // 30))
        ]
        self.bubbles: List[List[float]] = []

    def draw(self, canvas: Canvas, frame: AudioFrame) -> None:
        width, height = self.width, self.height
        self.t += 0.02 + frame.level * 0.02

        for shaft in self.shafts:
            for y in range(0, self.floor):
                x = int(shaft["x"] + y * shaft["lean"] * math.sin(self.t * 0.4 + shaft["lean"] * 9))
                canvas.put(x, y, "▒", shade((80, 150, 190), 0.05 + 0.10 * frame.treble))

        for px, py in self.plankton:
            canvas.put(px, py, "·", shade((70, 110, 140), 0.4 + 0.6 * frame.level))

        for x in range(width):
            canvas.put(x, self.floor, "▁", shade((34, 46, 60), 0.5 + 0.3 * frame.bass))

        for fish in self.minnows:
            fish["x"] += fish["dir"] * 0.6 * (1.0 + frame.level * 2.0)
            fish["y"] += math.sin(self.t * 3.0 + fish["x"] * 0.2) * 0.1
            if fish["x"] > width + 6:
                fish["x"], fish["y"] = -4.0, float(random.randrange(2, max(3, height - 2)))
            sprite = FISH_SMALL_RIGHT if fish["dir"] > 0 else FISH_SMALL_LEFT
            canvas.put_text(fish["x"], fish["y"], sprite, (150, 190, 200))

        for shark in self.sharks:
            lunge = 1.0 + frame.bass * 1.6 + frame.pulse * 1.4
            shark["x"] += shark["dir"] * shark["speed"] * lunge
            shark["y"] += math.sin(self.t * 0.9 + shark["phase"]) * 0.05
            if shark["x"] < -24:
                shark["x"], shark["dir"] = width + 20.0, -1
            elif shark["x"] > width + 24:
                shark["x"], shark["dir"] = -20.0, 1
            sprite = SHARK_RIGHT if shark["dir"] > 0 else SHARK_LEFT
            shade_factor = 0.55 + 0.45 * frame.level
            for row_index, row in enumerate(sprite):
                for col_index, char in enumerate(row):
                    if char == " ":
                        continue
                    colour = (130, 145, 160) if char in "▓░" else (70, 82, 96)
                    canvas.put(
                        shark["x"] + col_index,
                        shark["y"] + row_index,
                        char,
                        shade(colour, shade_factor),
                    )

        if frame.beat:
            for _ in range(int(3 + frame.beat_strength * 8)):
                self.bubbles.append([random.randrange(width), float(self.floor - 1), random.uniform(0.25, 0.7)])
        for bubble in self.bubbles:
            bubble[1] -= bubble[2] * (1.0 + frame.treble * 3.0)
            canvas.put(bubble[0], bubble[1], "°", (140, 190, 220))
        self.bubbles = [b for b in self.bubbles if b[1] > 1]


# ---------------------------------------------------------------------------
# Alien world
# ---------------------------------------------------------------------------


class AlienWorld(Theme):
    name = "alien"
    title = "ALIEN WORLD"

    def _build(self) -> None:
        rnd = random.Random(31337 + self.width * 5 + self.height)
        self.t = 0.0
        self.horizon = max(4, int(self.height * 0.62))
        self.moons = [
            (int(self.width * 0.24), max(2, int(self.height * 0.16)), 3),
            (int(self.width * 0.73), max(3, int(self.height * 0.28)), 2),
        ]
        self.stars = [
            (rnd.randrange(self.width), rnd.randrange(max(2, self.horizon - 1)), rnd.random())
            for _ in range(max(12, self.width // 4))
        ]
        self.flora = [
            {
                "x": rnd.randrange(self.width),
                "h": rnd.randint(2, max(3, self.height - self.horizon)),
                "phase": rnd.uniform(0, math.tau),
                "hue": rnd.uniform(0.5, 0.9),
            }
            for _ in range(max(6, self.width // 14))
        ]
        self.spores = [
            {"x": rnd.uniform(0, self.width), "y": rnd.uniform(2, self.height - 1), "speed": rnd.uniform(0.2, 0.7)}
            for _ in range(max(8, self.width // 8))
        ]

    def draw(self, canvas: Canvas, frame: AudioFrame) -> None:
        width, height, horizon = self.width, self.height, self.horizon
        self.t += 0.015 + frame.level * 0.02

        for sx, sy, phase in self.stars:
            bright = 0.35 + 0.65 * abs(math.sin(self.t * 1.3 + phase * 5.0))
            canvas.put(sx, sy, "·", shade((200, 190, 255), bright))

        for moon_x, moon_y, radius in self.moons:
            tint = (188, 255, 214)
            for dy in range(-radius, radius + 1):
                for dx in range(-radius * 2, radius * 2 + 1):
                    distance = (dx / (radius * 2.0)) ** 2 + (dy / radius) ** 2
                    if distance <= 1.0:
                        char = "█" if distance < 0.4 else "▒"
                        canvas.put(
                            moon_x + dx,
                            moon_y + dy,
                            char,
                            shade(tint, 0.35 + 0.5 * (1.0 - distance) * (0.5 + frame.treble)),
                        )

        # Keep the sky mostly black so the moons, spores and beam read clearly;
        # only a thin haze sits just above the horizon.
        for y in range(max(1, horizon - 4), horizon):
            depth = (y - (horizon - 4)) / 4.0
            canvas.put_text(0, y, "·" * width, shade(lerp_color((24, 18, 46), (64, 30, 78), depth), 0.35 + 0.35 * frame.bass))

        for x in range(width):
            ridge = int(horizon + math.sin(x * 0.09) * 2.0 + math.sin(x * 0.31) * 1.0)
            for y in range(min(height, ridge), height):
                canvas.put(x, y, "█", shade((10, 26, 24), 0.6 + 0.4 * (1.0 - (y - ridge) / max(1, height - ridge))))

        for plant in self.flora:
            sway = math.sin(self.t * 1.4 + plant["phase"])
            for i in range(plant["h"]):
                y = horizon + plant["h"] - i
                x = int(plant["x"] + sway * i * 0.4)
                canvas.put(x, y, "│", hsv(plant["hue"], 0.7, 0.25 + 0.25 * (i / max(1, plant["h"]))))
            tip_y = horizon + 1
            tip_colour = hsv(plant["hue"], 0.5, 0.5 + 0.5 * frame.treble)
            canvas.put(int(plant["x"] + sway * plant["h"] * 0.4), tip_y, "✦", tip_colour)

        for spore in self.spores:
            spore["y"] -= spore["speed"] * (0.4 + frame.treble)
            spore["x"] += math.sin(self.t + spore["y"] * 0.2) * 0.15
            if spore["y"] < 1:
                spore["y"] = float(height - 1)
                spore["x"] = random.uniform(0, width)
            canvas.put(spore["x"], spore["y"], "·", (150, 255, 200))

        ufo_x = width // 2 + int(math.sin(self.t * 0.5) * width * 0.18)
        canvas.put_text(ufo_x - 2, 2, "◖▄▄◗", (200, 235, 255))
        beam = 0.12 + frame.treble * 0.5 + frame.pulse * 0.4
        for y in range(3, horizon):
            half = int((y - 3) * 0.4) + 1
            fade = 1.0 - (y - 3) / max(1, horizon - 3)
            for dx in range(-half, half + 1):
                if (dx + y) % 2 == 0:
                    canvas.put(ufo_x + dx, y, "░", shade((140, 255, 190), beam * fade))


# ---------------------------------------------------------------------------
# Neon tunnel
# ---------------------------------------------------------------------------


class Tunnel(Theme):
    name = "tunnel"
    title = "NEON TUNNEL"

    def draw(self, canvas: Canvas, frame: AudioFrame) -> None:
        width, height = self.width, self.height
        centre_x, centre_y = width / 2.0, height / 2.0
        speed = 0.25 + frame.level * 1.1 + frame.pulse * 0.4
        rings = 16
        for index in range(rings):
            fraction = ((index / rings) + frame.clock * speed * 0.25) % 1.0
            half_w = fraction * width * 0.55
            half_h = fraction * height * 0.5
            hue = (0.72 + fraction * 0.35 + frame.bass * 0.2) % 1.0
            colour = hsv(hue, 0.8, 0.22 + 0.78 * fraction)
            x0, x1 = int(centre_x - half_w), int(centre_x + half_w)
            y0, y1 = int(centre_y - half_h), int(centre_y + half_h)
            for x in range(max(0, x0), min(width, x1 + 1)):
                canvas.put(x, y0, "═", colour)
                canvas.put(x, y1, "═", colour)
            for y in range(max(0, y0), min(height, y1 + 1)):
                canvas.put(x0, y, "║", colour)
                canvas.put(x1, y, "║", colour)

        for spoke in range(8):
            angle = spoke * math.pi / 4.0 + frame.clock * 0.15
            for radius in range(1, min(width, height) // 2):
                if radius % 3:
                    continue
                x = centre_x + math.cos(angle) * radius * 1.9
                y = centre_y + math.sin(angle) * radius
                canvas.put(x, y, "·", (86, 62, 160))

        if frame.pulse > 0.2:
            canvas.put(int(centre_x), int(centre_y), "✦", (255, 255, 255))


THEME_CLASSES = (
    NightCity,
    NeonRibbons,
    Plasma,
    RetroEQ,
    Oscilloscope,
    Aquarium,
    SharkTank,
    AlienWorld,
    Tunnel,
)

THEMES = {theme.name: theme for theme in THEME_CLASSES}
TITLES = {theme.name: theme.title for theme in THEME_CLASSES}
THEME_ORDER = [theme.name for theme in THEME_CLASSES]


def make_theme(name: str, width: int, height: int) -> Theme:
    cls = THEMES.get(name)
    if cls is None:
        raise KeyError(f"unknown theme {name!r} (choose from {', '.join(THEME_ORDER)})")
    return cls(width, height)


__all__ = [
    "THEMES",
    "THEME_CLASSES",
    "THEME_ORDER",
    "TITLES",
    "Aquarium",
    "AlienWorld",
    "NeonRibbons",
    "NightCity",
    "Oscilloscope",
    "Plasma",
    "RetroEQ",
    "SharkTank",
    "Theme",
    "Tunnel",
    "make_theme",
]

#!/usr/bin/env python3
"""SPOTIFY VISUALS — a shuffled, audio-reactive display for the second monitor.

``python spotify_visuals.py`` opens a borderless window on the Dell/secondary
display, reacts to whatever Spotify is playing through the speaker loopback, and
fades between themes (night city, neon abstracts, tanks, alien world, retro EQ)
until the window is closed (Esc/q, Alt+F4 or the taskbar).

Use ``--here`` to run it inside the current console instead of popping a window,
and ``--list-monitors`` / ``--list-themes`` to inspect the targets.
"""

from __future__ import annotations

import argparse
import sys
import time
import traceback
from pathlib import Path
from typing import List, Optional, Sequence, Tuple

import audio_reactive
import visual_core
import visual_themes
import windows_display

APP_NAME = "SPOTIFY VISUALS"
HINT = "q / esc  close      n  next      p  prev      s  shuffle"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="spotify_visuals",
        description="Audio-reactive, auto-shuffling visualizer for the secondary monitor.",
    )
    parser.add_argument("--theme", action="append", default=None, metavar="NAME",
                        help="limit the show to a theme (repeatable); default: all themes")
    parser.add_argument("--list-themes", action="store_true", help="print available themes and exit")
    parser.add_argument("--list-monitors", action="store_true", help="print monitors and exit")
    parser.add_argument("--monitor", default="auto", metavar="SPEC",
                        help="auto, dell, secondary, primary or a monitor index (default: auto)")
    parser.add_argument("--here", action="store_true", help="run in this console instead of popping a window")
    parser.add_argument("--no-position", action="store_true", help="do not move/resize the console window")
    parser.add_argument("--no-maximize", action="store_true",
                        help="keep the exact rect instead of filling the monitor (embeds the window)")
    parser.add_argument("--monitor-rect", default=None, help=argparse.SUPPRESS)
    parser.add_argument("--seconds", type=float, default=0.0, help="stop after N seconds (0 = until closed)")
    parser.add_argument("--fps", type=float, default=24.0, help="frame rate (default 24)")
    parser.add_argument("--hold", type=float, default=42.0, help="seconds per theme before fading (default 42)")
    parser.add_argument("--fade", type=float, default=2.6, help="fade length in seconds (default 2.6)")
    parser.add_argument("--transition", choices=visual_core.TRANSITIONS, default=None,
                        help="force one transition style instead of mixing them")
    parser.add_argument("--order", action="store_true", help="fixed order instead of shuffle")
    parser.add_argument("--seed", type=int, default=None, help="seed for repeatable shuffles")
    parser.add_argument("--synthetic", action="store_true", help="use the demo track instead of speaker capture")
    parser.add_argument("--font-size", type=int, default=22, help="console font size in pixels (default 22)")
    parser.add_argument("--title", default=APP_NAME, help="window title")
    parser.add_argument("--no-hud", action="store_true", help="hide the theme/level overlay")
    parser.add_argument("--headless", action="store_true", help="run the show without drawing (tests)")
    return parser


def resolve_themes(requested: Optional[Sequence[str]]) -> List[str]:
    names = list(visual_themes.THEME_ORDER)
    if not requested:
        return names
    chosen: List[str] = []
    for item in requested:
        for part in item.split(","):
            part = part.strip()
            if not part:
                continue
            if part == "all":
                return names
            if part not in visual_themes.THEMES:
                raise SystemExit(
                    f"unknown theme {part!r}; choose from: {', '.join(names)}"
                )
            if part not in chosen:
                chosen.append(part)
    return chosen or names


def child_argv(args: argparse.Namespace, rect: Optional[Tuple[int, int, int, int]]) -> List[str]:
    """Arguments for the launched window process."""
    argv = [str(Path(__file__).resolve()), "--here"]
    if rect:
        argv += ["--monitor-rect", f"{rect[0]},{rect[1]},{rect[2]},{rect[3]}"]
    for theme in args.theme or []:
        argv += ["--theme", theme]
    argv += [
        "--fps", str(args.fps),
        "--hold", str(args.hold),
        "--fade", str(args.fade),
        "--font-size", str(args.font_size),
        "--title", args.title,
    ]
    if args.transition:
        argv += ["--transition", args.transition]
    if args.order:
        argv.append("--order")
    if args.seed is not None:
        argv += ["--seed", str(args.seed)]
    if args.synthetic:
        argv.append("--synthetic")
    if args.no_hud:
        argv.append("--no-hud")
    if args.seconds:
        argv += ["--seconds", str(args.seconds)]
    if args.no_position:
        argv.append("--no-position")
    if args.no_maximize:
        argv.append("--no-maximize")
    return argv


def print_monitors() -> None:
    monitors = windows_display.list_monitors()
    if not monitors:
        print("No monitors reported by this platform.")
        return
    target = windows_display.pick_monitor(monitors, "auto")
    print("Monitors:")
    for monitor in monitors:
        marker = "  <- target" if target and monitor.index == target.index else ""
        print(f"  {monitor.describe()}{marker}")


def _run_loop(args: argparse.Namespace, themes: Sequence[str], terminal: windows_display.Terminal) -> int:
    source = audio_reactive.open_source(synthetic=args.synthetic)
    analyzer = audio_reactive.SpectrumAnalyzer(
        samplerate=source.samplerate, blocksize=source.blocksize
    )
    frame_interval = 1.0 / max(1.0, float(args.fps))
    misses = 0

    try:
        with terminal:
            columns, lines = terminal.scene_size()
            show = visual_core.Show(
                themes,
                visual_themes.make_theme,
                columns,
                lines,
                hold=args.hold,
                fade=args.fade,
                shuffle=not args.order,
                transition=args.transition,
                seed=args.seed,
            )
            show.set_titles(visual_themes.TITLES)
            if terminal is not None:
                terminal.sync_buffer(columns, lines)

            started = last = time.perf_counter()
            hint_until = started + 9.0
            while True:
                now = time.perf_counter()
                dt = min(0.25, max(0.001, now - last))
                last = now
                if args.seconds and now - started >= args.seconds:
                    break

                key = terminal.read_key()
                if key == "quit":
                    break
                if key == "next":
                    show.skip(1)
                elif key == "prev":
                    show.skip(-1)
                elif key == "shuffle":
                    show.shuffle = not show.shuffle

                size = terminal.scene_size()
                if size != (show.width, show.height):
                    show.resize(*size)
                    terminal.sync_buffer(*size)

                block = source.read()
                if block is None:
                    misses += 1
                    if misses >= 4 and not source.synthetic:
                        source.close()
                        source = audio_reactive.SyntheticSource(blocksize=analyzer.blocksize)
                        analyzer = audio_reactive.SpectrumAnalyzer(
                            samplerate=source.samplerate, blocksize=source.blocksize
                        )
                        misses = 0
                    frame = analyzer.analyze(None, dt)
                else:
                    misses = 0
                    frame = analyzer.analyze(block, dt)

                canvas = show.update(dt, frame)
                if not args.no_hud:
                    visual_core.draw_hud(
                        canvas,
                        show.title(show.shown_name()),
                        source.label,
                        frame,
                        seconds_left=None if show.fading else max(0.0, show.timer),
                        hint=HINT if time.perf_counter() < hint_until else None,
                    )
                if not args.headless and not terminal.draw(canvas):
                    break

                spent = time.perf_counter() - now
                if spent < frame_interval:
                    time.sleep(frame_interval - spent)
    finally:
        source.close()
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    windows_display.enable_dpi_awareness()
    args = build_parser().parse_args(argv)

    if args.list_monitors:
        print_monitors()
        return 0

    if args.list_themes:
        print("Themes (shuffled unless --order):")
        for name in visual_themes.THEME_ORDER:
            print(f"  {name:<12} {visual_themes.TITLES[name]}")
        return 0

    themes = resolve_themes(args.theme)
    rect = windows_display.parse_rect(args.monitor_rect)
    monitor = None

    if rect is None and not args.here and not args.headless and windows_display.IS_WINDOWS:
        monitor = windows_display.pick_monitor(windows_display.list_monitors(), args.monitor)
        if monitor is None:
            print(f"No monitor matched {args.monitor!r}; running in this console instead.")
        else:
            rect = monitor.rect

    if windows_display.IS_WINDOWS and not args.here and not args.headless:
        child = child_argv(args, rect)
        process = windows_display.launch_detached(child, cwd=Path(__file__).resolve().parent)
        if process is not None:
            where = monitor.describe() if monitor else "default position"
            print(f"Launched on {where}.")
            print("Close it with Esc/q in that window, Alt+F4, or the taskbar.")
            return 0

    terminal = windows_display.Terminal(
        rect=None if args.no_position else rect,
        font_size=args.font_size,
        title=args.title,
        chrome=not args.no_position,
        maximize=not args.no_maximize,
    )
    try:
        return _run_loop(args, themes, terminal)
    except KeyboardInterrupt:
        return 0
    except Exception:  # noqa: BLE001 - keep a popped window open on failure
        traceback.print_exc()
        if not args.headless:
            try:
                input("\nPress ENTER to close this window…")
            except Exception:  # noqa: BLE001
                pass
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

# Visuals tab (audio-reactive display)

Route `visuals` under **Operations**. The tab hosts a Spotify-reactive ASCII visualizer inside Downpour so the Dell
monitor can show visuals and the rest of the app at the same time.

## What it does

- Nine themes: night city, neon drift, plasma, retro LED equalizer, oscilloscope, aquarium, shark tank, alien world,
  neon tunnel. Themes shuffle (or play in order) and fade into each other with crossfade, dissolve or wipe.
- Reacts to the **default speaker** through WASAPI loopback (SoundCard). It never opens a microphone and never reads
  audio for analysis or storage.
- Draws only: no system changes, no network, no telemetry.

## How it is embedded

`VisualsHost` starts the bundled Python app (`tools\visuals\spotify_visuals.py`) with a fixed, allow-listed argument
list (script path, stage rect, fps, font size, a constant theme id, an optional `--order`). No shell is used, no
user-supplied argument reaches the process, and the Python executable is resolved from `PATH` or `DOWNPOUR_PYTHON`.

The visualizer creates its own borderless console window; the host sets the Downpour window as its owner (so it hides
with Downpour and does not float over other apps) and keeps it positioned over the page's stage border with
`SetWindowPos`. A 120 ms dispatcher timer re-aligns it when the window is resized. Leaving the tab stops the process;
returning resumes it.

## Controls

- Start/Stop, theme picker (or "All themes · shuffle"), shuffle toggle.
- Keys inside the visuals: `q`/`Esc` close, `n` next theme, `p` previous, `s` toggle shuffle.

## Requirements and failure states

- Python 3.11+ on `PATH` (or `DOWNPOUR_PYTHON`), with `SoundCard` installed. If Python or the script is missing the tab
  shows that reason and does nothing else.
- If loopback cannot be opened, the visualizer falls back to a generated demo track and labels itself `demo track`.
- The tab needs a reasonably sized window (about 240 x 140 physical pixels for the stage); otherwise it reports that the
  stage is too small.

## Source of truth

The Python visualizer is developed in the separate `screensaverscripts` project
(`audio_reactive.py`, `visual_core.py`, `visual_themes.py`, `windows_display.py`, `spotify_visuals.py`,
tests in `tests/`). `tools/visuals` in this repository is a shipped copy; re-copy those five files after changing the
visualizer. The visualizer's own test suite (`python -m pytest`) belongs to that project.

## Verification done

- `dotnet build src/Downpour.Desktop/Downpour.Desktop.csproj -c Debug` — clean.
- Python visualizer: 61 pytest checks, headless runs of all themes and transitions, and a real window placed exactly on
  the secondary (Dell) monitor, borderless, surviving another app launching on the primary.
- The embedded rect path (`--no-maximize --monitor-rect …`) was exercised outside the app; the WinUI page itself has not
  been visually inspected in a running build.

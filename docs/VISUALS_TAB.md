# Visuals (audio-reactive display)

Route `visuals` under **Operations**. The tab is a native part of Downpour: Skia draws straight onto the page, the
same process handles Windows audio, and no Python, console window or helper executable is involved.

## What it does

- Forty-eight themes, each built from layered, animated elements and shuffled/crossfaded every 42 s:
  - The original twenty: night city, neon drift, plasma, retro LED equalizer, oscilloscope, aquarium, shark tank, alien
    world, neon tunnel, aurora, data rain, hyperspace, synth grid, vectorscope, ember field, kaleidoscope, ripples,
    galaxy, spectrogram, circuit board.
  - Eight scene studies in `VisualThemesMore.cs`: molten metal (a scrolling lava height field with crust and sparks),
    wormhole (a perspective star tunnel), snowfall (parallax flakes with wind gusts), rain on glass (drops, beaded
    trails and fog), fireworks (shells, burst particles and smoke), helix (a rotating DNA strand), orrery (orbiting
    planets and a sun), wire terrain (a vector landscape).
  - Eight more in `VisualThemesMore2.cs`: bubbles (rising spheres with highlights), lissajous curves, radial
    equalizer (the 64 bands in a ring with peak caps), swarm (boid-like particles that splash on a kick), truchet
    (flipping arc tiles), prism (a glass triangle splitting a beam into a spectrum fan), clockwork (meshing brass
    gears on a blueprint grid) and night bloom (a dusk garden that opens petal by petal with the bands).
  - Twelve original scene studies in `VisualThemesGames.cs`, inspired by the racing and open-world games in the
    library and drawn only from primitives (no game art or logos): Slab City (lowriders and chrome under a neon
    skyline), Night Garage (a tuner bay with light tubes), Heat Pursuit (red/blue cones over a night highway), Canyon
    Run (dusk ridges and a winding road), Festival Run (a stage, laser fans and a crowd), Crash Lab (a deforming
    wireframe chassis and shockwaves), Loop Track (orange loops with a comet car), Wasteland (mesas, dust devils and
    cracked earth), Palm Sunset (a striped sun, palms and a neon grid), Drift Smoke (a sideways coupe, skid arcs and
    tire smoke), Voxel World (blocky hills and floating cubes) and Rally Stage (headlights through a night forest).
  Every theme exposes an accent colour used by the HUD, the beat flash and the edge glow.

### Game-inspired scenes

The twelve latest scenes are original compositions; their titles and art do not reproduce game names, logos or
assets. They were designed as homages to games in this machine's library:

| Scene | Inspired by |
| --- | --- |
| Slab City | Midnight Club 3 lowrider culture |
| Night Garage | Need for Speed Underground tuner garages |
| Heat Pursuit | Most Wanted police chases |
| Canyon Run | Carbon canyon roads |
| Festival Run | Forza Horizon festival stages |
| Crash Lab | BeamNG.drive soft-body crashes |
| Loop Track | Hot Wheels track loops |
| Wasteland | FUEL's open desert |
| Palm Sunset | 80s Vice City sunsets |
| Drift Smoke | drift-racing smoke and skid arcs |
| Voxel World | block-building sandbox worlds |
| Rally Stage | night rally stages |
- Audio analysis: true stereo capture (left and right taps, not just the left channel) with stereo width,
  L/R correlation and per-channel levels; 64 log-spaced bands with adaptive per-band gain, spectral centroid and
  flatness, five region envelopes (sub, bass, mid, treble, air), spectral-flux beat detection, kick/snare/hat
  classification, tempo estimate and 256-point left/right waveforms.
- Beat-driven compositor: a colour grade, camera roll and push-in, sliced scene offsets, scaled echo ghosts, an
  always-on chromatic lens fringe that widens on hits, a theme-accent beat flash, tight plus wide bloom, 220 parallax
  dust motes plus a 24-disc out-of-focus bokeh layer, cached film grain, a CRT sweep and scanlines/vignette, all
  composed in the 960 x 540 design space and letterboxed to the panel.
- HUD: theme ordinal and hold progress, source and mode, fps with scene/composite/present milliseconds, BPM, flux,
  brightness, peak and clip, a waveform ribbon, kick/snare/hat/beat LEDs and a 64-band spectrum with peak caps.
- Reacts to speaker output through WASAPI loopback (never a microphone). It reads levels only and stores no audio.
- Draws only: no system changes, no network, no telemetry.

## Capture

`LoopbackAudioSource` enumerates every active render endpoint, opens a loopback tap per device on its own background
thread, and follows whichever output is actually playing. This matters because the display showing the visuals usually
has no speakers and Windows may route Spotify to a different monitor or DAC; tapping only the default endpoint records
silence in that setup.

Switching is deliberately sticky: the show only leaves an output that has gone silent (RMS below 0.004 for ~0.4 s),
so a quiet passage cannot hand the show to a noisy line. The HUD names the captured output, the frame rate, the tempo
and the seconds until the next theme. If no loopback can be opened the show runs on a generated demo track.

## Presentation

`VisualPresentation` is the single renderer used by the tab and offline proof renders. It draws the theme once into a
cached 960 x 540 bitmap, composites trails, camera motion, glitch slices, chromatic aberration, two bloom passes and
the cached scanline/vignette/grain overlay at that resolution, and presents the result with one scaled blit plus a
vector HUD. Night City bakes its three skyline layers into `SKPicture`s and every theme reuses shared paints, so the
added detail does not allocate per element per frame. Glitch slices and bloom are gated to
strong beats, so calm frames stay cheap. This replaced an `SKPicture`-replay compositor that cost 74 ms/frame at 540p
and 167 ms at 1080p; the bitmap compositor measures 19-31 ms/frame depending on window size (including the audio
harness), and about 18 ms in the live loop.

## Controls

- **START VISUALS** on the Dashboard opens the Visuals tab and starts the show in one click (it navigates with a
  start flag that the page reads from `NavigationEventArgs.Parameter`); **Start visuals** / **Stop visuals** in the
  tab; **Next theme**;
  theme picker ("All themes · shuffle" by default).
  F11 toggles a fullscreen canvas while the session is running: F11 opens a separate borderless top-level window hosting the same SKXamlCanvas (styled black, icon from Assets/AppIcon.ico). Its bounds come from `DisplayArea.GetFromWindowId` for the **main window**, so it opens on the display Downpour is currently on (for example the Dell monitor) instead of the primary display; as a maximized borderless window it may extend a few pixels past the work area. F11 or Esc closes it. The 60 fps frame timer keeps running in fullscreen and invalidates the fullscreen canvas (the page canvas is left alone while the overlay is open), so the show never freezes. The overlay draws through the normal `Draw(SKCanvas, SKImageInfo)` path at the 960 x 540 design resolution, and `VisualPresentation` scales it to the window. Closing the overlay restores the page canvas and re-activates the main window; stopping the session closes the overlay too.
  Everything else runs inside the main Downpour window; this fullscreen window is a dedicated owned overlay, not a separate visuals process.
- `NativeVisualsSession.Tick()` is driven at 60 fps from a `DispatcherQueueTimer`; leaving the tab stops capture and
  drawing and returning resumes it.

## Files

- `Visuals/VisualAudio.cs` — multi-output WASAPI loopback, demo track, FFT/envelope/transient analyzer.
- `Visuals/VisualThemes.cs` — the first eleven Skia themes, design-space layout and the shuffle/crossfade show.
- `Visuals/VisualThemesExtra.cs` — the nine additional themes (hyperspace, synth grid, vectorscope, ember field,
  kaleidoscope, ripples, galaxy, spectrogram, circuit board).
- `Visuals/VisualThemesMore.cs` — eight scene studies (molten, wormhole, snowfall, rain on glass, fireworks, helix,
  orrery, wire terrain).
- `Visuals/VisualThemesMore2.cs` — eight more (bubbles, lissajous, radial EQ, swarm, truchet, prism, clockwork,
  night bloom).
- `Visuals/VisualThemesGames.cs` — twelve original scene studies, from Slab City to Rally Stage.
- `Visuals/VisualPresentation.cs` — scene recording, glitch/grade pass and HUD.
- `Visuals/NativeVisualsSession.cs` — engine lifecycle, ticking and drawing.
- `Pages/VisualsPage.xaml(.cs)` — the tab.

## Verification

- `dotnet build src/Downpour.Desktop/Downpour.Desktop.csproj -c Debug|Release` — clean.
- Native harness (real loopback, live music): 4 outputs found, follows the playing output, ~30 fps at 720p, 117 frames
  over 4 s with no renderer exceptions.
- Loopback levels on the development machine: RMS 0.03–0.54, level up to 0.97, beats firing.
- Live run of the Debug publish: the page reports `Live` and `Following D24f-J09 (NVIDIA High Definition Audio)
  loopback (4 outputs)`; every theme was cycled with a shortened hold and the process stayed responsive with no
  renderer exception or crash-log entry.
- After the 36-theme expansion: `dotnet build Downpour.slnx -c Debug` and `dotnet test Downpour.slnx -c Debug`
  ran clean (the solution's full suite), and the app was launched with several of the new themes selected and the
  crossfade cycled, with no renderer exception or crash-log entry.
- After the 48-theme expansion: the same build is clean; 1387 tests pass. A reflection harness instantiated every
  one of the 48 themes against the built assembly and rendered six frames each at 960 x 540 — no exceptions, no
  blank frames, and 238/240 frame transitions changed; it also confirmed the generated picker has 49 unique entries
  (48 themes plus shuffle). A UIA run on the Dashboard found the `Start visuals` button, invoked it, and the Visuals
  page then reported `Live` with the page's Start button showing `Stop visuals`. The start flag travels as the
  navigation parameter, so a failed navigation cannot leave a pending request, and the picker is derived from
  `VisualShow.Catalog` rather than a second hand-maintained list.
- Direct scene cost for the twelve new themes, 960 x 540, 120 frames after warm-up, measured both idle and while
  the show was running: median 2.3-8.2 ms and p90 3.1-9.3 ms (Slab City is the heaviest at about 8.2 ms under
  load), leaving room inside a 16.7 ms frame; these numbers exclude the presentation pass and are not a fullscreen
  4K measurement. The graded/aberrated output has not been inspected frame by frame on every display size.

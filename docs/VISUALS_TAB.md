# Visuals (audio-reactive display)

Route `visuals` under **Operations**. The tab is a native part of Downpour: Skia draws straight onto the page, the
same process handles Windows audio, and no Python, console window or helper executable is involved.

## What it does

- One hundred themes, each built from layered, animated elements and shuffled/crossfaded every 42 s:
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
  - Fifty-two more in `VisualThemesPack.cs` and `VisualThemesPack2.cs`, which take the catalogue to one hundred:
    - Scene studies: a gyroscopic Wiggle Ring with three counter-rotating orbital cages, a plasma iris, spectrum
      spikes, hexagonal kick shockwaves and orbital sentinels; nested rotating hexagons over a vortex (Hex Rings); a
      full FFT HUD with mirrored bars, a waveform and readouts (Spectrum HUD); a branching lightning tree (Neural
      Storm); a Bass Reactor whose segmented containment arcs, vents, shockwaves and tri-blade core answer the low end; plus
      Glitch Core, Datamosh, Signal Loss, VHS Dream, Mycelium, Synapse, Coral Reef, Zen Garden, Ink Flow, Fiber
      Optic, Magnetar, Quasar, Pulsar, Gravity Well, Satellite, Meteor Shower, Dune Sea, Monolith, Tesseract,
      Fractal Tree, Solar Flare and Abyss.
    - Five families of five, each with its own palette and geometry: Mandala / Rosette / Dreamcatcher / Lotus / Sri
      Yantra, Orion / Andromeda / Pleiades / Cygnus / Lyra, Silk / Lagoon / Light Veil / Undertow / Currents, Pixel
      Rain / 8-Bit Sky / Mosaic / Block Wave / Arcade, and Atom / Orbits / Gyroscope / Solaris / Electron. The five
      family renderers share code but differ in petal counts, star seeds, ribbon counts, pixel sizes and orbit
      counts, so they do not read as recolours. The mandala family adds concentric guide rings, radial filigree,
      an orbit bead row and a layered core; the constellation family adds a dust field and a five-star hero
      asterism.
  Every theme exposes an accent colour used by the HUD.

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
- Beat-driven compositor: a colour grade, camera roll and push-in, segmented glitch tears, an edge-only chromatic lens
  fringe that widens on hits, a fixed tight plus wide bloom, 220 parallax dust motes plus a soft lens-disc bokeh layer,
  a low-alpha top key light, a thin anamorphic streak on strong low end, cached film grain, a CRT sweep and
  scanlines/vignette, all composed in the 960 x 540 design space and letterboxed to the panel. Bokeh discs use a
  pre-rendered soft sprite tinted by the theme accent (some warm), and dust drifts toward the louder stereo side. Both
  are element-level atmosphere, not frame flashes. Nothing brightens the whole frame with the beat: there is no beat
  flash, no echo ghost and no kick-driven glow, and no theme fires a whole-frame flash, strobe or zoom pulse, so the picture stays at a
  steady exposure. Beat-driven *element* motion inside a scene (a pulse running along a trace, embers swelling,
  petals opening, particles spreading) stays, because that is the show, not a flash.
- HUD: theme ordinal and hold progress, source and mode, fps with scene/composite/present milliseconds, BPM, flux,
  brightness, peak and clip, a waveform ribbon with an accent area fill, kick/snare/hat/beat LEDs and a 64-band
  spectrum with peak caps. Thin accent corner brackets frame the viewport; the spectrum keeps its meter hue ramp
  so it reads as a measurement rather than decoration.
- New beat effects on top of the existing compositor: a slow beat halo (a thin accent ring expanding from the centre
  over about a second, started at most 2.5 times a second and faded monotonically) and a dozen tiny beat sparks. The
  glitch slices, RGB lens tear, camera move, bloom, trails, sparks and grain all stay at full strength.
- Kuro, the black cat from the Sakura Sentinel dashboard scene, sits small above the waveform in the left corner
  (`VisualCat.cs`), about the size he is on the dashboard and drawn from behind the way he sits in the dashboard
  scene. He faces the show with the viewer, with no face turned to the person watching, so nothing about him stares.
  He now behaves like the reference cats rather than a mascot: he sits and breathes; loafs with his paws tucked and
  his tail wrapped around him; washes a shoulder with a dipping head; stretches when he gets up; flicks an ear;
  lifts his tail when the bass hits; and every 13-30 seconds turns his head over his shoulder for less than two
  seconds - one amber eye, a pale chin, a few whiskers - then looks back at the picture. His hind paws show pale
  sock tips and pink toe beans, and his tail has a pale tip. Same black fur, accent rim light, cyan HUD collar and
  tag as the dashboard cat. Everything he does is small element-level motion in the corner, so he never flashes or
  changes the exposure of the frame.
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

Capture latency is part of the show: each tap asks for a 20 ms shared-mode buffer, falling back to 50 ms and then
100 ms on drivers that refuse it, polls the capture client at 1 ms and runs at above-normal priority. The analyzer
weights the newest samples with a rising half-cosine window (a symmetric Hann window puts its peak on audio that is
already ~21 ms old) and uses 5 ms band, 8 ms region and 8 ms level attacks; releases are unchanged. Beat detection now fires from a
120 ms gap instead of 160 ms and a 1.25x bass-flux threshold instead of 1.35x, so kicks land one frame sooner. A synthetic
60 Hz onset in the newest 16.7 ms of audio reaches Bass 0.74, Level 0.72 and a Kick on the very next 60 fps frame.
This is the analyzer and buffer-request budget, not a measurement of the physical speaker-to-screen delay.

## Presentation

`VisualPresentation` is the single renderer used by the tab and offline proof renders. It draws the theme once into a
cached 960 x 540 bitmap, composites trails, camera motion, glitch slices, an edge-only chromatic fringe, two bloom
passes and the cached scanline/vignette/grain overlay at that resolution, then presents the result with one smooth blit
and a vector HUD. The fullscreen window paints the HUD at the window's native resolution, so the text stays crisp at
1920 x 1080; the scene stays at 960 x 540 and is upscaled once. Night City bakes its three skyline layers into
`SKPicture`s and themes reuse shared paints where they can; the two new bass themes still build a handful of small paths,
shaders and glow paints per frame, as the other pack themes do. Glitch
slices are gated to strong beats and the bloom only runs while the track is audible (never per beat), so quiet frames
stay cheap. The full-frame chromatic aberration was two full-screen copies and cost ~10 ms at 960 x 540; the edge-only
fringe keeps the look at about 1 ms. An experiment at 720 x 405 was rejected because fullscreen looked soft.

## Photosensitivity

The show is built to be safe to watch. No theme flashes, strobes or lifts the whole frame on a beat, and the
compositor replaces the old beat flash with a reactive core that grows, rotates and evolves across the beat
fade (gyro arcs, a wobble ring and spectrum spikes), so a beat is drawn as motion (an evolving instrument,
a camera push, particles) rather than a jump in exposure. It stays low-contrast, thin-stroked and monotonic.

The show is built to be safe to watch without being dulled. Every effect — camera move, glitch slices, lens tear,
bloom, trails, sparks and Kuro — stays at full strength. Reduce motion in Settings is a separate dashboard preference
(it pauses the continuous rain/star/aurora animation) and does not touch the Visuals show.

Measured on an offscreen probe (`%TEMP%\downpour-probe`, not part of the repository): a 6 s beat train at 60 fps
and 120 BPM, comparing mean frame luminance. The largest frame-to-frame step is 0.36 % of white for Night City,
0.75 % for Circuit, 1.10 % for Alien, 1.36 % for Helix and 3.29 % for Molten (element-level embers and beads, not a
whole-frame flash). The full compositor moves by 0.0049 of full white over a kick, which is the camera move. Every
theme that used to flash the whole frame reports a 0.00 % change, and the halo adds 0.0002 of full white when it
fires on a still scene.

## Controls

- **START VISUALS** on the Dashboard opens the Visuals tab and starts the show in one click (it navigates with a
  start flag that the page reads from `NavigationEventArgs.Parameter`). **FULLSCREEN VISUALS**, beside **Update
  Downpour** in the same Dashboard header (committed as a9ae0ae; not in v0.1.44), starts the show and
  opens the borderless overlay immediately, with no second click; Esc or F11 returns to the page. Also **Start visuals** / **Stop visuals** in the tab; **Fullscreen** (the on-screen twin of F11: it starts the show if it is stopped, then opens the overlay; F11 or Esc returns); **Next theme**;
  theme picker ("All themes · shuffle" by default). **N** / **P**, or the right / left arrow keys, move the
  selection by one theme and wrap across the 100 themes (shuffle stays a picker choice) in the tab and
  inside the fullscreen overlay; **Next theme** does the same as N and works while the show is stopped;
  Ctrl/Alt are left to other shortcuts, and an open picker or a text field keeps the keys for itself. On
  shuffle, the first press pins the theme after (or before) the one on screen, so stepping continues from what
  you are watching instead of starting at the top of the list.
- **C** cycles the clock style in the tab and in the fullscreen overlay through a **one-hundred-style** catalogue,
  one per theme. Indices 0-7 stay Digital, Analog, Nixie, Sci-Fi, Steampunk (brass digits in a toothed bezel with two
  turning gears), Flip (split-flap cards that fold on the second), Binary (twenty-four BCD bits with the digits
  underneath) and Matrix (green readout over glyph rain seeded per second), so a stored choice keeps the same clock.
  The other ninety-two are variants of those plus seven-segment, dot-matrix, Roman numeral, orbit, BCD bar, word,
  Morse, hex, sundial, gauge, compass, progress-ring, stacked and neon families. The choice is saved
  (`AppPreferences.VisualsClockStyle`), and the bottom hint names the style on screen. The clock owns a fixed
  top-centre plate; the track title and every right-hand readout are trimmed to the columns beside it, so a long title
  cannot run under the numerals.
  F11 toggles a fullscreen canvas while the session is running: F11 opens a separate borderless top-level window hosting the same SKXamlCanvas (styled black, icon from Assets/AppIcon.ico). By default its bounds come from `DisplayArea.GetFromWindowId` for the **main window**, so it opens on the display Downpour is currently on (for example the Dell monitor) instead of the primary display; Settings → Displays can pin fullscreen Visuals to a chosen display, and an explicit `--display` launch option still takes precedence; as a maximized borderless window it may extend a few pixels past the work area. F11 or Esc closes it. The 60 fps frame timer keeps running in fullscreen and invalidates the fullscreen canvas (the page canvas is left alone while the overlay is open), so the show never freezes. The overlay draws through the normal `Draw(SKCanvas, SKImageInfo)` path: the scene is
  composed at the 960 x 540 design resolution, and the HUD is painted at the window's native size. Closing the overlay restores the page canvas and re-activates the main window; stopping the session closes the overlay too.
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
- `Visuals/VisualThemesPack.cs` — thirteen themes (wiggle ring, hex rings, spectrum HUD, neural storm, bass reactor,
  glitch core, signal loss, VHS dream, mycelium, synapse, coral reef, zen garden, ink flow).
- `Visuals/VisualThemesPack2.cs` — fourteen scene studies plus the five five-strong families, to one hundred themes.
- `Visuals/VisualCat.cs` — Kuro, drawn and animated for the show.
- `Visuals/VisualPresentation.cs` — scene recording, glitch/grade pass, beat halo and sparks, Kuro, and the HUD
  with forwarding clock members.
- `Visuals/VisualClock.cs` — the clock zone constants, the one-hundred-style catalogue and every clock renderer.
- `Visuals/NativeVisualsSession.cs` — engine lifecycle, ticking and drawing.
- `Pages/VisualsPage.xaml(.cs)` — the tab.

## Verification

- `dotnet build src/Downpour.Desktop/Downpour.Desktop.csproj -c Debug|Release` — clean.
- Native harness (real loopback, live music): 4 outputs found, follows the playing output; the fullscreen overlay opens
  at 1926 x 1086 with the HUD at native resolution. Frame pacing in an automated background launch is capped near
  30 fps by the compositor, so that number is not an active-window 60 fps proof.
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
- After removing the beat flashes and strobes: `dotnet build Downpour.slnx -c Debug` is clean (0 warnings) and the
  full suite passes 1585/1585. An offscreen probe (`%TEMP%\downpour-probe`, not part of the repository) loads the
  built `Downpour.Desktop.dll` by reflection, instantiates every theme, and renders each one twice at 320 x 180 —
  once with the analysed level at 0.4 and no beat, once with the same level plus a full kick — then compares mean
  luminance. Every theme that used to flash the whole frame reports a 0.00 % change, and the full compositor
  (bloom, trails, camera, aberration, glitch, particles, HUD) moves by 0.4 % of full white (0.1257 -> 0.1304),
  which is the camera move, not a flash. The largest remaining changes are element-level beat motion inside a
  scene (pulses running along the circuit traces, embers swelling, petals opening); no whole-frame flash, tint,
  lightning, centre burst or zoom pulse remains. The rebuilt app also ran fullscreen on the Dell (display at
  x=1920, theme RAIN ON GLASS over the D24f-J09 loopback) with the flashes gone; the HUD read a 27-30 ms
  composite, and both bloom passes are skipped while the track is silent.
- After the hundred-theme expansion and Kuro: the build is clean (0 warnings), the full suite passes 1585/1585, and
  the reflection probe reports `ThemeCount` = 100 and renders ten of the new themes at 640 x 360 (wiggle ring, hex
  rings, neural storm, spectrum HUD, bass reactor, synapse, mandala, Orion, silk, pixel rain) without an exception.
  Kuro is drawn by the same compositor in every one of those renders. The halo contributes 0.0002 of full white when
  it fires on a still scene, so it is a soft accent ring rather than a flash. The app was then relaunched fullscreen
  on the Dell.
- Warm scene cost of the whole catalogue: the probe renders every one of the 100 `VisualShow.Catalog` instances for
  50 frames at 960 x 540 with noise-driven bands and records `LastSceneMs` after a 10-frame warm-up. All 100
  rendered without an exception. The worst medians were ink-flow and night-city at 11.5 ms, kaleidoscope 10.9 ms,
  wormhole and plasma 10.0 ms, fiber-optic 9.8 ms and coral-reef 8.1 ms (p90 10.0 ms); everything else is below
  8.5 ms, inside the 16.7 ms frame budget at design resolution. Coral Reef first measured 86.6 ms and was brought
  down by cutting its fan recursion from five levels of five stems to four levels of three.
- Direct scene cost for the twelve new themes, 960 x 540, 120 frames after warm-up, measured both idle and while
  the show was running: median 2.3-8.2 ms and p90 3.1-9.3 ms (Slab City is the heaviest at about 8.2 ms under
  load), leaving room inside a 16.7 ms frame; these numbers exclude the presentation pass and are not a fullscreen
  4K measurement. The graded/aberrated output has not been inspected frame by frame on every display size.

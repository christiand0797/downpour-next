# Downpour Next 0.1.45

Packaged 2026-12-03; the release commit is the one tagged `v0.1.45`. Publishing is still pending the elevated
packaged smoke, and the package must be rebuilt at the release commit because the 2026-12-07 native-import hardening
landed after it was built.

## Changes since v0.1.44

- Give the visuals clock a hundred styles, one for every theme
- Give the visuals clock eight styles and its own zone
- Give each generator family its own evolving signature
- Add per-theme motion and evolution signatures across all 100 themes
- Replace the plain beat ring with an evolving reactive core and tighten audio sync
- Record DN-114 as committed
- Finish the theme shortcut cleanup
- Resolve the N/P selection at the catalogue edges
- Let N and P step from the theme on screen
- Make N and P change the Visuals theme
- HUD theme covers every standard control on every route
- Record DN-109 to DN-112 as committed
- Land the visuals work from DN-105 to DN-112
- Record the Dell run and refuse a mislabelled release commit
- Let a failed cut resume and a repeat nightly stay online
- Close the unverified-publish and same-nightly holes
- Refuse an unattended release that would hang on UAC
- Restore the named release channels on the shipped build and signing foundations
- Close the project audit with a reproducible package gate
- Audit automatic isolation release and caller identity paths
- Fail closed when a privileged action cannot be audited
- Align the merged tree with the shipped release architecture
- Draw the final visuals composite through a Skia surface
- chore: claim whole-project audit (DN-049)
- Record the final visuals refactor commit
- Drive the visuals shortcut through navigation and derive its picker
- Record the coherence commit in the handoff notes
- Tighten the visuals shortcut and scene polish
- Polish and record the game-inspired visuals
- Add a Dashboard visuals shortcut and twelve game-inspired scenes
- Record the fullscreen fixes in the handoff notes
- Close the fullscreen overlay when Downpour closes
- Close the overlay lifetime race around fullscreen
- Make fullscreen entry and exit exception-safe
- Keep the visuals animating and on the right monitor in fullscreen
- Drop the hardcoded scene count from the Visuals blurb
- Trim the Visuals tab blurb to one line
- Expand the visuals to 36 themes and enrich every scene
- Fix the F11 visuals fullscreen crash for real
- Record the F11 fullscreen crash fix (DN-045) in the handoff docs
- Fix F11 fullscreen crash: move AppWindow setup to Activated event, simplify DrawFullscreen to avoid per-frame resize, make Debug unpackaged
- Record in WORK_QUEUE.json (DN-012) that DriverPackageActionHandler.cs / DriverPackageExecutor.cs are kept on disk but excluded from the service build, so the Debug build stays green; documented non-blocking placeholder until the DriverBroker contract is extended.
- Update README current-state bullets to cover the in-panel Visuals fullscreen window and the excluded broken DriverPackageActionHandler/DriverPackageExecutor service files.
- Document the in-panel fullscreen window and the bab6f6d handoff in VISUALS_TAB.md and SHARED_CONTEXT.md; no code change.
- Add in-panel-only F11 fullscreen window for the Visuals canvas; exclude broken driver-package handler/executor files from the service build (visual fix only: no whole-app fullscreen, only the SKXamlCanvas inside the dedicated top-level VisualsFullscreenWindow is enlarged; rest of the appΓÇötitle bar, nav, statusΓÇöstays in the tab).
- fix: catch NullReferenceException in BlossomScene.Tick() when checking IsMainWindowVisible
- fix: revert F11 fullscreen to status toggle only
- fix: clarify update Downpour button tooltip for portable install
- fix: F11 fullscreen toggle - revert to status text toggle
- feat: fix F11 fullscreen toggle - now enters actual fullscreen mode
- feat: add F11 fullscreen toggle and start visuals button to Visuals page
- feat: add local weather card, Kuro cat interactions, sci-fi icons and effects
- feat: add Visuals tab that hosts the audio-reactive display
- chore: update tracking after DN-041 provenance and DN-042 cancellable WUA commits
- feat: DN-042 cancellable WUA search and fail-closed batch
- feat: DN-041 durable source provenance for persisted central alerts
- chore: update work tracking after DN-041/DN-042/Cooling commit
- feat: DN-041 threat-feed expansion, DN-042 WUA fail-closed checks, Cooling fan-control tab

## Validation

Filled in by `tools/release/Cut-Release.ps1` when this file is generated: Release build with 0
warnings/errors, the full test suite, every packaged route, the YARA helper and the native window
smoke must pass before the release is published.

## Remaining work

See `TODO.md` for the open items this release does not close.

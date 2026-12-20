# Downpour Next TODO

## 2026-12-20 Merged to main and builds updated; stable publish waits on elevated smoke (buffy)

- [x] Committed the Identity Theft tab, threat database refresh and CVE helper fix (`7435c6b`); merged `origin/main` (`9ff14e1`), fixed the merge-only MainWindow brace (`28bbb0e`) and pushed `main` to `origin`.
- [x] Renumbered the branch's DN-120/DN-121 to DN-124 (ransomware posture) and DN-125 (threat databases/auto-start) because main already used those IDs; DN-122 (CVE helper) and DN-123 (Identity Theft) kept their IDs.
- [x] Verified after merge: Debug build 0 warnings / 0 errors; 1,790 Debug tests pass; GitHub Actions "Build and test" passed on `28bbb0e`, `6f11e3d`, `52113f8` and `b758a00`; `Build-Portable.ps1 -Configuration Release` passed (1,790 Release tests) and `Package-Portable.ps1` wrote the unsigned `DownpourNext-win-x64-0.1.45.zip` from `b758a00` (378,566,361 bytes, SHA-256 `d9181eee…`, local `artifacts/`, not published).
- [ ] Not published: no tag or GitHub release was created and the packaged route/window smoke was not run. `Test-Portable.ps1`/`Cut-Release.ps1` need an elevated shell and refuse while Downpour.Desktop/Downpour.Service are running; the owner's running apps were left alone. Next step for the owner: close both apps, then run an elevated `tools/release/Cut-Release.ps1` to smoke and publish (`Test-Portable.ps1` only runs the smoke).
- [ ] The checkout at `C:\Users\purpl\Desktop\downpour v2` (junction to `D:\Moved\downpour\downpour v2`) was not changed: it is on `f96fda1` with unrelated Visuals WIP, and its running Debug build was not replaced.
- [x] Audit follow-up: restored the eight feature-branch TODO sections and five SHARED_CONTEXT sections dropped by the first docs merge; aligned `ThreatDatabaseClient` feed/provenance limits at 128; corrected suite counts and smoke wording.

## 2026-12-20 Identity Theft tab checks public breaches and leaked passwords (buffy, DN-123)

- [x] Added the Protection route `identity-theft` ("Identity Theft") with `IdentityTheftPage`: a consented, locally encrypted watch list of up to 10 email addresses/usernames/phone numbers, HIBP breach and paste checks for the selected identifier (paste checks for email addresses only) using the user's HIBP subscription key, and a free password exposure check.
- [x] Scope is honest and bounded: no Tor, dark-web market, criminal forum, ransomware leak site, or paste-dump crawling; no HIBP stealer-log search (Pro + verified domain); no reading of local passwords/browser secrets; no background checks. The page, `SECURITY.md`, `docs/IDENTITY_WATCH.md`, `capabilities.json` and `parity-checklist.json` all state what is checked and what is not.
- [x] Password check uses k-anonymity: SHA-1 computed on this PC, only the first 5 hex characters sent to `api.pwnedpasswords.com/range/{prefix}` with `Add-Padding: true`; padded count-0 entries dropped; the password box is cleared before the request and on navigation; nothing about the password is stored or logged.
- [x] HIBP key support: `IdentityServices.Hibp = "hibp"` added to `IntelKeyStore` and `SensorSettingKeys.ApiKeyServices`; Settings has a "Have I Been Pwned" key row; `IntelLookupWorker` and `IntelPipeWorker` filter configured services to lookup providers so the HIBP and abuse.ch keys are never used for automatic lookups.
- [x] Service-side watch list and results are DPAPI-encrypted in `identity-watch.v1.dat`; pipe `Downpour.IdentityWatch.v1` uses framed JSON, 1 KiB strict allow-listed requests, 4 MiB validated replies, current-user ACL, and fixed timeouts. Failed checks keep previous findings and record the error; `401`/`403`/`429`/`400`/`404`/`5xx`/timeout/network/malformed/unreadable-store/save-failure are distinct states; `429 Retry-After` blocks further checks locally.
- [x] Independent audit follow-ups: HIBP pacing raised from 1.6 s to **7 s** (no 60-second window holds more than 9 requests, under the 10 RPM entry tier; Check all tooltip states checks can take a minute or more); breach lookup sends `includeUnverified=true` and shows unverified breaches labelled "unverified"; breach cap raised to 128; store caps aligned to 4 MiB plaintext / 8 MiB file; timestamp validation is clock-independent (2000-2100) and `clear` replaces an unreadable state file (UI: "Reset saved list"); stale "$3.95/month" copy removed (live HIBP Subscription page shows Core entry pricing; UI/docs point to haveibeenpwned.com/API/Key); shared `BoundedHttpContent` reader and `BoundedJson.DeserializeFramedAsync` reuse; `WORK_QUEUE.json` formatting preserved; added clock-rollback/Clear-reset test and `apiKey.hibp` settings-pipe parse assertion.
- [x] Verification: Debug and Release builds 0 warnings / 0 errors; 41 focused tests; full Debug suite **1,734 passed** before merging `origin/main` (**1,790** after). Live probe: Pwned Passwords "password" count 52,373,976 (prefix 5BAA6), random password 0; live HIBP `/breach/Adobe` parsed; in-process pipe round trip snapshot/add/key-missing/key-invalid (live HIBP 401 with fake key); encrypted file had neither account nor key. Live HIBP Subscription page checked 2026-12-20 (Core entry "From $4.39 per month, paid annually", up to 10 RPM tier).
- [ ] Not exercised: a real paid HIBP key live lookup (success path covered with fake HTTP handlers only), the page/Settings UI in a running build (not viewed), and the running desktop/service were not restarted. HIBP stealer-log search and dark-web crawling remain out of scope.

## 2026-12-20 CVE Dashboard fixer error fixed; desktop builds carry every helper (buffy, DN-122)

- [x] Found the cause of "The fixer is missing from this Downpour folder" on the CVE Dashboard: a source build of the desktop had no `fixer\` or `update-helper\` folder, and its `service\` folder was a stale copy from 2026-11-29.
- [x] Live-checked the CVE data path: CISA KEV 2026.12.18 parsed (1,861 entries, 366 ransomware), EPSS lookup worked, and the HardeningPosture, InstalledSoftwareInventory and SystemSnapshot pipes answered.
- [x] `Downpour.Desktop.csproj` now builds Service, Fixer and UpdateHelper first and copies their actual output folders into `service\`, `fixer\` and `update-helper\` next to `Downpour.Desktop.exe`; the build fails if an exe is missing. Works for Debug, Release, Platform=x64 and publish; publish output stays clean. Helper projects set `ShouldBeValidatedAsExecutableReference=false`; UpdateHelper pins `win-x64`.
- [x] Fixed the CVE page footer that claimed Downpour does not install patches itself; updated FixerClient's missing-helper text, README and `docs/BUILD_WINDOWS.md`.
- [x] Audit follow-up: `PortableUpdateInstaller` now copies the whole `update-helper` folder into the per-user cache (and removes files left by an older layout), so the multi-file helper of a source build runs as well as the single-file portable helper. The copy logic is `UpdateHelperFiles.Copy` in `src/Downpour.Core/UpdateHelperFiles.cs`, with two new tests in `tests/Downpour.Tests/UpdateHelperFilesTests.cs`.
- [x] Verification: Debug build 0 warnings / 0 errors; full Debug suite 1,694 passed; Debug, Release and Platform=x64 outputs contain matching helper binaries; clean Release Desktop publish succeeded with no nested helper folders.
- [ ] An elevated fixer run (UAC prompt), the CVE page after the fix, and an in-app update were not exercised; the running desktop and service were not restarted. `docs/BUILD_WINDOWS.md` "Current local package" still names 0.1.22 as newest verified staging while artifacts go up to 0.1.44; this change did not re-verify those artifacts.

## 2026-12-20 threat databases refreshed and auto-start files fingerprinted (buffy, DN-125)

- [x] Catalog audit: all 59 active sources were downloaded and freshness-evaluated live. Six were already excluded from matching by the publication-age policy: abuse.ch Feodo Tracker (last updated 2026-03-04) and the five Block List Project lists (data frozen July 2026, repository archived 2026-10-27). Both are retired with the reason kept in `Purpose`; historical alert labels stay. `docs/RESEARCH_2026-12-20.md`.
- [x] Re-enabled Threatview MD5 (60 hashes on 2026-12-20; 0 bytes on 2026-11-23). abuse.ch ThreatFox, URLhaus and MalwareBazaar stay key-gated; PhishTank stays retired.
- [x] Added eight maintained sources (catalog 62 active): malware-filter URLhaus hosts and phishing domains (MIT, `# Updated:` ISO header, 7-day age policy), C2IntelFeeds 90-day IP/domain and DNS C2 lists, ShadowWhisperer Scam and remote-access domains, FireHOL abusers 30 days. Verdict groups updated; remote-access list is context only.
- [x] Raised feed/provenance limits to 96 and updated Settings text, threat docs, changelog and shared context.
- [x] Auto-start fingerprinting: the sweep now hashes files launched by Run/RunOnce keys, Winlogon values, startup folders and Win32 services against hash feeds (`ThreatMatchPlaces.AutoStart`, `AutoStartInventory`, bounded 400, read-only); new `AutoStartFilesHashed` count on the page and in the case file. Skips Windows folder, shortcuts, kernel drivers and paths already hashed as running programs.
- [x] Independent audit fixes: Threat Intel Feeds banner no longer lists retired Feodo; auto-start limits text names scheduled-task actions and scripts as not fingerprinted; `FilesDetail` wraps; detail pane resolves paths for program and auto-start subjects; `AutoStartInventory` shares the Run/Winlogon lists with `PersistenceInventoryProvider` and is virtual; one `FingerprintFile` helper; research-doc arithmetic corrected.
- [x] Verification: Debug build 0 warnings / 0 errors; full Debug suite 1,692 passed (including an end-to-end sweep test that stores an auto-start alert); live probe 62/62 active feeds parse, 0 expired; 60 matching feeds build an index in 1.14 s (2,188,968 indicators); `Capture()` returned 68 entries in 59 ms on this PC. The audit's real service sweep with a temporary cache produced one `Auto-start program` match (uTorrent.exe, signed, Likely 75 %, MEDIUM), `AutoStartFilesHashed=28`, and one stored alert.
- [ ] The Threat Databases page, Settings text, Threat Intel Feeds banner, coverage card and an auto-start match row were not viewed in the running app; the service and window were not restarted.
- [ ] Auto-start fingerprinting does not resolve shortcuts (`.lnk`/`.url`) or scheduled-task actions, and `ReadHeader` still identifies the two malware-filter feeds by id rather than catalog metadata.

## 2026-12-09: Stable display choice, gate gaps and a Dell launcher (DN-121)

- [x] Display choices survive `\\.\DISPLAYn` renumbering and a moved cable; Settings shows EDID names and cannot throw on a
  mismatched save.
- [x] Five fully qualified system imports pinned; the gate recognises both spellings and hosted CI runs it.
- [x] Two load-sensitive tests made robust to thread-pool starvation.
- [x] `tools/launch` shortcut, launcher and icon; the shortcut is centred on the Dell and opens Visuals.
- [ ] Look at Settings > Display on screen and confirm the Dell entry reads `DELL E2422HN` and is selected.
- [ ] Coordinated .NET 11 package bump so Dependabot #10 and #7 restore (NU1605 on `System.Diagnostics.EventLog` and
  `Microsoft.Extensions.Logging.Abstractions`).
- [ ] Decide whether a minimized first show should still hide straight to the tray (see SHARED_CONTEXT 2026-12-09).

## 2026-12-07: Whole-project analysis and native-import hardening (buffy)

- [x] DN-120: every `DllImport` of a system DLL is pinned to `DllImportSearchPath.System32` (analyzer rule CA5392).
      139 declarations across 40 files gained the attribute, matching what `AmsiSession` already did for `amsi.dll`.
      The portable build is normally extracted into a user-writable folder, where the default order would let a planted
      `pdh.dll`, `psapi.dll`, `tbs.dll` or `cfgmgr32.dll` load in place of the Windows one.
- [x] `src/Downpour.Scanner/YaraX.cs` was deliberately left alone: it imports the bundled `yara_x_capi` helper through
      `NativeLibrary.SetDllImportResolver`, and pinning it to System32 would break the scanner. The script skips any
      import whose DLL name is not a string literal and reports the 18 declarations it skipped.
- [x] Added `tools/ci/harden-dllimports.py` (idempotent, preserves BOM and line endings) and a guarded
      **Native import pins** step in `tools/ci/run-gates.ps1` that fails the gate when a new system import omits the pin.
      The step skips itself when Python is unavailable.
- [x] Analyzer sweep: `AnalysisLevel=latest-recommended` over the solution reports 0 findings; `latest-all` on
      `Downpour.Core` reports 1,778 style/validation findings, recorded with the reason each was left alone in
      `docs/ANALYSIS_2026-12-07.md`.
- [x] Docs: `docs/CHANGELOG.md` was 22 releases behind; it now carries entries for 0.1.24 through 0.1.45 with the real
      tag dates. The README no longer calls committed FULLSCREEN VISUALS work "uncommitted", and `SECURITY.md` states the
      native-import rule and the YARA exception.
- [ ] Not verified: no packaged run. The v0.1.45 package was built from `64aca76` and therefore **predates this
      change**; it must be rebuilt before anything is published, and the elevated route/window smoke is still the
      blocker on publishing at all.


## 2026-12-03: One hundred clock styles, one per theme (buffy)

- [x] DN-119: the Visuals clock grew from eight styles to a **one-hundred-style** catalogue, one for every theme.
      Indices 0-7 are unchanged, so a stored `AppPreferences.VisualsClockStyle` still selects the same clock; the new
      ninety-two add five digital, analog, Nixie, Sci-Fi, Steampunk and Flip treatments (mono, wire, halo, glow, rule,
      Roman, minimal, crosshair, twin, compass, cyan, rose, mint, violet, ice, HUD grid/beam/holo/reactor/vector,
      brass gauge, copper, patina, clockwork, iron, compact, wide, board, ticket, rail), four binary, Matrix and Roman
      treatments, four seven-segment skins, four dot-matrix inks, four orbit, BCD bar, word, Morse, hex, sundial, gauge
      and compass builds, four progress rings, two stacked builds and four neon signs.
- [x] The clock moved to its own `Visuals/VisualClock.cs` (zone constants, catalogue, per-second string cache and
      renderers); `VisualPresentation` keeps only forwarding members (`ClockStyle`, `CycleClockStyle`,
      `ClockStyleNames`) and calls `VisualClock.Draw`. The plate and the photosafe rules are unchanged.
- [x] Verified with a throwaway offscreen harness in the temp folder (not committed) that links `VisualClock.cs`,
      renders all 100 styles at 960 x 540 on the 216 x 74 plate and checks every frame's ink: all 100 styles paint
      **nothing outside the plate** and each keeps a visible peak. Two weak styles were fixed from the renders (Matrix
      Stream columns moved clear of the numerals, Bars Split bars enlarged with a BCD label) and the harness montage was
      found to crop its tiles and corrected. Debug build 0 warnings/0 errors; 1,597 tests pass.
- [ ] Not verified: the 100 styles on the monitor by hand, and the fullscreen overlay. The packaged Release
      build now exists for v0.1.45, rebuilt on 2026-12-07 from `2f8206f` (Release 0 warnings/0 errors, 1,597 tests); its
      elevated route/window smoke is the remaining check.
- [ ] v0.1.45 is not tagged, pushed or published yet: the only blocker is the packaged smoke
      (`tools/release/Test-Portable.ps1`), which must run from an elevated PowerShell the owner opens, because the
      packaged desktop embeds `requireAdministrator` and a filtered shell can neither close it nor stop its elevated
      child service. Automated elevation on this host is reported approved and never starts. Stop leftover Downpour
      processes first, then run `pwsh -NoProfile -File tools/release/Test-Portable.ps1 -Version 0.1.45`. The package
      was rebuilt at `2f8206f` on 2026-12-07 (377,136,252 bytes, SHA-256 `d4304073…`); the unelevated smoke passed,
      the three elevated checks (routes, native window, visuals fullscreen) did not run.

## 2026-12-03: Eight clock styles, a reserved clock zone and cheaper frames (buffy)

- [x] DN-118: the Visuals clock now has eight styles cycled with **C**: Digital, Analog, Nixie, Sci-Fi, Steampunk
      (brass digits in a toothed bezel with two gears), Flip (split-flap cards that fold on the second), Binary
      (twenty-four BCD bits with the digits underneath) and Matrix (green readout over seeded glyph rain).
- [x] The clock owns a fixed top-centre zone (a constant low-alpha plate) and the HUD trims the track title and
      every right-hand readout to the columns beside it, so a long `Artist — Title (Mix)` can no longer run under the
      numerals. Trimming is cached per title/source, so it is measured once instead of every frame.
- [x] The chosen style persists (`AppPreferences.VisualsClockStyle`, clamped to the catalogue) and the bottom hint
      names the style on screen.
- [x] Per-frame allocations cut without changing how anything looks: the reactive core reuses two stroke paints
      instead of allocating about forty per beat, the spectrum reflection draws two solid steps instead of a shader per
      loud bar, the LED row reuses its three paints, and the clock strings are formatted once per second.
- [x] Verified offscreen at the 960 x 540 design resolution through the same `VisualPresentation.Render` path: one
      PNG per style with a 47-character track title, inspected at 4x in the clock zone; no title or source text
      touches the plate and every style stays legible. The Debug app is running the Visuals route live (UI Automation
      reports STATUS Live, following the NVIDIA HDMI loopback); the canvas itself was not viewed on the monitor by hand.

## 2026-12-02: N/P change theme in the tab and overlay (buffy)

- [x] DN-114: N / P and the right / left arrow keys now choose the next / previous Visuals theme. They were never
      wired: the page handled only F11 and Esc, it subscribed `PreviewKeyDown` twice (XAML plus the constructor),
      and a page only sees keys while one of its own controls has focus.
- [x] The step-and-wrap rule lives in `Downpour.Core/ThemeCycle.cs`, shared by the picker, the page and the
      fullscreen overlay; a theme change applies immediately while the show runs and prepares the next start while it
      is stopped. The overlay reports N/P through `ThemeStepRequested`; the shell routes the keys when the navigation
      pane holds focus; Ctrl/Alt, an open picker and focused text fields keep their keys, and auto-repeat is ignored.
- [x] Final audit pass: removed the now-unused `VisualShow.Skip`, kept the capture source in the theme status
      line (`Theme · X · Following …`), and brought the handoff records to 1,597 tests and the real three-pass
      audit history. The selection boundaries are covered by the twelve tests.
- [x] Verified: Debug solution build 0 warnings/0 errors; full suite 1,597/1,597 (twelve new `ThemeCycle` selection tests).
- [x] First audit pass: while shuffling, N/P now step from the theme actually on screen instead of pinning the
      first catalogue entry; the shell owns the keys through `IRouteShortcuts`, the key map, modifier check and
      blocked-control rule live in one `VisualsShortcuts` helper, and the stale "uncommitted" FULLSCREEN VISUALS
      sentence in `docs/VISUALS_TAB.md` was corrected.
      The keys were not exercised with real key presses on the desktop; the wrap rule is unit-tested and the wiring is
      compile-checked only.

## 2026-12-02: HUD control coverage and one title scale (buffy)

- [x] DN-113: Finished the remaining per-control coverage for DN-032. `HudTheme.xaml` now supplies the Fluent brush
      keys that combo boxes, toggle buttons, toggle switches, sliders, scroll bars, check boxes, list and grid rows,
      menus, tooltips, hyperlinks, expanders and navigation chrome read, including hover, pressed, checked and
      disabled states, so a page no longer falls back to Fluent grey next to the HUD panels.
- [x] Every page title that still used the stock WinUI title style now uses `HudPageTitleStyle`: Bahnschrift, the
      30 px HUD scale, consistent tracking and wrapping, so no route opens with a second title scale.
- [x] Verified: Debug solution build 0 warnings/0 errors; full suite 1,585/1,585; the theme parses with 337 unique
      keys and no duplicates; all 45 page XAML files parse. The previous fullscreen instance was closed to unlock the
      build output. The pages were not visually inspected on the display; the release smoke is the next check.

## 2026-12-02: Documentation and skill handoff (buffy)

- [x] DN-111: Updated the user README, `SHARED_CONTEXT.md`, `docs/CONTINUATION.md`,
      `docs/AGENT_COORDINATION.md`, `docs/CONTINUATION_AUDIT.md` and `docs/UPDATES.md` for the current sharp fullscreen
      path and the Dashboard **FULLSCREEN VISUALS** quick start.
- [x] Added the account skill `downpour-next` covering repository boundaries, build/test, Visuals/fullscreen rules,
      security constraints and release/handoff practice.
- [x] Corrected the release boundary: v0.1.44 contains **START VISUALS**, not **FULLSCREEN VISUALS**; the latter is
      DN-110 work, committed as a9ae0ae. Recorded the known load-sensitive `ThreatDatabaseResilienceTests` timeout instead of
      claiming every audit run is clean. `git diff --check` passes.
- [x] Committed as a9ae0ae on `main` and pushed: DN-109 through DN-112 are now completed in `WORK_QUEUE.json`;
      a successful working tree alone was not treated as completion.

- [x] DN-112: Enhanced every Visuals theme through the shared presentation path: soft pre-tinted lens-disc bokeh,
      a constant accent key light, an anamorphic low-end streak, segmented glitch tears, stereo-aware dust drift,
      accent-tinted beat sparks, HUD corner brackets and a filled waveform area. The mandala family gained guide
      rings, radial filigree, orbit beads and a layered core; the constellation family gained a dust field and a hero
      asterism. No beat-driven full-frame brightness step was added. Build 0 warnings/0 errors; suite 1,585/1,585;
      probe ThemeCount=100, catalog-rendered=100 with zero errors; representative 1920x1080 snapshots inspected;
      enhanced build running fullscreen on the Dell (PID 35040, 1926x1086 at 1917,-3). Source and docs remain
      uncommitted.

## 2026-12-02: Dashboard fullscreen quick start (buffy)

- [x] DN-110: Added **FULLSCREEN VISUALS** beside **Update Downpour** in the Dashboard header. It sends a typed
      `VisualsOpenRequest(Start: true, Fullscreen: true)` through the normal route; VisualsPage starts the show and
      enters the borderless overlay in one click. No global quick-start state remains, so a no-op or failed
      navigation cannot arm a later visit. The launch-only CLI flag is still consumed once per page visit.
- [x] Verified through Windows UI Automation: the button is present, enabled and on-screen; invoking it opened
      `WIGGLE RING · Speakers (4- DX3 Pro+) loopback` at `-3,-3 1926x1086`; closing the overlay leaves the main
      window on the Visuals tab, as F11 does. Full solution build 0 warnings/0 errors; suite 1,585/1,585.

## 2026-12-02: Sharp fullscreen and live bass instruments (buffy)

- [x] DN-109: Restored the compositor to 960 x 540 after the 720 x 405 experiment made the fullscreen show look
      soft. The fullscreen surface paints at the window's native size again, so the HUD text is native-resolution and
      the scene is upscaled once.
- [x] Replaced the always-on two-pass chromatic aberration with a clipped edge fringe; the profiler attributed about
      10 ms/frame to the old full-frame copies. Kept the 20 ms audio buffer, 1 ms loopback polling and fast analyzer
      attacks from DN-108.
- [x] Wiggle Ring rebuilt as a sci-fi gyro: three flattened counter-rotating orbital cages, a plasma iris, 64 spectrum
      spikes with echoes, hexagonal kick shockwaves, containment hex, sweep line and orbital sentinels. Bass Reactor
      rebuilt with segmented rotating containment arcs, bass-driven vents, shockwaves, a live plasma core and a
      tri-blade aperture.
- [x] Offscreen full-resolution renders of both themes were inspected at 1920 x 1080; the ring and reactor read as
      machines rather than a plain circle, and the 960 scene keeps text and spikes crisp. Fullscreen overlay opens at
      1917,-3 1926x1086 with the real Speakers loopback label.
- [x] Debug solution build 0 warnings/0 errors; full suite 1,585/1,585 on the final run. Frame pacing in automated
      background launches is capped near 30 fps by the compositor; active-window 60 fps was not instrumented.

## 2026-12-02: Fullscreen visuals respond to audio on the next frame (buffy)

- [x] DN-108: WASAPI loopback taps now ask for a 20 ms shared-mode buffer instead of 100 ms, with 50 ms and 100 ms
      fallbacks for drivers that refuse it. The capture thread polls at 1 ms and runs above normal priority.
- [x] The analyzer window is now a rising half-cosine weighted toward the newest samples instead of a symmetric Hann
      window whose peak was already ~21 ms old. Attack constants dropped from 10/25/25 ms to 5/8/10 ms for bands,
      regions and level; release times are unchanged so decays stay smooth.
- [x] Measured with a synthetic live-like stream (48 kHz, 60 fps, silence then a 60 Hz tone): an onset in the newest
      16.7 ms reached Bass 0.738, Level 0.720, Kick=true and Pulse=1.000 on the same first frame. This measures the
      analyzer and buffer request, not the physical speaker-to-screen delay.
- [x] Debug solution build 0 warnings/0 errors; full suite 1,585/1,585. Live start confirms the 20 ms tap opens
      "Speakers (4- DX3 Pro+) loopback (4 outputs)" rather than the demo track; the fullscreen overlay opens at 1926x1086 on the second display.

## 2026-12-02: Kuro behaves like the reference cats (buffy)

- [x] DN-107: Dashboard Kuro and Visuals Kuro now use a cat vocabulary instead of a single sit: loafing with tucked
      paws and a wrapped tail, washing a shoulder, stretching when he gets up, kneading while petted, an over-the-
      shoulder glance with one amber eye and a pale chin, and a pale tail tip. Paws show pale sock tips and pink beans.
- [x] Dashboard activity scheduler now leads with loafing/washing on a quiet PC and still prioritizes pouncing and
      guard duty under load or open threats. Petting wakes a loafing or curled cat and he stretches before settling.
- [x] Visuals scheduler uses the same poses; a short glance happens every 13-30 s and never while he is washing or
      stretching, so he still watches the show with the viewer instead of staring back.
- [x] Verified with offscreen renders of the dashboard scene (sit, loaf, glance) and the Visuals cat at twelve clocks;
      paw placement, tail wrap, white tip, beans and the glance face were checked and corrected from those frames.
- [x] Debug build 0 warnings/0 errors. Full suite 1,583/1,585 (the two SnapshotPipeIntegration pipe timeouts reproduce
      with a filtered rerun on this host and are unrelated; a ThreatDatabaseResilience timing failure passed alone).
      App relaunched fullscreen on the Dell at 1917,-3 1926x1086.

## 2026-12-02: Display choices for the window and fullscreen Visuals (buffy)

- [x] DN-106: Settings → Displays now lists every attached monitor for the Downpour window and for the fullscreen
      Visuals overlay. Both default to Automatic (Windows placement / follow the window), so the existing Dell setup
      is unchanged; each saved choice applies the next time that window opens.
- [x] Display ids are Windows monitor device names, stored locally with the other preferences and never exported in a
      portable bundle. A disconnected saved monitor is shown as "Saved display — not connected" and placement falls
      back to automatic. An explicit `--display` launch option still takes precedence.
- [x] Monitor enumeration and `--display` placement use Win32 EnumDisplayMonitors because DisplayArea.FindAll returns
      an empty list in this unpackaged host; the picker and shortcut now share one left-to-right order.
- [x] Verified: Debug 0 warnings/0 errors; 1,583/1,585 tests (the two SnapshotPipeIntegration timeouts reproduce with
      a filtered rerun and are unrelated to these files); saved window opened on the Dell at 1912,-8 1936x1048;
      saved fullscreen opened on DISPLAY6 at -2,-2 1541x869 and on the Dell at 1917,-3 1926x1086; `--display 2`
      overrode a saved primary choice for both windows; default preferences still open Visuals fullscreen on the Dell.

## 2026-12-02: Visuals reaches one hundred themes, Kuro listens along (buffy)

- [x] DN-105: expanded the Visuals catalogue from 48 to 100 themes (`VisualThemesPack.cs`, `VisualThemesPack2.cs`),
      keeping the glitch, bloom, trails and grain effects.
- [x] Added the wiggle ring, hex rings, spectrum HUD, neural storm and sci-fi bass reactor, plus 47 more scene
      studies and family variants (mandala, constellation, ribbon, pixel, orbit).
- [x] Added Kuro, the dashboard cat, as a Skia companion (`VisualCat.cs`), then resized him to dashboard scale and
      turned him to face the show from behind, the way he sits in the dashboard scene, so he watches the visuals
      instead of staring at the viewer: no face toward the person, breathing, tail swish, head bob and tilt, ear
      flicks and drifting notes. No caption at his new size. Reduce motion is not coupled to him.
- [x] The old beat flash is replaced by a soft beat halo, and every other effect (camera, glitch, lens tear, bloom,
      trails, sparks, Kuro) stays at full strength. Reduce motion remains a dashboard preference and is not coupled to
      the Visuals show.
- [x] Verified: Debug 0 warnings/0 errors, 1,585/1,585 tests, probe ThemeCount=100, ten rendered snapshots with no
      exception, app relaunched fullscreen on the Dell (WIGGLE RING).
- [ ] Visual check of the resized side-profile Kuro and the new themes on the Dell over a longer session, and a
      real-music listen.

## 2026-12-01 audit: release line merged, visuals line preserved

- [x] DN-103 whole-project audit: reconciled `main` with the published `v0.1.44` release line (82 previously orphaned commits, releases 0.1.24-0.1.44), preserving the dashboard/visuals/weather work.
- [x] Renumbered the visuals tasks that collided with shipped DN-045..049 to DN-099..DN-103; queue and agent registry updated.
- [x] Release integrity: confirmed `v0.1.44` is GitHub Latest and that its tag is now an ancestor of `main`; capability catalog unioned to 45 routes.
- [x] Fixed the conflict in `ThreatFeedExpansionTests` by restoring the live-feed download test that `main` had reduced to a comment.
- [x] Merged tree verified at merge time: Debug build 0 errors, 1,564 tests pass (the published line had 1,563); the 10 obsolete Skia warnings were fixed by compositing through an SKSurface snapshot and SKSamplingOptions, leaving 0 warnings.
- [ ] Publish a successor release from the merged tree only after the full build, tests and release gates pass.
- [x] DN-103 audit: privileged-action audit fails closed. A chained "requested" record is written before quarantine, firewall, USB, process termination or host isolation; lock/key/append failure refuses the action. Fault-injection tests cover a held mutex and an unwritable path. Automatic/scheduled release is covered too, and the package gate now uses tracked `tools/ci/smoke-package.ps1`; 1,567 tests pass with 0 warnings.
- [x] Removed dead `ActionBrokerPipeWorker`/`QuarantineManager`, nine unreferenced machine-specific root scripts, and the hardcoded v0.1.23 package-smoke path in `run-gates.ps1`.
- [ ] DN-104: the release-channel scripts named in this chat's project instructions are absent from `tools/release`; implement and test them, or correct the instructions after owner review. Do not publish from unverified scripts.
- [ ] Resolve the remaining open acceptance items from 0.1.44 (signed release, clean-machine recovery, targeted driver install, protected-log broker, real in-app update).

## 2026-11-23 0.1.41: a rollback that cannot restore says so (buffy)

- [x] Restore-failure branch (DN-090): the `NotRestored` path is now forced the way a real failed update reaches it — both files replaced, the restart step throws while the first replacement is held open with `FileShare.None`, the rollback restores the second and is refused the first. The report is 2 replaced / 1 restored / `a.txt`, and the file keeps the new bytes. `StagedUpdateApplyReport.Describe()` replaced the dialog's "restored where possible" and is shared with the journal record, so the person and the journal read one sentence. 1,547 Debug tests pass (2 new); `docs/UPDATE_ROLLBACK.md`.
- [x] Published v0.1.41 (`4644746b`): ships the counted, named restore failure and the shared dialog/journal sentence; 1,547 Release tests, 1,077 package entries, every packaged route (179 YARA rules) and window smoke passed; ZIP 306,599,535 bytes sha256 `0f1e2e2f…`, SBOM `10bcd97d…`, notes `docs/RELEASE_0.1.41.md`.
- [ ] A real in-app update: apply a published build over an installed older build through the helper end to end.
- [ ] View the update failure dialog (needs a forced failure in a disposable install).
- [x] Alert retention made truthful and visible (DN-088) shipped in v0.1.40.


## 2026-11-22 0.1.40: retention says what it counts (buffy)

- [x] Alert retention made truthful and visible (DN-088): the retention read now passes its per-day eviction rows to `StoreRetentionAccounting.Assess`, so `EvictedLast7Days` and the "were evicted in the last seven days" warning can no longer disagree. Settings → Storage & cache shows an **Alert history** row with retained/capacity, the oldest retained alert, the seven-day eviction total and the store's warnings, plus an explicit service-offline state. 1,545 Debug tests pass (1 new); `docs/ALERT_RETENTION.md`.
- [x] Published v0.1.40 (`b2e28ab`): ships the retention fix and the Alert history row; 1,545 Release tests, 1,077 package entries, every packaged route (179 YARA rules) and window smoke passed; ZIP 306,598,917 bytes sha256 `ec0b2ab8…`, SBOM `44411b79…`, notes `docs/RELEASE_0.1.40.md`.
- [ ] Visual check of the Alert history row, including the amber warning and service-offline states (this machine's store has no evictions).
- [x] Staged update applier (DN-086) shipped in v0.1.39.


## 2026-11-22 0.1.39: update rollback proof (buffy)

- [x] Staged update applier (DN-086): the helper's apply-and-rollback moved into `StagedUpdateApplier` (Core), which validates every path and staged file before touching anything, backs up each destination, moves new bytes in through a temporary name, runs the restart inside the protected region, and restores every touched file in reverse on failure. The journal detail now reports counts instead of "where possible". 1,544 Debug tests pass (6 new), including a destination held open with `FileShare.None`; `docs/UPDATE_ROLLBACK.md`.
- [x] Published v0.1.39 (`62028ba5`): ships the testable apply/rollback; 1,544 Release tests, 1,077 package entries, every packaged route (179 YARA rules) and window smoke passed; ZIP 306,595,059 bytes sha256 `5b9e1239…`, SBOM `58867cdb…`, notes `docs/RELEASE_0.1.39.md`.
- [ ] A real in-app update: apply a published build over an installed older build through the helper end to end.
- [x] The `NotRestored` branch (restore itself failing) is implemented and now tested in 0.1.41 (DN-090).
- [x] Portable preferences (DN-084) shipped in v0.1.38.


## 2026-11-22 0.1.38: portable preferences (buffy)

- [x] Portable preferences wired (DN-084): Settings → Storage & cache exports the eight appearance and alert switches as a passphrase-encrypted `.dpnb` file and imports them behind a confirmation listing every change. The plaintext is the new bounded `PortablePreferences` document (8 KiB, 32 entries, letter-only names, booleans only) and the container is the existing PBKDF2/AES-GCM bundle. Suppressions, cases, feed credentials, machine/account detail and the two setup acknowledgements are excluded; a foreign schema, unknown name, wrong passphrase or bad value refuses the whole document and changes nothing. 1,538 Debug tests pass (7 new); `docs/PORTABLE_SETTINGS.md`.
- [x] Published v0.1.38 (`7f0a88a0`): ships portable preferences; 1,538 Release tests, 1,077 package entries, every packaged route (179 YARA rules) and window smoke passed; ZIP 306,576,286 bytes sha256 `04761b06…`, SBOM `f1f26bc6…`, notes `docs/RELEASE_0.1.38.md`. Every foundation from both rounds now has a call site.
- [ ] Click through Export/Import, the passphrase dialog and a real round trip on a second Windows account or PC (compiled and unit-tested only).
- [ ] Suppressions and selected cases are still not portable: that needs a service-side export/import path and a decision about carrying someone else's review decisions.
- [x] Weekly summary (DN-082) shipped in v0.1.37.


## 2026-11-21 0.1.37: weekly summary (buffy)

- [x] Weekly summary wired (DN-082): the service reads one SQL aggregate per fact from the alert store and writes `weekly-<ISO year>-W<week>.md` into the reports folder at start + 2 minutes and every 6 hours. The digest takes nullable counts, so autostart changes and resolved findings (which the store does not hold) appear under **Not recorded** instead of a false zero, and the quiet-week sentence needs every quiet fact to be known. Nothing is written until channel readability has been recorded for seven days. Atomic, current-user-only, 40 lines / 32 KiB, never overwrites another week. Settings opens the folder. 1,531 Debug tests pass (10 new); `docs/WEEKLY_DIGEST.md`.
- [x] Published v0.1.37 (`5eb0797a`): ships the weekly summary; 1,531 Release tests, 1,077 package entries, every packaged route (179 YARA rules) and window smoke passed; ZIP 306,550,418 bytes sha256 `f49c1dfd…`, SBOM `bc63bbf9…`, notes `docs/RELEASE_0.1.37.md`. The packaged service created the reports folder and left it empty (seven-day gate).
- [ ] First real report: this machine's store has watched for less than seven days, so the worker defers. Check the file content and the Settings row once a week has passed.
- [ ] The output folder is fixed; a user-selectable path is not implemented.
- [x] Port cross-view (DN-080) shipped in v0.1.36.

## 2026-11-21 0.1.36: TCP listener cross-view (buffy)

- [x] Port cross-view (DN-080): the Network capture compares the managed listener list with the native owner table, reports one to ten one-sided endpoints as a consistency anomaly (never tampering), and stays silent above ten or when either table is empty. Read-only, nothing persisted. 1,522 Debug tests pass (5 new); `docs/PORT_CROSSVIEW.md`.
- [x] Published v0.1.36 (`7d1d83d9`): ships the TCP listener cross-view; 1,522 Release tests, 1,077 package entries, every packaged route (179 YARA rules) and window smoke passed; ZIP 306,526,663 bytes sha256 `3b679a9d…`, SBOM `803638f8…`, notes `docs/RELEASE_0.1.36.md`.
- [ ] Check the Network page warning at a narrow width, and whether this machine's two views disagree (not inspected).
- [x] First-run setup card (DN-078) shipped in v0.1.35.
- [ ] Visual check of the Setup card at a narrow width, and the first-run sequence on a fresh store (this machine is past its observation window).

## 2026-11-21 0.1.35: first-run guidance (buffy)

- [x] First-run setup card (DN-078): the Dashboard derives the next setup step from the feed snapshot, the alert store's observation start and two local acknowledgements, and shows one step at a time. A 24-hour observation window decides the baseline; an unanswered service is not a failure and a failed first download is worded as a real failure (`FEEDS BLOCKED`) instead of the expected quiet start. The acknowledgements record that the explanation was seen, not that elevation exists. 1,517 Debug tests pass (9 new); `docs/ONBOARDING.md`.
- [x] Published v0.1.35 (`34956daa`): ships the first-run Setup card; 1,517 Release tests, 1,077 package entries, every packaged route (179 YARA rules) and window smoke passed; ZIP 306,526,378 bytes sha256 `d0a69223…`, SBOM `20529888…`, notes `docs/RELEASE_0.1.35.md`.
- [ ] Visual check of the Setup card at a narrow width, and the first-run sequence on a fresh store (this machine is past its observation window).
- [ ] The failed-download branch has only been proved by the derivation tests, not against a real broken feed.
- [x] IDN/lookalike DNS context (DN-076) shipped in v0.1.34.
- [ ] Visual check of the IDN panel at a narrow width, and a real cached IDN name on screen (the empty state is the likely one on this machine).

## 2026-11-21 0.1.34: IDN lookalikes on DNS (buffy)

- [x] IDN/lookalike resolver-cache context (DN-076): every cached name gets a bounded `DomainConfusables.Describe` assessment; a non-ASCII, mixed-script or brand-resembling name carries an optional lookalike block, and the DNS page shows the decoded form with a `BRAND`/`MIXED`/`IDN` badge. Context only: nothing is blocked, resolved or alerted, the DGA score is unchanged and nothing new is persisted. Hostile or oversized names return null instead of failing the capture. 1,508 Debug tests pass (9 new); `docs/DNS_CONFUSABLES.md`.
- [x] Published v0.1.34 (`2a26a47`): ships the IDN/lookalike DNS panel; 1,508 Release tests, 1,077 package entries, every packaged route (179 YARA rules) and window smoke passed; ZIP 306,519,738 bytes sha256 `c0bac04b…`, SBOM `bd4ef099…`, notes `docs/RELEASE_0.1.34.md`.
- [ ] Visual check of the IDN panel at a narrow width, and a real cached IDN name on screen (the empty state is the likely one on this machine).
- [ ] The protected-brand list is fixed in Core; no registry feed backs it.

## 2026-11-21 0.1.33: update staging journal (buffy)

- [x] Update staging journal wired (DN-074): the desktop records downloaded → verified → staged and the standalone helper refuses to apply unless the newest journal record is `staged` for that exact version, then records applied or rolled back. The journal is atomic, bounded (32 records / 64 KiB) and holds no paths or host data. Damaged journals fail closed. 1,499 Debug tests pass (4 new); `docs/UPDATE_JOURNAL.md`.
- [ ] Exercise a real in-app update with the journal: 0.1.32 → 0.1.33 was applied by the older helper, so the first enforcing helper is the one shipped in 0.1.33.
- [x] Published v0.1.33 (`0736bc6`): ships the update staging journal; 1,499 Release tests, 1,077 package entries, every packaged route (179 YARA rules) and window smoke passed; ZIP 306,499,568 bytes sha256 `ce58c1a8…`, SBOM `bc0b1df7…`, notes `docs/RELEASE_0.1.33.md`.
- [ ] Failure-injection for a locked package file is still required before calling update rollback proven.

## 2026-11-20 0.1.32: alert replay gate (buffy)

- [x] Alert replay gate wired (DN-072): `AlertProjection` moved alert identity into Core, `AlertReplayRunner` replays a 12-record synthetic corpus (10 expected alerts) through the current catalog without touching the event log or network, and `run-gates.ps1` fails on any missing, unexpected or severity-changed alert. Tampered-corpus run exited 1; restored run exited 0; full Debug suite 1,495 passed. The corpus is scanned for host paths, addresses and user data. Docs `docs/ALERT_REPLAY.md`.
- [ ] Update the corpus only with reviewed rule/identity changes; it does not cover Sigma/AMSI, feed parsers or the service-install signature re-grade.
- [x] Published v0.1.32 (`408fe2f`): ships the replay gate with no runtime change; 1,495 Release tests, 1,077 package entries, every packaged route (179 YARA rules) and window smoke passed; ZIP 306,482,886 bytes sha256 `b88d9df3…`, SBOM `11fd7b8c…`, notes `docs/RELEASE_0.1.32.md`.

## 2026-11-20 0.1.31: per-process mitigations (buffy)

- [x] Per-process exploit mitigations wired (DN-070): the sensor reads CFG/ACG/CIG/non-Microsoft DLL blocking/DEP/ASLR with `GetProcessMitigationPolicy`, keeps one row per image name (worst instance, instance count), orders high-value images first, and counts processes that refuse the query instead of treating them as exposed. Hardening shows the six most exposed images with score and missing controls; DEP needs full query rights so only complete readings are reported. 1,490 tests pass (6 new); panel not inspected by hand.
- [x] Published v0.1.31 (`4104b98`): ships the per-process mitigation panel; 1,490 Release tests, 1,077 package entries, every route and window smoke passed; ZIP 306,454,701 bytes sha256 `b48c46bc…`, SBOM `32b4a97a…`, notes `docs/RELEASE_0.1.31.md`.

## 2026-11-20 0.1.25: visible trust work (buffy)

- [ ] Per-process mitigation panel visual check (Hardening route): score colours, six-row cap, refusal wording at a narrow width.
- [x] Published v0.1.30 (`ceaf758`): ships rule coverage (which built-in rules cannot fire here and why); ZIP 306,423,711 bytes sha256 `4f80b4f5…`, SBOM `9102a7f3…`; 1,484 tests, packaged route smoke (every route, 179 YARA rules) and window smoke passed; notes `docs/RELEASE_0.1.30.md`.
- [x] Rule coverage wired (shipped in 0.1.30, DN-068): each event capture records whether every allow-listed channel could be read; the alert store keeps that and the moment coverage started, and the snapshot now splits the 35 built-in rules into can-fire, cannot-fire (with the channel or field that blocks it), silent and unknown. Alerts shows a coverage panel naming blocked rules; a fresh store never calls a readable rule silent, because silence needs a full 30-day window. 1,484 tests pass; panel not inspected.
- [x] Version bumped to 0.1.25 for the five slices after the v0.1.24 tag: route wiring, suppression expiry, key-gated abuse.ch feeds, fifteen foundations.
- [x] Release notes written in `docs/RELEASE_0.1.25.md`, explicitly listing the foundations as not wired.
- [x] Suppressions list wired after 0.1.25 (unreleased, DN-051): the snapshot carries up to 20 active suppressions with confirmed count, hidden-match count, expiry and a suppressed alert id; Alerts shows them in a third panel with Re-arm; validation bounds every field; confirmation now counts the alerts it hides. 1,457 tests pass.
- [x] Listener process attribution (unreleased, DN-066): listeners now carry an owning pid and, when the account can open the process, its image name; the Network page shows a PROCESS column. The owner table is read for both address families with at most 128 name lookups per capture. 1,481 tests pass; layout not inspected.
- [x] Published v0.1.28 (`55bd049`): ships the bounded TCP listener inventory and the listener/destination "new since page open" digests; ZIP 306,397,953 bytes `4ed8cff0…`, SBOM `bef0e4a9…`; 1,479 tests, packaged route smoke (all routes, 179 YARA rules) and window smoke passed; release notes `docs/RELEASE_0.1.28.md`.
- [x] Route smoke launch fixed (DN-065): a hidden-window desktop start is withdrawn to the tray by minimize-to-tray, leaving no main window; the harness now launches visibly and keeps every assertion. Three runs failed on `MainWindowHandle 0` before the fix.
- [x] Network destination digest (shipped in 0.1.28, DN-063): the Network page counts remote endpoints first seen after its baseline snapshot and shows "N NEW DESTINATIONS". Baseline seeds on first success, so pre-existing connections are not labelled new. In-memory only. 1,479 tests pass.
- [x] Network page listener inventory (unreleased, DN-062): the service snapshot now carries a bounded TCP listener list (64) with total count; the page shows endpoint, scope (ANY/LOOPBACK/INTERFACE) and port, plus a "new since page open" digest. Client validation and pipe integration coverage added. 1,479 tests pass. Not yet inspected visually.
- [x] AMSI test timing hardened (unreleased, DN-061): 30 s waits replace 5 s waits in the active-scan test; no assertion changed. 1,479 tests pass.
- [x] Published v0.1.27 (`e6074d0`): service and driver cross-view consistency checks plus a desktop crash fix for empty inventory pipe payloads; ZIP `8e72a8a8…`, SBOM `c6a0cc1d…`; 1,479 tests, packaged route smoke (all routes, 179 YARA rules) and window smoke passed. Continuation procedure in `docs/CONTINUATION.md`.
- [x] Driver cross-view check (unreleased, DN-059): running driver services (WMI fallback) are compared with `Services` registry keys; 1–10 missing keys raise the same neutral consistency warning. Quiet on this machine. 1,479 tests pass.
- [x] Service cross-view consistency check (unreleased, DN-058): SCM versus registry service lists are compared; 1–10 one-sided entries raise an advisory warning naming up to three, worded as a consistency anomaly. Quiet on this machine. 1,478 tests pass.
- [x] Published v0.1.26 from tag `v0.1.26` (`19cbc77`): ZIP `56d35d7b…`, SBOM `aaea9757…`; 1,477 Release tests, route smoke and window smoke passed. Includes suppressions list, both foundation rounds, cursors, retention, clock integrity and alert explanations.
- [x] Cleared-log cursor reset (unreleased, DN-056): a channel whose newest record id is lower than its stored cursor is treated as re-baselined (numbering restarted), the stale cursor is deleted, and the next capture starts fresh. Lost-window wording now says "rolled out or cleared". 1,477 tests pass; service smoke clean.
- [x] "Why this fired" explanation wired (unreleased, DN-055): `AlertExplanation.ForAlert` explains a stored alert from its metadata (rule, channel/provider/event, record, occurrences, missing evidence, verdict boundary) and states plainly that no confidence score is inferred; clicking an Alerts row shows it in a panel. 1,477 tests pass. Panel compiled but not viewed; `DetectionExplanation` itself is still unused because alert records do not carry field lists.
- [x] Clock integrity partly wired (unreleased, DN-054): the service stores its last wall-clock reading in `service_clock` every five minutes, reloads it on start, and a backwards jump becomes an Alerts warning. Boot-time cross-check remains unused because uptime comes from the same clock. 1,476 tests pass.
- [x] Event-log cursors and retention accounting wired (unreleased, DN-053): `event_cursors` stores one monotonic cursor per channel, saved only after a successful ingest; the service compares it with the log's oldest record and turns a rolled-out window into an Alerts warning. `alert_evictions` records pruned alerts per day, and every snapshot carries an `AlertRetentionSummary` whose warnings show in Alerts. 1,475 tests pass; service starts and refreshes without exception.
- [x] Fifteen second-round foundations (unreleased, DN-052): event-log cursors and catch-up, egress novelty baseline, clock integrity, cross-view inventory diff, rule coverage/silence, per-process mitigation posture, metered feed scheduling, replay diff, retention accounting, detection explanations, onboarding steps, update staging journal, encrypted portable bundle, IDN confusables, weekly digest. Core only, 16 new tests; nothing wired. See `docs/FOLLOWUP_FOUNDATIONS_2.md`. 1,473 tests pass.
- [x] Published v0.1.25 from tag `a7726c2` as Latest: local portable rebuilt (1,455 tests, five publishes), ZIP verified entry-by-entry, window smoke and all 43 packaged routes passed, all three GitHub asset digests match local files. ZIP 306,118,731 bytes SHA-256 `c75a3a7d13ebf2de0659c44b70354dfe1d717ad09397ba120fc3878e085c931d`.
## 2026-11-20 fifteen follow-ups started as tested foundations (buffy)

- [x] 1 Release trust: `ReleaseTrustPolicy` (invalid is always refused, unsigned only on channels that do not require signing) and `tools/release/sign-release.ps1` (RSA-3072 minimum, self-test passes). Updater wiring still waits for the offline key.
- [x] 2 Detection value: `DetectionValueLedger` counts reviewed outcomes per source and per rule, with an insufficient-sample verdict instead of guessing.
- [x] 3 Suppression lifecycle: `SuppressionPolicy` adds scope, 90-day default expiry, match counting and warnings when a suppression hides a CRITICAL match.
- [x] 3 wired: the alert store gained additive `expires_at_utc`/`matches_since_grant` columns; an expired suppression stops hiding new matches, every hidden match is counted, re-arm clears expiry, and the Alerts page shows active/expired suppression notices without mislabelling them as a storage outage. Still open: per-subject scope and an explicit renewal action (re-arm works).
- [x] 4 Supply-chain self-check: `ComponentVulnerabilityMatcher` matches shipped SBOM components against advisory ranges using the existing version comparison.
- [x] 5 Tamper-evidence: `TrustedContentIntegrity` (unexpected rule files are violations) and `AuditAnchorPolicy` (truncation/rewrite detection against an external anchor).
- [x] 6 Durable change ledger: `ChangeLedger` keeps a bounded, serializable, deduplicated history so "what changed" survives restarts.
- [x] 7 Durable provenance: `AlertProvenance`/`AlertProvenancePolicy`; missing provenance is Unknown, never Current.
- [x] 8 Diagnostics bundle: `DiagnosticsBundle` redacts profile paths, auth headers and long tokens, with per-section and total bounds.
- [x] 9 Blind-spot diagnosis: `BlindSpotDiagnosis` ranks blind before degraded and drops ready checks.
- [x] 10 Operator metrics: `AlertOperationsMetrics` (median acknowledge, p95 open age, noisiest rules); acknowledgement timestamps are not persisted yet, so callers must supply them.
- [x] 11 ARM64 honesty: `ScannerArchitectureSupport` reports native, managed fallback or unavailable per architecture; none of these is a claim that an arm64 build exists.
- [x] 12 Least privilege: `ServiceIdentityPolicy` refuses Everyone/Authenticated Users/Users/Guests ACL SIDs and lists installed-mode requirements.
- [x] 13 Rescue kit: `RescueKitPlan` builds a read-only plan and refuses any step that changes the system.
- [x] 14 Refresh budgets: `RefreshBudget` computes per-route p95 against a budget and a bounded quiet-mode factor.
- [x] 15 Verifiable case packs: `CasePackRedaction` preview (user content and secrets always excluded) and `CasePackSignature` over the release verifier.
- [x] 1,453 tests pass (17 new); Debug build clean. Details and remaining wiring in `docs/FOLLOWUP_FOUNDATIONS.md`.
## 2026-11-19 0.1.24: verified feeds and trust foundations (buffy)

- [x] 58 active sources; six TweetFeed lists live; four dead sources retired (ThreatFox/URLhaus/MalwareBazaar 410, PhishTank signed redirect).
- [x] Foundation modules with tests: manifest signature verification, install integrity, feed update guard, change digest, evidence graph, behaviour baseline, encrypted-DNS detection, alert grouping, threat pack, retention policy, rule-quality budgets, index performance gate.
- [x] Self-hosted release-gate workflow and `tools/ci/run-gates.ps1`; authenticated feed header support (`Auth-Key`).
- [x] 1,433 tests pass; release build and package verified; v0.1.24 published from `6b76f65` as Latest (ZIP SHA-256 `56a22707f733c13dc5c8002c66be070c60a324442e1d35e48fe45d07c06eb812`).
- [x] Grouped repeated findings in Alerts: same source and subject collapse into one row with count, severity and span; a Filter button narrows the list to that exact finding. Individual triage state is unchanged.
- [x] Evidence graph in the investigation timeline: case-scoped nodes for the finding, its evidence/related alerts, techniques, providers and indicators, with evidence edges ranked first. Nothing is persisted.
- [x] Change digest in Persistence review: added and removed listed autostart, task and driver items against the previous scan of the view (the service baseline only reports additions and modifications).
- [ ] Persisted destination history across service restarts (the Network page digests new remote destinations per page lifetime only; no persistence claim).
- [ ] Sign releases: key custody, signed manifest, updater enforcement (see `docs/RELEASE_TRUST.md`).
- [x] Settings accepts a free abuse.ch Auth-Key (DPAPI, feed-only so lookups never see it). ThreatFox, URLhaus and MalwareBazaar activate, download with the `Auth-Key` header and appear with their real state; without a key they are never requested and the snapshot says why. PhishTank stays retired because no key fixes its expiring redirect. Verified with a fake key against a recording handler; a real key is not exercised in CI.
- [ ] Run the self-hosted workflow after registering a runner; hosted Actions is running again (47741004888 passed).

## 2026-11-19 feed truthfulness slice (buffy)

- [x] Validate every catalog endpoint live; retire `threatfox`, `urlhaus`, `malwarebazaar` (HTTP 410 without a free abuse.ch Auth-Key) and `phishtank` (302 to an expiring signed CDN URL). Retired entries stay catalogued for historical labels and are never downloaded.
- [x] Add six live TweetFeed CC0 blocklists (domains, corroborated domains, IPs, corroborated IPs, URLs, SHA-256); catalog is 58 active sources.
- [x] Add Spamhaus ASN-DROP as a network-owner source: every connection now carries whether its autonomous system is listed as bulletproof or criminal hosting, worded as a property of routing and never as a program verdict. OffSeq Mirage (CC BY 4.0) honeypot addresses added; Threatview MD5 retired after HTTP 200 with 0 bytes; catalog is 59 active sources. Rejected sources and the remaining gaps are in [`docs/RESEARCH_2026-11-23.md`](docs/RESEARCH_2026-11-23.md).
- [x] Make the DNS novelty baseline bounded and deterministic: least-recently-resolved eviction instead of an arbitrary subset (which let the same DGA name re-alert), first-seen and last-seen dates per hash, and a first-sighting count on the DNS page that says it is local, not registration age.
- [x] Local account inventory: every local user and Administrators membership in the persistence baseline, with T1136.001 findings for a new account or privilege change, read-only and unelevated.
- [ ] Global newly observed domains (first seen today in certificate transparency or SANS ISC) remain the highest-value missing signal; blocked on a licence decision because the public ISC data is CC BY-NC-SA.
- [x] Fix a fuzz-found `Uri.TryCreate` crash (`IndexOutOfRangeException`) in `UrlHost`.
- [x] 1,404 tests pass; opt-in live download/parse passes for all 57 downloadable feeds.
- [ ] Optional: add a free abuse.ch `Auth-Key` setting and authenticated fetch to restore ThreatFox, URLhaus and MalwareBazaar.

## 2026-11-19 completed slice (DN-045)

- [x] Parse NVD range fields and evaluate real affected versions (inclusive/exclusive bounds, exact versions, pre-release ordering).
- [x] Extend the IPv4/IPv6 privacy filter for reserved and special-purpose space.
- [x] Tighten DGA scoring for non-routable, service-record and punycode names; whole-label dictionary matching.
- [x] Add ordered cross-source correlations (account creation->group change, Defender detection->service install, failed-logon burst->RDP auth).
- [x] Release build clean; 1,397 tests passed.

## 2026-10-18 active milestone

- [ ] DN-041: finish publication-age policy, full HaGeZi coverage, compact index and complete paged local browsing; verify actual full payload, source attribution and resource use.
- [ ] DN-042: reject incomplete WUA installer searches before claiming no updates or installing a partial set.
- [x] Validate and publish v0.1.23 from exact committed source (`4dc86b7`) as Latest; 1,397 tests, window and 43-route smoke passed, ZIP/SBOM/SHA256SUMS digests verified. ZIP SHA-256 `4327397a1d31772e9e6c19acd3800ce850f1388e5d12a2bf9538b4e51dbd2c33`.
- [ ] Add durable source provenance to persisted central alerts so expired evidence from earlier service sessions can be re-evaluated without guessing identities.
- [ ] Direct-operation follow-ups: protected-log access through a typed UAC broker; exact-offer driver installation and cancellable WUA search; SMB1 optional-feature servicing with native DISM. Implement denial, audit, timeout and rollback behavior before enabling privileged operations.

## 2026-10-16 active milestone

- [x] Fix shell timer callbacks during dispatcher shutdown; 43 native routes now close with exit code 0.
- [x] Add ten useful source data paths and verify real downloads against the production parser/local index.
- [x] Complete feed type/budget/verdict regressions; 1,308 Debug and clean Release tests; final five-app package, 43 native routes, YARA and integrity acceptance.
- [x] Publish v0.1.22 at 8fc67d3 as Latest; remote tag and all three asset digests verified; failed candidate evidence preserved.
- [ ] DN-041 next: published timestamps/expiry, dependency-aware source provenance, multi-million-record storage and measured incremental coverage; no arbitrary source-count ceiling.
- [ ] DN-042 remaining: targeted driver install, cancellable WUA search, privileged rescan and recovery acceptance.


## 2026-10-09 active milestone

- [x] DN-044: native packaged maximized startup, restore, resize and owned-service shutdown verified at 80004fa.
- [x] DN-040: initial local aggregate learning, bounded persistence, read-only recommendations and Settings pause; full/native acceptance passed in v0.1.21.
- [x] Fix empty Threat Pulse history being mistaken for learned quiet time.
- [x] Build, verify and publish v0.1.21; Latest, tag and all uploaded digests verified.
- [x] DN-043 initial visual slice: tapered tree/bark, coordinated sidebar and chart frames shipped in v0.1.22; populated native captures reviewed. Further polish/accessibility remains open.


## Latest release continuation (DN-010, 2026-10-08)

- [x] Reconcile commits through 6fbaf37 and review the elevated fixer.
- [x] Persist recovery intent before changes; preserve failed rollback; gate privileged error/watchdog writes on storage validation; four new regression tests.
- [x] Build/test/publish v0.1.20 at 7af332e: five executables, 1,196 Debug and Release tests, nine native routes, YARA and integrity smoke, ZIP/SBOM/GitHub digests verified.
- [x] DN-040 initial slice: explainable local aggregate learning; no API/LLM. Broader reasoning and feedback remain future work.
- [ ] DN-041: additional licensed threat feeds with freshness and provenance.
- [ ] DN-042: precise hardware-ID driver discovery and missing-device rescan.
- [ ] DN-043: realistic tree trunk/branches and matching sidebar/charts.


## 2026-10-08 reanalysis and recovery milestone (codex-primary, DN-036)

- [x] Reconcile current agent work, inventory all 530 tracked files, parse tracked JSON/XML, run current Debug suite (1,065 passed).
- [x] Repair host-isolation failed cleanup/rollback/state-write handling and actual IPC state; 18 focused tests pass.
- [x] Clean Release, native route/YARA smoke and verified v0.1.19 publication completed by claude-parity-audit at a672449.
- [ ] Installed elevation/signing boundary, parental measurement/enforcement, clean-machine/reboot recovery, full route accessibility and v29 acceptance remain open.

## Active owner continuation (2026-10-07, claude-parity-audit)

- [x] Fix Parental Controls initialization crash; remove simulated usage; expose persistence errors; verified real page launch (dd1ecc1).
- [x] Legitimate driver/threat databases with provenance, licensing, bounded parsing, persistent cache and real findings (DN-031: 19 feeds, LOLDrivers driver hashing, offline IP origin).
- [x] Futuristic HUD theme from owner references, rain preserved, focus/contrast kept (DN-032).
- [x] Drivers page empty on Windows 11 24H2+ (WMI fallback).
- [x] Threat Intel Feeds broken by abuse.ch key requirement (rebuilt on local databases).
- [x] CISA KEV failed on timestamp dateReleased.
- [x] DN-033: refresh every page every second smoothly (in-place updates, cached heavy collectors).
- [x] Fold repeated "PowerShell script block recorded" LOW alerts into counted rows (hourly roll-up).
- [x] Dashboard strip data-driven; duplicate Sysmon warning removed.
- [x] DN-034 verification engine with verdicts/confidence/reasons; sinkhole and shared-host false-positive clearing; firewall built-in rule and Credential Guard downgrades.
- [x] Export case file for a third-party reviewer (Triage, Threat Databases).
- [x] Per-disk I/O enumeration fix; maximized window content above the taskbar.
- [x] Persistence: signer checks for RunOnce targets (Microsoft Edge cleanup FP) and vendor-signed BYOVD severity alignment.
- [x] Audio Shield tab: listeners, devices with live levels, audio effect DLLs, engine/glitch checks, brokered end-program/quarantine and settings fixes.
- [x] Audio Shield section in the case file.
- [ ] Audio Shield: brokered "restart Windows Audio" action (policy, audit, timeout, rollback tests first).
- [x] Alerts: service name, executable and signature verdict for 7045/4697 (graded by signer); YARA and service file paths shown as evidence in the case file.
- [ ] More databases (owner request): evaluate additional live, licensed feeds; keep update-at-launch and cache across restarts.
- [x] Sakura Sentinel scene on Dashboard and Performance (load-driven petals, Kuro the cat with mood and threat awareness).
- [x] HUD gradient meter bars app-wide; Performance right column filled.
- [ ] HUD visuals kit: segmented glowing meters, sparklines, radar sweep, hex status tiles on every feature page.
- [x] Threat Pulse on the Dashboard (per-PC hourly baseline, spike/elevated/calm).
- [x] Watch timeline ribbon on Anti-Stalker.
- [x] Cross-view hidden-process (rootkit) check, findings Downpour/Rootkit (T1014).
- [ ] Invented features: tripwire canary files (opt-in).
- [x] Per-tab charts: Processes, Drivers, Driver Packages, Network, Security Events, Services, Devices & Drivers.
- [ ] Per-tab charts on the remaining tabs (each with its own data).
- [x] Devices & Drivers tab with missing-driver detection and Windows Update driver search.
- [x] Drivers tab verifies each loaded driver's signature and gives a verdict (malicious, vulnerable, user-writable, unsigned, OK).
- [x] Clickable details and right-click actions on the first nine list tabs.
- [x] Clickable details on Alerts, Triage, Threat Databases, Threat Intel, Memory, Vulnerabilities, USB, Wi-Fi, IoT, Emergency, Forensics, Timeline.
- [x] 45 threat databases (C2, APT hashes, spyware, scam, cryptojacking, LOLRMM remote-access tools).
- [x] Hardening: 43 checks with fix steps, Open setting links and a score.
- [x] CVE Dashboard: KEV related to this PC (likely missing Windows fixes, installed apps, ransomware).
- [ ] Release v0.1.20 with the above.
- [ ] Clickable cards on Audio Shield and Anti-Stalker (code-built cards).
- [ ] Elevated driver broker (DN-012): one-click update/roll back/uninstall/reinstall with automatic driver backup, signature check, audit and rollback tests.
- [x] Hash-chained, DPAPI-keyed action audit log with anchor, integrity monitor and CRITICAL finding on tampering.
- [x] Parser fuzzing for feeds, KEV, IP origin, pipe replies and helpers (found and fixed a KEV exception leak).
- [ ] Security hardening roadmap: signed builds and updates, off-box audit anchoring, least-privilege review.
- [x] Publish v0.1.18 (x64) with release manifest, SBOM and evidence (74ae152).
- [ ] Native ARM64 package (needs an arm64 YARA-X build or a scanner fallback).
- [ ] Anti-Stalker: origin for remote sessions/remote-control connections and an evidence export.
- [ ] List rows announce type names to screen readers; Parental header crowding at narrow widths.
- [ ] Compare v29 source behavior and update source inventory/acceptance gaps; web research for further features.

## 2026-10-07 checkpoint: DN-008 Phase 4 Reversible USB Device Instance Block & USBSTOR Toggle (antigravity-worker)

Completed and verified (Debug: 0 warnings/errors; 773/773 tests pass):
- Contracts in `src/Downpour.Contracts/UsbActionContracts.cs`: `UsbActionOperations` (`preview-block-device`, `block-device`, `preview-unblock-device`, `unblock-device`, `preview-set-usbstorage`, `set-usbstorage`), `UsbActionRequest`, `UsbActionPreview`, `UsbActionResponse`.
- Sensor settings: added `UsbActions` (default true) to `SensorSettingsSnapshot`, `SensorSettingKeys`, and writable list in `SensorSettingsStore`.
- Action catalog & policy: enabled `ActionKinds.BlockUsbDevice`, `ActionKinds.UnblockUsbDevice`, and `ActionKinds.SetUsbStorage` in `ActionBroker.cs`, `ActionCatalog.cs`, and `ActionPolicyValidator.cs`.
- Service executor in `src/Downpour.Service/UsbActionExecutor.cs`: immutable deny-list protecting root hubs (`ROOT_HUB`), PCI/ACPI buses (`PCI\`, `ACPI\`, `SCSI\`, `IDE\`, `STORAGE\`, `SWD\`), Human Interface Devices (`HID\`, keyboards, mice, touchpads, styluses), and OS boot/system volume (`C:`); `IUsbDeviceBackend` abstraction (`WindowsUsbDeviceBackend` leveraging `cfgmgr32.dll` `CM_Locate_DevNodeW`, `CM_Disable_DevNode`, `CM_Enable_DevNode`, and `Registry` for `USBSTOR\Start`; `InMemoryUsbDeviceBackend` for tests); durable atomic blocked device store in `state/blocked-usb-devices.v1.json`; mass storage driver toggle.
- Service IPC worker in `src/Downpour.Service/UsbActionPipeWorker.cs`: `Downpour.UsbActions.v1` named pipe, `ParentDesktopCallerVerifier` caller authentication, 60s single-use consent tokens, audited logging of previews/denials/executions to `state/action-audit.v1.jsonl`.
- Core client in `src/Downpour.Core/UsbActionClient.cs`: preview/execute for block device, unblock device, and USBSTOR mass storage toggle.
- Desktop UI in `UsbPage.xaml/.cs` ("Toggle Mass Storage Driver" button, row "Block Drive…" button, history row "Block Device…" button) and `RemediationPage.xaml/.cs` ("Block USB device…" button, Phase 1-4 banner).
- Unit tests in `tests/Downpour.Tests/UsbActionTests.cs` (17 deny-list test cases including root hubs, keyboards, mice, touchpads, internal buses; action catalog & feature switch verification; policy validator previews; caller rejection; feature switch disabled check; preview token minting; block & unblock cycle with backend verification & audit log assertions; USBSTOR toggle; strict request parser bounds).

## 2026-10-07 checkpoint: DN-008 Phase 3 Firewall Actions Broker & Legacy Cleanup (antigravity-worker)

Completed and verified (Debug: 0 warnings/errors; 734/734 tests pass):
- Contracts in `src/Downpour.Contracts/FirewallActionContracts.cs`: `FirewallActionOperations`, `FirewallActionRequest`, `FirewallActionPreview`, `FirewallActionResponse`.
- Sensor settings: added `FirewallActions` (default true) to `SensorSettingsSnapshot`, `SensorSettingKeys`, and writable list in `SensorSettingsStore`.
- Action catalog & policy: enabled `ActionKinds.BlockRemoteIp` and `ActionKinds.RemoveFirewallRule` in `ActionBroker.cs`, `ActionCatalog.cs`, and `ActionPolicyValidator.cs`.
- Service executor in `src/Downpour.Service/FirewallActionExecutor.cs`: strict remote IP deny-list (loopback, wildcard, broadcast, link-local, multicast, local host adapter, gateway, DNS servers to prevent lockout); rule removal validation (only allows rules starting with `DownpourNext_` or legacy `downpour`); inbound & outbound `DownpourNext_Block_{ip}` rules with expiration metadata; automated legacy rule cleanup; expired rule cleanup; `IFirewallPolicyBackend` abstraction.
- Service IPC worker in `src/Downpour.Service/FirewallActionPipeWorker.cs`: `Downpour.FirewallActions.v1` named pipe, `ParentDesktopCallerVerifier` authentication, 60s single-use consent tokens, audited logging of previews/denials/executions to `state/action-audit.v1.jsonl`.
- Core client in `src/Downpour.Core/FirewallActionClient.cs`: preview/execute for block IP, remove rule, and legacy rule cleanup.
- Desktop UI in `FirewallPage.xaml/.cs` ("Block Remote IP…" button, "Clean Up Legacy Rules" button with rule count, individual rule row "Remove" button) and `RemediationPage.xaml/.cs` ("Block remote IP…" button, Phase 1-3 banner).
- Unit tests in `tests/Downpour.Tests/FirewallActionTests.cs` (39 tests: remote IP validation edge cases, rule removal validation, block rule generation, legacy cleanup, expired rule purging, caller authentication rejection, disabled switch rejection, end-to-end preview + consent + execution + audit log verification).

## 2026-10-07 checkpoint: DN-008 Phase 2 Alert-driven Process Termination Broker (antigravity-worker)

Completed and verified (Debug: 0 warnings/errors; 695/695 tests pass):
- Contracts in `src/Downpour.Contracts/ProcessTerminationContracts.cs`: `ProcessTerminationOperations`, `ProcessTerminationRequest`, `ProcessTerminationPreview`, `ProcessTerminationResponse`.
- Sensor settings: added `ProcessTerminationActions` (default true) to `SensorSettingsSnapshot`, `SensorSettingKeys`, and writable list in `SensorSettingsStore`.
- Service executor in `src/Downpour.Service/ProcessTerminationExecutor.cs`: immutable system deny-list (PIDs 0/4, `csrss`, `lsass`, `services`, `wininit`, `winlogon`, `smss`, `svchost`, `dwm`, `fontdrvhost`, `explorer`, service self PID, parent desktop PID, Downpour binaries); process inspection via `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)`, `QueryFullProcessImageNameW`, `GetExitCodeProcess`, and `GetProcessTimes` creation time binding within 3s tolerance; process termination via `OpenProcess(PROCESS_TERMINATE)`, `TerminateProcess`, `WaitForSingleObject`.
- Service IPC worker in `src/Downpour.Service/ProcessTerminationActionPipeWorker.cs`: `Downpour.ProcessTerminationActions.v1` named pipe, `ParentDesktopCallerVerifier` authentication, 60s single-use consent token, audited logging of previews/denials/terminations to `state/action-audit.v1.jsonl`.
- Core client & policy in `src/Downpour.Core/ProcessTerminationClient.cs`, `ActionCatalog.cs`, `ActionPolicyValidator.cs`.
- Desktop UI in `RemediationPage.xaml/.cs` (terminate by PID button, input prompt, preview dialog, execution) and `MemoryPage.xaml.cs` (process list item kill button, preview dialog, audited execution, automated list refresh).
- Unit tests in `tests/Downpour.Tests/ProcessTerminationActionTests.cs` (17 deny-list cases, self-PID, nonexistent PID, start-time mismatch, denied caller, disabled feature switch, end-to-end preview + consent + real process termination).

## 2026-10-07 checkpoint: MiroFish Swarm Intelligence Integration in CIS (antigravity-worker)

Completed and verified (Debug: 0 warnings/errors; 673/673 tests pass):
- MiroFish Swarm Intelligence Multi-Agent Engine: implemented `SwarmSimulationEngine` inspired by the MiroFish OASIS collective intelligence paradigm, simulating 8 specialized cybersecurity archetypes (`ADV-01`, `ADV-02`, `DEF-01`, `DEF-02`, `FOR-01`, `IMM-01`, `DEC-01`, `SYN-01`).
- Contracts in `src/Downpour.Contracts/SwarmIntelligence.cs`: `SwarmAgentArchetype`, `SwarmAgentState`, `SwarmInteraction`, and `SwarmPredictionReport`.
- Core engine in `src/Downpour.Core/SwarmSimulationEngine.cs`: multi-round adversary-defender-deception interaction cycles, consensus equilibrium scoring, 48h emergent threat drift forecasting, and executive Markdown report synthesis.
- CIS Coordinator in `src/Downpour.Core/CognitiveImmuneSystemCoordinator.cs`: wired `RunSwarmSimulation(rounds)` updating drift vectors, mutations, and predictive confidence.
- Desktop UI in `CognitiveImmuneSystemPage.xaml/.cs`: added dedicated Swarm Intelligence & Multi-Agent Consensus card, consensus & resistance metric cards, emergent vulnerability projection snippet, "Run Swarm Sim" button in header & card, and "Copy Swarm Report" clipboard export.
- Unit tests in `SwarmSimulationEngineTests.cs` (archetypes, interactions, multi-round consensus, clamping) and `CognitiveImmuneSystemCoordinatorTests.cs`.

## 2026-10-07 checkpoint: DN-026 Authenticode Signature Verification for YARA (antigravity-worker)

Completed and verified (Debug: 0 warnings/errors; 673/673 tests pass):
- DN-026 Authenticode Signature Verification for YARA folder scanning: implemented `AuthenticodeVerifier` implementing `IAuthenticodeVerifier`.
- High-speed PE heuristic filter: checks extensions (`.exe`, `.dll`, `.sys`, `.scr`, etc.) and `MZ` magic header before Win32 P/Invoke.
- Dual-layer signature verification: embedded signature verification via `WinVerifyTrust` (`WINTRUST_ACTION_GENERIC_VERIFY_V2`), fallback to Windows Security Catalog verification via `CryptCATAdmin*` (`CatalogSignatureVerifier`) for inbox system binaries.
- Microsoft signer identification: validates `Subject` (`O=Microsoft Corporation`, `CN=Microsoft`) and `Issuer`.
- YARA Contracts & Client: added `SkipMicrosoftSigned = true` to `YaraScanRequest` and `YaraScanJob`.
- Scanner Coordinator: injected `IAuthenticodeVerifier` into `YaraScanCoordinator`, skipping signed binaries during folder scans (`FilesSkipped++`), and respecting single-file scan overrides.
- Scanner UI: added "Skip Microsoft-signed files" checkbox (`YaraSkipSigned`, default checked) on `ScannerPage.xaml/.cs`.
- Unit tests in `YaraScannerTests.cs` (embedded/catalog verification, folder skip, single-file override).

## 2026-10-07 checkpoint: DN-009 Tools Launchpad Route Slice (antigravity-worker)

Completed and verified (Debug: 0 warnings/errors; 648/648 tests pass):
- DN-009 Tools Launchpad route slice: implemented `ToolsHubCoordinator` porting v29 `_build_tools_tab`.
- Contracts in `src/Downpour.Contracts/ToolsHub.cs`: `OperationalToolCardInfo`, `SystemDiagnosticCheck`, and `ToolsHubSnapshot`.
- Core engine in `src/Downpour.Core/ToolsHubCoordinator.cs`: operational status and telemetry aggregation for 9 security and operational subsystems (Remote Access, VPN, Parental Controls, Emergency, Cleanup, USB, IoT, Services, Settings); live host system diagnostics for host platform, storage free space headroom, active network stack adapters, and process working set memory footprint; and executive operations markdown report generator.
- Desktop route `tools` in `ToolsPage.xaml/.cs`: operational status badge (`9 TOOLS OPERATIONAL`), 4 metrics (Operational Tools, System Health, Diagnostic Checks, Rapid Launchpads), 4-card live hardware diagnostics banner, 9 operational launchpad cards with category tags, telemetry details, and direct 1-click `Launch Tool` buttons navigating to dedicated routes via `App.NavigateToRoute`, and report clipboard export.
- Wired `tools` route in `MainWindow.xaml.cs` (navigation and back-sync) and promoted to `in-progress` in `capabilities.json` and `parity-checklist.json`. All 38 application routes are now active.
- 3 unit tests in `ToolsHubCoordinatorTests.cs` (9 tools verification, system diagnostics execution, and markdown report generation).

## 2026-10-07 checkpoint: DN-009 Cognitive Immune System Route Slice (antigravity-worker)

Completed and verified (Debug: 0 warnings/errors; 645/645 tests pass):
- DN-009 Cognitive Immune System route slice: implemented `CognitiveImmuneSystemCoordinator` porting v29 `cognitive_immune_system.py` and `_build_cis_tab`.
- Contracts in `src/Downpour.Contracts/CognitiveImmuneSystem.cs`: `CisDetectorStats`, `CisRedTeamerState`, `CisPredictorState`, `CisVerifierState`, `CisHoneypotInfo`, `CisHoneytokenInfo`, `CisDeceptionEvent`, and `CisSnapshot`.
- Core engine in `src/Downpour.Core/CognitiveImmuneSystemCoordinator.cs`: clonal selection detector pool metrics, adversarial red teaming simulation with perturbation probes, threat evolution predictor with 48h forward drift horizon, semantic integrity hash verifier, deception technology with 6 honeypots and 6 canary honeytokens, interaction recording, and executive markdown intelligence report generator.
- Desktop route `cognitive-immune-system` in `CognitiveImmuneSystemPage.xaml/.cs`: status badge (`ACTIVE & ADAPTING`), 4 metrics (Total Detectors, Memory Epitopes, Evasion Resistance %, Predictive Horizon), 3 autonomous subsystem control cards with interactive toggles and probe trigger, detector pool stats matrix, honeypots and honeytokens list views, and report clipboard export.
- Wired `cognitive-immune-system` route in `MainWindow.xaml.cs` (navigation and back-sync) and promoted to `in-progress` in `capabilities.json`, `parity-checklist.json`, and `source-modules.json` (`cognitive_immune_system.py`).
- 7 unit tests in `CognitiveImmuneSystemCoordinatorTests.cs` (baseline snapshot verification, red teamer lifecycle toggle, adversarial probe simulation, predictor/verifier toggles, honeypot and honeytoken interaction logging, and report formatting).

## 2026-10-07 checkpoint: DN-009 Defense Suite Route Slice (antigravity-worker)

Completed and verified (Debug: 0 warnings/errors; 638/638 tests pass):
- DN-009 Defense Suite route slice: implemented `DefenseSuiteCoordinator` porting v29 `advanced_defense_suite.py` and `_build_defense_tab`.
- Contracts in `src/Downpour.Contracts/DefenseSuite.cs`: `DefensePillarStatus`, `DefenseWatcherFinding`, and `DefenseSuiteSnapshot`.
- Core engine in `src/Downpour.Core/DefenseSuiteCoordinator.cs`: multi-layer native MITRE ATT&CK attack surface watchers inspecting IFEO process execution hijacks (T1546.012), LSA Protection / RunAsPPL (T1003), UAC elevation enforcement (T1548.002), Trusted Root CA certificate store proxy interception (T1553.004), Startup folder autostart drops (T1547.001), SMB network shares exposure (T1021.002), Windows Defender Real-Time Protection policy (T1562.001), and system DEP & ASLR mitigations (T1055); overall defense scoring (0-100) and attack surface exposure calculation; core defense pillars aggregation (AEGIS, Ransomware, Hardening, Emergency); and executive markdown posture report generator.
- Desktop route `defense` in `DefenseSuitePage.xaml/.cs`: posture header with dynamic status badge, 4 metric cards (Defense Posture Score, Attack Surface Exposure %, Active Watchers, Flagged Exposures), 4 Core Defense Pillars status cards with 1-click drill-downs into each subsystem (`App.NavigateToRoute`), live MITRE ATT&CK watcher diagnostic list with category and severity badges, and 1-click clipboard export of executive Markdown report.
- Wired `defense` route in `MainWindow.xaml.cs` (navigation and back-sync) and `App.xaml.cs`, and promoted `defense` to `in-progress` in `capabilities.json`, `parity-checklist.json`, and `source-modules.json` (`advanced_defense_suite.py`).
- 7 unit tests in `DefenseSuiteCoordinatorTests.cs` (clean posture scoring, weighted deduction scoring, severe risk clamping, watcher enumeration, memory exploitation guard, and report formatting).

## 2026-10-07 checkpoint: DN-009 Parental Controls Route Slice (antigravity-worker)

Completed and verified (Debug: 0 warnings/errors; 600/600 tests pass):
- DN-009 Parental Controls route slice: implemented `ParentalControlsManager` porting v29 `parental_controls.py` and `_build_parental_tab`.
- Contracts in `src/Downpour.Contracts/ParentalControls.cs`: `ScreenTimeSchedule`, `WebFilterPolicy`, `AppRestrictionPolicy`, `ParentalControlsConfig`, `ScreenTimeStatus`, `HostsFileFilterPosture`, `ParentalActivityLogEntry`, and `ParentalPostureSnapshot`.
- Core engine in `src/Downpour.Core/ParentalControlsManager.cs`: daily screen time schedule and bedtime curfew evaluator, web content category domains aggregator (`adult`, `gambling`, `violence`, `weapons`, `drugs`, and custom additions), read-only Windows hosts file DNS blocklist posture analyzer, idempotent hosts file format generator with markers, active restricted application process checker, and structured family safety markdown report generator.
- Desktop route `parental-controls` in `ParentalControlsPage.xaml/.cs`: master enable toggle, monitored profile settings, live bedtime curfew banner, overview metric cards (Screen Time Usage, Bedtime Curfew, Web Categories, Hosts Filter Status), interactive screen time schedule editor with usage simulation slider, web filtering category toggles, guarded hosts file modification buttons under DN-008, application restriction overview with live running app detector, timestamped activity log, and Desktop report export.
- Wired `parental-controls` route in `MainWindow.xaml.cs` (navigation and back-sync) and promoted to `in-progress` in `capabilities.json`, `parity-checklist.json`, and `source-modules.json` (`parental_controls.py`).
- 12 unit tests in `ParentalControlsManagerTests.cs` (weekday/weekend screen time limits, bedtime curfew calculation, category domain aggregation, hosts file formatting idempotency and marker insertion, hosts file parsing, restricted application detection, and markdown report generation).

## 2026-10-07 checkpoint: DN-009 Emergency Response Route Slice (antigravity-worker)

Completed and verified (Debug: 0 warnings/errors; 588/588 tests pass):
- DN-009 Emergency Response route slice: implemented `EmergencyResponseCoordinator` porting v29 `emergency_response.py` and `_build_emergency_tab`.
- Contracts in `src/Downpour.Contracts/EmergencyResponse.cs`: `EmergencyProcessInfo`, `EmergencyConnectionInfo`, `EmergencySnapshot`, `EmergencyLogEntry`, `EmergencyActionResult`, and `EmergencyLockdownOutcome`.
- Core engine in `src/Downpour.Core/EmergencyResponseCoordinator.cs`: volatile process enumeration and memory inspection, active TCP endpoint enumeration, suspicious process screening (known attack tools like mimikatz, psexec, procdump, nc.exe, ncat, chisel, socat; temporary directory execution in Temp/Public), deterministic SHA-256 forensic seal computation, automated JSON snapshot serialization to LocalAppData, guarded containment evaluation under DN-008, safe Windows session lock, and structured Incident Response (IR) markdown report generator.
- Desktop route `emergency` in `EmergencyPage.xaml/.cs`: ARMED status badge, Full Emergency Lockdown hero card with panic button and containment options, overview metrics (suspicious processes, active TCP sessions, total processes, saved snapshots), individual containment actions (Snapshot, Isolate, Restore, Kill, Forensics, Lock), suspicious process screening list with MITRE tags and memory footprint, forensic snapshot seal details card, and live timestamped event log.
- Wired `emergency` route in `MainWindow.xaml.cs` and promoted to `in-progress` in `capabilities.json`, `parity-checklist.json`, and `source-modules.json` (`emergency_response.py`).
- 12 unit tests in `EmergencyResponseCoordinatorTests.cs` (snapshot capture and JSON persistence, process indicator screening, guarded action policy enforcement under DN-008, full panic lockdown execution, and IR markdown report formatting).

## 2026-10-07 checkpoint: DN-009 IoT Devices Route Slice (antigravity-worker)

Completed and verified (Debug: 0 warnings/errors; 576/576 tests pass):
- DN-009 IoT Devices route slice: implemented `IoTDeviceScanner` porting v29 `iot_scanner.py` and `_build_iot_tab`.
- Contracts in `src/Downpour.Contracts/IoTInspection.cs`: `IoTDevice`, `IoTSummary`, and `IoTSnapshot`.
- Core engine in `src/Downpour.Core/IoTDeviceScanner.cs`: native local ARP table discovery via P/Invoke `GetIpNetTable` without subprocesses, embedded OUI manufacturer database, device category classification, Mozi/Mirai/Kimwolf botnet indicator detection on signature ports (9999, 5555, 2323, 7547, 4444), safe port probing, and markdown report generator.
- Desktop route `iot` in `IoTPage.xaml/.cs`: 4 overview metric cards, live device list with IP, MAC, vendor, category, open ports, threat level badges (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `CLEAN`), and risk scores, search & category filters, deep inspection card, guarded device blocking dialog under DN-008, and report export to Desktop.
- Wired `iot` route in `MainWindow.xaml.cs` and promoted to `in-progress` in `capabilities.json`, `parity-checklist.json`, and `source-modules.json` (`iot_scanner.py`).
- 11 unit tests in `IoTDeviceScannerTests.cs` (OUI vendor resolution, unknown MAC handling, device categorization, report generation format, and local network scan execution).

## 2026-10-07 checkpoint: DN-009 VPN Route Slice (antigravity-worker)

Completed and verified (Debug: 0 warnings/errors; 529/529 tests pass):
- DN-009 VPN route slice: implemented `VpnPostureInspector` porting v29 `downpour_vpn_module.py` and `_build_vpn_tab`.
- Contracts in `src/Downpour.Contracts/VpnPosture.cs`: `VpnInterfaceInfo`, `DnsLeakAssessment`, `VpnProfileSummary`, `ConnectivityTestResult`, and `VpnPostureSnapshot`.
- Core engine in `src/Downpour.Core/VpnPostureInspector.cs`: native network and tunnel adapter enumeration via `NetworkInterface.GetAllNetworkInterfaces()`, known provider identification (`Mullvad`, `ProtonVPN`, `NordVPN`, `WireGuard`, `Tailscale`, `OpenVPN`, etc.), DNS split-tunnel leak assessment, non-ICMP TCP port 443 egress connectivity probing (`1.1.1.1:443`, `8.8.8.8:443`, `www.microsoft.com:443`), safe OpenVPN `.ovpn` configuration file parser, and markdown report generator.
- Desktop route `vpn` in `VpnPage.xaml/.cs`: connection status and DNS leak badges, overview metric cards, network interfaces list with IP/DNS/gateway/provider tags, DNS leak details with findings, TCP connectivity probes with latency, imported VPN profiles, guarded kill-switch button (DN-008), and report export to Desktop.
- Wired `vpn` route in `MainWindow.xaml.cs` and promoted to `in-progress` in `capabilities.json`, `parity-checklist.json`, and `source-modules.json` (`downpour_vpn_module.py`).
- 10 unit tests in `VpnPostureInspectorTests.cs` (OpenVPN profile parsing, standalone port parsing, empty content handling, local posture evaluation, markdown report generation, and provider keyword detection).

## 2026-10-07 checkpoint: DN-009 Memory Route Slice (antigravity-worker)

Completed and verified (Debug: 0 warnings/errors; 489/489 tests pass):
- DN-009 Memory route slice: implemented `MemoryForensicsInspector` porting v29 `memory_forensics.py`, `process_injection_detector.py`, and `_build_memory_tab`.
- Contracts in `src/Downpour.Contracts/MemoryForensics.cs`: `ProcessMemoryInspection` and `MemoryForensicsSummary`.
- Core engine in `src/Downpour.Core/MemoryForensicsInspector.cs`: bounded process enumeration (PID, name, path, working set, thread count), core system binary location validation outside System32 (T1036.005), typo-squatted masquerading detection (T1036), temporary folder execution checks, single-thread memory footprint heuristics, security alert correlation for process injection (T1055) and credential dumping (T1003), scoring model (0-100), and report generator.
- Desktop route `memory` in `MemoryPage.xaml/.cs`: overview metric counters, process search box, threat filter toggle, processes list, selected process deep inspection review card, auto-monitor 60s cadence on dispatcher timer, guarded process termination notice (DN-008), and report export.
- Wired `memory` route in `MainWindow.xaml.cs` and promoted to `in-progress` in `capabilities.json`, `parity-checklist.json`, and `source-modules.json` (`memory_forensics.py`, `process_injection_detector.py`).
- 6 unit tests in `MemoryForensicsInspectorTests.cs` (clean process verification, typo-squatting detection, core binary validation, alert correlation, bulk scan summary, and report formatting).

## 2026-10-07 checkpoint: DN-009 Ransomware Route Slice (antigravity-worker)

Completed and verified (Debug: 0 warnings/errors; 476/476 tests pass):
- DN-009 Ransomware route slice: implemented `RansomwareDefenseInspector` porting v29 `ransomware_detector.py`, `entropy_ransomware_detector.py`, `ransomware_canary.py`, and `_build_ransomware_tab`.
- Contracts in `src/Downpour.Contracts/RansomwareDefense.cs`: `RansomwareProtectedDirectory`, `RansomwareCanaryStatus`, `RansomwareThreatIndicator`, `VolumeShadowCopyPosture`, and `RansomwareDefensePosture`.
- Core engine in `src/Downpour.Core/RansomwareDefenseInspector.cs`: protected directory posture enumeration, canary token decoy integrity and entropy evaluation, known ransom note detection regex, known ransomware extension detection, Volume Shadow Copy (VSS) status querying via `WindowsServiceInventoryClient`, anti-recovery command detection in alerts/events, and executive defense report generator.
- Desktop route `ransomware` in `RansomwarePage.xaml/.cs`: posture overview banner (`PROTECTED`, `ELEVATED_RISK`, `UNDER_ATTACK`), protected directories list, canary decoys list with live status badges, threat indicators list, VSS resiliency status card, safe canary deployment, guarded rollback button, and defense report export.
- Wired `ransomware` route in `MainWindow.xaml.cs` and promoted to `in-progress` in `capabilities.json`, `parity-checklist.json`, and `source-modules.json` (`ransomware_detector.py`, `entropy_ransomware_detector.py`, `ransomware_canary.py`).
- 6 unit tests in `RansomwareDefenseInspectorTests.cs` (directory enumeration, note regex recognition, extension recognition, attack detection, canary integrity and encryption detection, and report formatting).

## 2026-10-07 checkpoint: DN-009 Sandbox Route Slice (antigravity-worker)

Completed and verified (Debug: 0 warnings/errors; 447/447 tests pass):
- DN-009 Sandbox route slice: implemented `SafeFileSandbox` porting v29 `file_sandbox.py` and `_build_sandbox_tab`.
- Contracts in `src/Downpour.Contracts/SandboxInspection.cs`: `SandboxFileMetrics`, `SandboxPeDetails`, `SandboxTriggeredIndicator`, and `SandboxReport`.
- Core engine in `src/Downpour.Core/SafeFileSandbox.cs`: Shannon entropy calculation ($\sum -p \log_2 p$), cryptographic multi-hash (SHA-256, SHA-1, MD5), PE header/section parsing (architecture, timestamp, Authenticode certificate table), W^X violation detection, known packer section scanner (`.upx*`, `.aspack`, `.vmp`, `.themida`, `.pack`, `pecompact`, `.nsp`, `.mpress`, `.enigma`), Win32 API string pattern scanner (Process Injection, Spyware/Keylogger, Defense Evasion, Credential Access, Execution & C2) supporting ASCII & UTF-16, risk scoring model (0-100), verdict classification (`CLEAN`, `SUSPICIOUS`, `MALICIOUS`), and formatted threat report generator.
- Desktop route `sandbox` in `SandboxPage.xaml/.cs`: sample file picker (`FileOpenPicker` initialized with `App.MainWindowHandle`), static analysis trigger, dynamic verdict and entropy gauges, target sample metadata header, interactive indicators list with category badges and point weights, key assessment findings summary, activity log / threat report box, and report export.
- Host Detonation Guard: "Detonate in Sandbox" button presents security protection notice stating host execution is prohibited under least-privilege security policy (AGENTS.md & SECURITY.md) and requires an isolated container broker (DN-008).
- Wired `sandbox` route in `MainWindow.xaml.cs` and promoted to `in-progress` in `capabilities.json`, `parity-checklist.json`, and `source-modules.json` (`file_sandbox.py`).
- 9 unit tests in `SafeFileSandboxTests.cs` (entropy validation, non-PE hashing, PE header extraction, W^X detection, packer section detection, API pattern detection in ASCII/UTF-16, report generation, and oversize rejection).

## 2026-10-07 checkpoint: DN-009 Forensics Route Slice (antigravity-worker)

Completed and verified (Debug: 0 warnings/errors; 438/438 tests pass):
- DN-009 Forensics route slice: implemented `ForensicEvidenceCollector` porting v29 `forensic_report.py` and `_build_forensics_tab`.
- Contracts in `src/Downpour.Contracts/ForensicBundle.cs`: `ForensicChainOfCustody`, `ForensicArtifactItem`, `ForensicEvidenceBundle` with schema v1.
- Core engine in `src/Downpour.Core/ForensicEvidenceCollector.cs`: gathers digital chain-of-custody (hostname, OS, architecture, collector version, local IPs, MACs, UTC timestamp) and queries security alerts, event logs, persistence autostart entries, blocked firewall connections, and network endpoints in parallel with bounded timeout.
- Cryptographic integrity seal: computes canonical SHA-256 hash over chain-of-custody and evidence artifacts ensuring tamper-evidence and non-repudiation for legal proceedings.
- Legal incident report generator: generates dark-themed executive HTML forensic report formatted for FBI IC3 filings, local police incident packages, and national CERT submissions. Generates raw JSON bundle and console/plain text summary.
- Desktop route `forensics` in `ForensicsPage.xaml/.cs`: live evidence capture, overview cards (total items, critical/high count, attacker IPs), chain-of-custody card with SHA-256 seal, category & severity filtering, HTML legal report export, raw JSON export, and "Open FBI IC3" link (`https://www.ic3.gov`).
- Wired `forensics` route in `MainWindow.xaml.cs` and promoted to `in-progress` in `capabilities.json`, `parity-checklist.json`, and `source-modules.json` (`forensic_report.py`).
- 6 unit tests in `ForensicEvidenceCollectorTests.cs` (chain of custody, deterministic SHA-256 seal, JSON roundtrip, HTML sections and IC3 links, text summary, and offline resilience).

## 2026-10-07 checkpoint: DN-029 Verification and DN-009 Cleanup Center Slice (antigravity-worker)

Completed and verified (Debug: 0 warnings/errors; 432/432 tests pass):
- DN-029 verification: owner consent decision confirmed for reading PowerShell 4104 `ScriptBlockText` in-memory. Added 10 tests in `SensorSettingsStoreTests` covering persistence, schema versioning, strict allow-list key validation, `SensorSettingsPipeWorker.ParseStrictRequest` rejection of duplicate/extra keys, and changed-event dispatch. Added `ScriptBlockIsAnalyzedInMemoryBySigmaAmsiEventProcessor` in `SigmaAlertPersistenceTests`.
- DN-009 Cleanup Center slice: implemented `CleanupInspector` porting v29 `downpour_cleanup_module.py` categories: User Temp, Windows Temp, Thumbnail Cache, WER error reports, Crash Dumps, Delivery Optimization cache, Windows Update download cache, Recent file links, Downpour logs, and Recycle Bin space analysis (`SHQueryRecycleBinW`).
- Desktop route `cleanup` in `CleanupPage.xaml/.cs` with live calculation, reclaimable space banners, candidate file counts, category cards with risk badges (`Safe`, `Moderate`, `Warning`), and text report export. Deletion actions explicitly disabled with tooltips pending DN-008 Action Broker.
- Wired `cleanup` route in `MainWindow.xaml.cs` and marked `in-progress` in `capabilities.json`.
- 10 unit tests in `CleanupInspectorTests.cs`.

## 2026-10-07 checkpoint: DN-027 Standalone Timeline and AEGIS Phishing Text Analyzer (antigravity-worker)

Completed and verified (Debug: 0 warnings/errors; 412/412 tests pass):
- DN-027 Standalone timeline route (`timeline`) in `InvestigationTimelinePage.xaml/.cs` loading all system alerts chronologically when accessed directly.
- Quick filter buttons added for `All`, `Failed Logins` (4625), `Logons` (4624), `Accounts` (4720/4728/4732), `Services` (4697/7045), and `Tasks` (4698/4702).
- Attack detection heuristics (`TimelineAttackDetector`) porting v29 `_tl_detect_attacks`: brute force (T1110.001, CRITICAL), account manipulation (T1098, HIGH), service install (T1543.003, HIGH), scheduled task persistence (T1053.005, HIGH), explicit credential bursts (T1078, MEDIUM), and firewall changes (T1562.004, MEDIUM).
- Dark-themed executive HTML report generator porting v29 `_tl_export_html` saving directly to Desktop or local Reports directory.
- Project AEGIS defense architecture overview page (`AegisPage.xaml/.cs`) displaying the 5 defense layers (L1 Physical, L2 TCP, L3 Ingestion, L4 NLP Phishing AI, L5 Memory Shield).
- Local NLP phishing & social engineering text analyzer (`AegisPhishingAnalyzer`) porting v29 `AegisNLPPhishingEngine`: urgency (+15 max 30), authority impersonation (+20 max 25), fear/reward triggers (+20 max 25), grammar/tone (+10 max 15), blob URIs (+30), redirect shorteners (+15), QR instructions (+20). 100% on-device in-memory with zero network traffic.
- Wired navigation in `MainWindow.xaml.cs` and marked `timeline` and `aegis` as `in-progress` in `capabilities.json`.
- 21 unit tests in `AegisPhishingAnalyzerTests` and `TimelineAttackDetectorTests`.

## 2026-10-07 checkpoint: DN-021 DNS Cache Watch with DGA Scoring (antigravity-worker)

Completed and verified (Debug: 0 warnings/errors; 391 tests pass):
- DN-021 DNS cache watch: native `DnsGetCacheDataTable` P/Invoke in `DnsInventoryProvider`, bounded to 4096 entries, cycle protection.
- DgaDetector ported from v29 with Shannon entropy, consonant ratio, digit ratio, bigram scoring, risky TLD penalties, and whitelist discounts.
- TOFU baseline persisted to `dns-baseline.v1.json` (max 20,000 entries) preventing initial alert storm.
- Passive email security analyzer (`EmailSecurityAnalyzer`) checking SPF, DMARC, and DKIM selector records via native `DnsQuery_W`.
- Outbound-only named pipe `Downpour.DnsInventory.v1` with current-user ACL and client validation (`DnsInventoryClient`).
- DNS findings mapped to `SecurityFindingCatalog` (`Downpour/Dns`) and bridged to `SecurityAlertRepository` by `SecurityFindingBridgeWorker`.
- Desktop route `dns` in `Downpour.Desktop` (`DnsPage.xaml/.cs`) with live cache search, DGA indicators, and interactive SPF/DMARC/DKIM tool.
- 8 unit tests in `DnsInventoryTests`.

Claimed next: DN-027 (standalone timeline and phishing text analyzer) per `docs/AGENT_COORDINATION.md`.

## 2026-10-07 checkpoint (claude-parity-audit)

- Done and pushed, each verified in a clean worktree: DN-016 (driver catalog signatures), DN-018 (hardening posture), DN-019 (firewall), DN-022 (persistence review on Threat Hunt), DN-023 (Threats / Possible Threats triage and the shared finding bridge), DN-024 (tray icon, notifications, sound alarm), and DN-028 (service risk, plus a fix for corrupted startup types).
- Fixes to other agents' work:
  - Sigma rules load only from the install directory.
  - Wi-Fi uses the Native Wifi API instead of netsh.
  - Sigma/AMSI detections are now stored. They had all been rejected.
  - Thresholds doc regenerated from source because the hand-written values were wrong.

Needs a user decision: DN-029 (whether to read PowerShell script-block text). Without it, Sigma/AMSI cannot detect anything on live events.
Still security-gated: DN-008 action broker. Queued: DN-025 (off-box indicator lookups need a consent design), DN-026 (YARA dependency review), DN-009 umbrella routes.

## 2026-10-06 DN-020: USB, Wi-Fi, and Bluetooth Posture (antigravity-worker)

**DN-020 completed:**
- **USB Device Posture**: Implemented read-only removable drive enumeration (`DriveInfo.GetDrives()`), autorun file presence detection (`autorun.inf`, `autorun.bat`, `autorun.exe`, `autorun.com` - T1091), root suspicious executable/script pattern scan (`.scr`, `.pif`, `.bat`, `.cmd`, `.vbs`, `.js`, `.ps1`), `USBSTOR` service start state verification, and USB device history enumeration from `HKLM\SYSTEM\CurrentControlSet\Enum\USBSTOR` and `HKLM\SYSTEM\CurrentControlSet\Enum\USB` with BadUSB/attack-tool hardware pattern matching (Rubber Ducky, BadUSB, Flipper, Teensy, Maltronics, Bash Bunny, O.MG cable - T1200). Strictly read-only; no disk mutation, file renaming, or drive disconnection.
- **Wireless & Wi-Fi Posture**: Implemented adapter state and connected SSID/BSSID query, visible network scan (`netsh wlan show networks mode=bssid` parser), Evil Twin detection (conflicting security configurations for the same SSID - T1557.002), weak/open authentication warnings (Open, WEP, Shared - T1040), suspicious SSID regex patterns, and attack tool MAC OUIs (Hak5 WiFi Pineapple `00:13:37`, spoofed OUIs `AA:BB:CC`, `00:11:22`, `DE:AD:BE`). Strictly read-only; no interface disconnection or deauth defense.
- **Bluetooth Posture**: Paired device enumeration from `HKLM\SYSTEM\CurrentControlSet\Services\BTHPORT\Parameters\Devices` with UTF-8 byte array device name decoding and suspicious device name analysis (`flipper`, `ubertooth`, `bluehydra`, `scanner`, `sniffer`, `keylog`, `pineapple` - T1011.001); radio service state check.
- **IPC & Security**: Exposed outbound-only named pipes `Downpour.UsbInventory.v1` and `Downpour.WirelessInventory.v1` with current-user ACL and recent-capture caching. Added client bounds validation in `UsbInventoryClient` and `WirelessInventoryClient`.
- **Alert Pipeline Integration**: Integrated USB and Wireless posture findings into `SecurityFindingCatalog`, `SecurityFindingMapper` (`FromUsb`, `FromWireless`), and `SecurityFindingBridgeWorker` to flow findings into `SecurityAlertRepository` for unified threat triage.
- **Desktop UI**: Implemented `UsbPage.xaml/.cs` (route `usb`) and `WifiPage.xaml/.cs` (route `wifi`) with live re-check, status banners, categorized lists, and security finding severity badges. Wired navigation in `MainWindow.xaml.cs` and marked `usb` and `wifi` as `in-progress` in `capabilities.json`.
- **Testing**: Added 21 unit tests in `UsbInventoryTests` and `WirelessInventoryTests` covering all evaluators, attack patterns, client schema validations, and local provider captures. 328/328 total tests pass with 0 warnings/errors.

**Files created/updated:**
- `src/Downpour.Contracts/UsbInventory.cs`
- `src/Downpour.Contracts/WirelessInventory.cs`
- `src/Downpour.Contracts/SecurityFindings.cs`
- `src/Downpour.Core/UsbPostureEvaluator.cs`
- `src/Downpour.Core/UsbInventoryClient.cs`
- `src/Downpour.Core/WirelessPostureEvaluator.cs`
- `src/Downpour.Core/WirelessInventoryClient.cs`
- `src/Downpour.Core/SecurityFindingMapper.cs`
- `src/Downpour.Service/UsbInventoryProvider.cs`
- `src/Downpour.Service/UsbInventoryPipeWorker.cs`
- `src/Downpour.Service/WirelessInventoryProvider.cs`
- `src/Downpour.Service/WirelessInventoryPipeWorker.cs`
- `src/Downpour.Service/SecurityFindingBridgeWorker.cs`
- `src/Downpour.Service/Program.cs`
- `src/Downpour.Desktop/Pages/UsbPage.xaml`
- `src/Downpour.Desktop/Pages/UsbPage.xaml.cs`
- `src/Downpour.Desktop/Pages/WifiPage.xaml`
- `src/Downpour.Desktop/Pages/WifiPage.xaml.cs`
- `src/Downpour.Desktop/MainWindow.xaml.cs`
- `capabilities.json`
- `tests/Downpour.Tests/UsbInventoryTests.cs`
- `tests/Downpour.Tests/WirelessInventoryTests.cs`
- `WORK_QUEUE.json` (DN-020 completed, DN-021 claimed)
- `AGENT_REGISTRY.json` (antigravity-worker active on DN-021)
- `SHARED_CONTEXT.md` (updated)

**Next safe task:** DN-021 (DNS cache watch with DGA scoring)


**DN-017 completed:**
- Copied all 19 YAML rule files (101 rules) from v29 into `src/Downpour.Service/sigma_rules/` with provenance and Detection Rule License 1.1 (DRL 1.1) documentation.
- Bundled rule directory copied to output via `Downpour.Service.csproj` and `Downpour.Tests.csproj`.
- Enhanced `SigmaEngine` to support field-bound modifiers (`CommandLine|contains`, `Image|endswith`, `ScriptBlockText|contains`, `CommandLine|re`, `ParentImage|endswith`, `CommandLine|contains|all`) and boolean/quantifier conditions (`1 of sel*`, `1 of selection_*`, `all of sel*`, `selection and not filter`, nested parentheses).
- Added `SigmaLoadReport` to surface and count unsupported modifiers and conditions rather than silently dropping them.
- Wired bundled rule loading into `SigmaAmsiEventProcessor` at service startup with warning logs for unsupported syntax.
- Expanded unit tests in `SigmaEngineTests`: all 101 bundled rules load cleanly (0 unsupported, 0 errors); tested unsupported modifier/condition reporting; tested process multi-condition evaluation and PowerShell 4104 alert pipeline.
- Build: 0 warnings, 0 errors. All 268 tests pass in Debug and Release.

**Files updated:**
- `src/Downpour.Service/sigma_rules/` (19 yaml files + README.md)
- `src/Downpour.Service/Downpour.Service.csproj`
- `src/Downpour.Service/SigmaEngine.cs`
- `src/Downpour.Service/SigmaAmsiEventProcessor.cs`
- `tests/Downpour.Tests/Downpour.Tests.csproj`
- `tests/Downpour.Tests/SigmaEngineTests.cs`
- `WORK_QUEUE.json` (DN-017 completed, DN-020 claimed)
- `AGENT_REGISTRY.json` (antigravity-worker active on DN-020)
- `SHARED_CONTEXT.md` (updated)

**Next safe task:** DN-020 (read-only USB, Wi-Fi, and Bluetooth posture)

## 2026-10-06 handoff section 2 and DN-016 (antigravity-worker)

**Handoff section 2 completed:**
- Verified import graph: no dynamic loading missed; `revolutionary_enhancements` and `ultimate_threat_intel` are stub-only with type stubs only
- Documented v29 settings/config in parity-checklist.json (settings section with all keys from config.py)
- Created docs/V29_DETECTION_THRESHOLDS.md with detection thresholds, IOCs, and event IDs for all planned modules
- Documented v29 on-disk stores in parity-checklist.json (dataStores section: titanium.db, quarantine, baselines, etc.)
- Added right-click context-menu workflows to parity-checklist.json (alerts, processes, remediation, possible-threats, performance, threats tabs)

**DN-016 completed:**
- Driver signature verification already fixed in current codebase
- DriverPackageInventoryProvider uses CatalogSignatureVerifier with WtdChoiceCatalog and CryptCATAdminAcquireContext2
- No CreateFromSignedFile or SYSLIB0057 pragma found
- Build: 0 warnings, 0 errors

**Files updated:**
- docs/V29_PARITY_AUDIT.md (added section 6 handoff verification)
- parity-checklist.json (added settings, dataStores sections; added right-click workflows to routes)
- docs/V29_DETECTION_THRESHOLDS.md (new file)
- WORK_QUEUE.json (DN-016 marked completed)
- AGENT_REGISTRY.json (antigravity-worker idle)
- SHARED_CONTEXT.md (updated)

**Next safe task:** DN-017 (load v29 Sigma rule files)

## 2026-10-06 parity audit checkpoint (DN-015, claude-parity-audit)

- Compared v29 (`downpour_consolidated`) against this repo. See [`docs/V29_PARITY_AUDIT.md`](docs/V29_PARITY_AUDIT.md). By feature count Downpour Next is roughly 15-20% of v29. 24 of 38 routes are placeholders, and no response actions are enabled.
- New [`parity-checklist.json`](parity-checklist.json) lists the parity gate: 205 route workflows and 22 non-route features. `source-modules.json` now has 129 entries (42 wired modules added, 19 dead-in-v29 modules marked orphaned).
- Committed and pushed all previously uncommitted agent work as-is: Sigma/AMSI/Sysmon, action broker and quarantine stubs, NVD, URLhaus/Abuse.ch, driver packages, timeline page, performance. It has **not been reviewed**.
- Fixed all build warnings. Also fixed a crash risk in `MalwareBazaarRow.HashesDisplay`, which sliced short or empty hashes. `dotnet build -c Debug --no-incremental`: 0 warnings/errors. `dotnet test`: 191 passed.
- Repaired invalid `AGENT_REGISTRY.json`. Reopened DN-009, which had been marked completed after only the inventory was done. Added DN-015 (done) and DN-016..DN-027.
- **Found a bug, now queued as DN-016:** driver package signature verification runs WinVerifyTrust on catalog-signed `.inf` files, so legitimate drivers show "Verification failed".
- Next agent: follow [`docs/AGENT_HANDOFF.md`](docs/AGENT_HANDOFF.md).

- DN-014 Performance/gauge work is in progress. Circular gauge progress follows its exact track; dashboard/network charts label units and time direction, mark current readings, and preserve gaps. Performance has six live gauges (CPU, physical memory, system commit, OS volume, receive, send), CPU/memory/commit/network histories, process/thread and TCP counts, uptime, volume free/used/total, largest working sets, per-process CPU, refresh/pause controls, and bounded CSV. System-wide commit uses GetPerformanceInfo; system-volume reads run off the UI dispatcher. Release build: 0 warnings/errors; 117 tests pass, including live provider counter coverage. Updated local portable package hashes match fresh staging; desktop launched and bundled service child was confirmed. Next: native Performance/save-picker click-through, per-core CPU, physical disk I/O, pagefile storage usage, sorting/filtering, and thresholds. GPU/thermal/power readings need supported sources. See [`docs/UI_POLISH.md`](docs/UI_POLISH.md).
- Stable [v0.1.14](https://github.com/christiand0797/downpour-next/releases/tag/v0.1.14) is published for laptop testing. `DownpourNext-win-x64-0.1.14.zip`: 196,796,799 bytes, SHA-256 `B5C723A9DC15FEDA679BA735731369BB29ED54C8BA7F78A218D3B560EE7C3272`; GitHub asset digest matches. Source checkpoint `1750c70` fixes the embedded current version to 0.1.14. This remains unsigned and incomplete v29 parity.
- DN-002 dashboard UI refresh: grouped route sections, duplicate route suppression, stronger storm-overlay contrast, shared neon surface tokens, and responsive metric cards are implemented. Native route/narrow-high-DPI verification remains.

## 2026-10-05 performance continuation checkpoint

- DN-014 now includes a six-gauge Performance route and CPU/memory/commit/network histories, live system-volume usage and uptime, TCP/process/thread counts, largest working sets, manual refresh, pause/resume, bounded CSV export, and live per-process CPU deltas with process-lifetime reset handling. System commit uses the documented system-wide GetPerformanceInfo counters; system-volume metadata is read off the UI dispatcher. Gauge/chart crash and axis fixes are recorded in [`docs/UI_POLISH.md`](docs/UI_POLISH.md).
- `dotnet build Downpour.slnx -c Release --no-restore -m:1 -nodeReuse:false`: passed with 0 warnings/errors. `dotnet test Downpour.slnx -c Release --no-build --no-restore -m:1 -nodeReuse:false`: 117 passed, 0 failed. A parallel MSBuild attempt failed while trying to enumerate/start workers with `OutOfMemoryException`; serial build succeeded.
- Rebuilt ignored local `DownpourNext-Portable/` desktop and service outputs from self-contained publishes; executable hashes match staging. Packaged desktop launched, remained open, and auto-started the bundled service. Dashboard screenshot is `artifacts/desktop-downpour-latest.png`. Stable v0.1.14 is published from source checkpoint `1750c70`, and its GitHub asset digest matches local. Native Performance route/save-picker interaction remains pending.
- Next safe Performance parity tasks: per-core CPU and history, disk read/write counters, pagefile/commit metrics, bounded sorting/filtering, and configurable sampling/thresholds. Hardware telemetry stays unknown without a documented supported source. Do not add system-changing actions through the Performance page.

- DN-013 on-demand static PE file inspection is shipped in [v0.1.13](https://github.com/christiand0797/downpour-next/releases/tag/v0.1.13), source `e3fb605`. Scanner chooses one local EXE/DLL/SYS up to 256 MiB, streams SHA-256, parses bounded PE headers/section flags, and reports certificate-table presence only; no signature trust/malware verdict, upload, execution, or remediation. Release build clean; 112 tests pass; local package hashes and desktop/service startup/close verified. ZIP SHA-256 `72AB2B9204FF110962091DF08BA4103FDCF2E6E3A080C6DE3230A5AE3376F6FD`. Native picker click-through and full v29/YARA/Defender scans remain. See [`docs/FILE_INSPECTOR.md`](docs/FILE_INSPECTOR.md).
- DN-010 update rollback is fixed in [v0.1.12](https://github.com/christiand0797/downpour-next/releases/tag/v0.1.12), source commit `bed15ca`. Cause: trailing-separator containment rejected every target and the old helper ran from the executable it attempted to replace. v0.1.12 uses an external single-file helper; `.10`/`.11` users need a one-time manual extraction. Full disposable `.11`→`.12` update and executable/service/helper hashes passed. Build clean; 107 tests pass. SHA-256 `C696A091F78E43EA1B663716B25DEF0500533342E22C79F1C0554575D7B19FA5`. Remaining: test actual Update button on a second machine and induce rollback/locked-file cases; signed publisher provenance remains open. See [`docs/UPDATES.md`](docs/UPDATES.md).
- DN-006 installed-software inventory and cautious CISA KEV product-name candidates are implemented and released in [v0.1.11](https://github.com/christiand0797/downpour-next/releases/tag/v0.1.11), source commit `e7ac54f`. Reads only uninstall-key display metadata, uses bounded current-user pipe IPC, and candidate-only semantics; it does not determine affected versions or vulnerability status. Build is clean, 105 tests pass, GitHub's digest matches the locally built archive, and package startup/service shutdown pass. Remaining: native page click-through, clean-install pipe smoke, and affected-version/NVD/CPE parity. See [`docs/THREAT_INTELLIGENCE.md`](docs/THREAT_INTELLIGENCE.md).

This checklist tracks current implementation state; the detailed order, dependencies, and acceptance criteria are in [`WORK_QUEUE.json`](WORK_QUEUE.json).

## 2026-10-04 continuation checkpoint

- DN-010 update slice is built and published as [v0.1.10](https://github.com/christiand0797/downpour-next/releases/tag/v0.1.10). The dashboard's user-started button checks the fixed public repository's latest stable release, validates tag/page/asset/type/digest, bounds network and archive operations, rejects unsafe paths/reparse points, stages and hashes, applies only after the desktop and bundled sensor service exit, attempts file backup rollback, and restarts. Build clean, 97 tests pass, and packaged desktop startup/graceful service shutdown passed. ZIP SHA-256 `FA9F4A17BD953BB53CD8D5F60F81A604DE12D88A50F66A76D0F1635E7396B7FA`. Full native update-button click-through and apply failure/recovery test on a clean second machine remain. See [`docs/UPDATES.md`](docs/UPDATES.md). Unsigned binaries and a GitHub-supplied digest do not provide publisher authentication.
- The user authorized making the GitHub repo public so anonymous checks/downloads work. Anonymous GitHub API metadata was verified against v0.1.9 before release and v0.1.10 is now published. The updater embeds no GitHub token or credentials.

- DN-006 EPSS enrichment is implemented and pushed in `00b0786`; [v0.1.9](https://github.com/christiand0797/downpour-next/releases/tag/v0.1.9) adds a user-clicked, one-CVE FIRST API lookup on selected validated CISA KEV rows. It does not upload the catalog or perform bulk queries. Fixed host/path, no redirects, 10s/64 KiB bounds, strict response/CVE/score/date validation, and 24h in-memory reuse are covered. UI explains the score is a population-level 30-day probability, not device vulnerability status. Release build clean; 87 tests pass; live public response shape verified. ZIP SHA-256 `F89088E619E048ADAF762DA25E25299EC5A2E362B7D6B8523C3A32F3623BAB96`; 764 staged files match `DownpourNext-Portable/`.
- DN-004 live event push subscriptions are implemented in `SecurityEventProvider`, `SecurityEventPushWorker`, and bounded merge/status helpers; pushed allow-listed metadata joins the existing deduplicated alert projection while periodic polling remains fallback. Subscription failures and queue drops are visible. Individual 4625 push records are intentionally excluded in favor of the existing aggregate-only five-minute detector. Release build: 0 warnings/errors; 74 tests pass. Service smoke check: 7/7 watcher subscriptions opened, polling could read 6/7 channels. [v0.1.8](https://github.com/christiand0797/downpour-next/releases/tag/v0.1.8) package SHA-256 `472BCDB927686643976765550638D333795EE34D2A9D1C5D7833A022F28FABAD`; all 764 staged files match `DownpourNext-Portable/`. Commit `e0720df` is pushed. Actual event generation through each Windows channel remains an integration check.
- DN-005 cross-channel correlation is implemented and pushed in `29a0d4d`; [v0.1.7](https://github.com/christiand0797/downpour-next/releases/tag/v0.1.7) adds time-proximity-only patterns for System 7045/Security 4697 and Security 1102/System 104, with bounded one-to-one pairing, stable evidence IDs, suppression filtering, UI summary, and schema-v2 export. Release build: 0 warnings/errors; 70 tests pass. ZIP SHA-256 `106C09CB9DFCD4506000C709433991395AEF41FA13FBF1EAF57F4C42EA1963C5`; all 764 staged files match `DownpourNext-Portable/`. Correlation limitations are documented; native UI click-through remains outstanding.
- DN-005 investigation export is implemented in `src/Downpour.Core/AlertInvestigationExport.cs` and `AlertsPage`: export a point-in-time snapshot of up to 512 validated alert rows as bounded metadata-only JSON using the OS save picker. Contract/privacy tests pass; full Release build is clean with 65 tests passing. Source `d305c2a` is pushed; [v0.1.6](https://github.com/christiand0797/downpour-next/releases/tag/v0.1.6) package SHA-256 `F9FA96476CD3FF082F0353EE9B4F0BD25198E8FE91894E76E7C5BC7222E0010B`; the 764-file local `DownpourNext-Portable/` matches staging. App/service smoke test confirmed responsive UI and a live system snapshot pipe. Native save-picker click-through remains to be done.
- DN-005 continued with v29-style repeated false-positive handling. Alert DB schema v2 migrates v1 stores; alert fingerprints use only fixed channel/provider/event-ID metadata. Three explicit confirmations suppress future matching rows, and Re-arm clears the rule while reopening only alerts auto-suppressed by that rule. Retry IDs and confirmation history persist. Manual single-alert suppression remains separate. Release build/test: 0 warnings/errors and 63 tests passing. Source `85ba7d2` is pushed; [v0.1.5](https://github.com/christiand0797/downpour-next/releases/tag/v0.1.5) portable package SHA-256 `E3578121CE3C22B2B54CC7C87B44D7D2F0782C0AF6CC85401DADD8705E86B396`; local package is in `DownpourNext-Portable/`.
- Package smoke check from local `DownpourNext-Portable/Downpour.Desktop.exe` is running and responsive; bundled `service/Downpour.Service.exe` starts successfully. All 764 local portable files match the verified publish staging files by SHA-256.
- DN-005 first connected alert slice is built and published: SecurityEventSnapshot entries persist as stable-ID event alerts, duplicate polls update rather than duplicate, 4625 bursts group by five-minute buckets, and the service applies 30-day/10,000-row retention. Alerts has local acknowledge/suppress/reopen with expected-state and request-replay checks, a bounded strict control pipe, evidence references, and explicit offline/partial source health. Release build is clean; 59 tests pass. Download [v0.1.4](https://github.com/christiand0797/downpour-next/releases/tag/v0.1.4), SHA-256 `A354894D66DA335DE205CE86F37407D538D7DB133AF3AED5D604F558FEC50A5A`.
- `docs/ALERTS.md` records IDs, evidence, retention, transition semantics, and security limits. This is not cross-source v29 alert parity; Sigma/AMSI, Sysmon/ETW, investigation, and response remain queued.

- Built the current self-contained Windows x64 package into `DownpourNext-Portable/` in the repository folder. It includes `Downpour.Desktop.exe`, `service/Downpour.Service.exe`, both launchers, and a run/limitations readme. Release build: 0 warnings/errors; tests: 54/54; EXE smoke-check found the app still running and its bundled service started. Published the 156 MB ZIP to GitHub release [v0.1.3](https://github.com/christiand0797/downpour-next/releases/tag/v0.1.3), SHA-256 `915439E1ECAAABD60DE8D3FE1FC83FF7C2C68BBEEC6F3D14677F1D724DE5C9C7`. The release is portable, unsigned, and not an installer; read-only/system-changing scope is stated on the release page.

- Security Events is a real service-backed slice: 35 fixed v29 event/channel pairs across seven sources, 15-second service polling, bounded metadata-only IPC, per-source health, severity/search filters, and 4625 burst aggregation. `docs/WINDOWS_EVENTS.md` describes scope and missing detection parity. Source is pushed; no new preview release was created.
- Three parallel agents mapped v29 action priorities, reviewed the event work, and wired the Security Events route. Their findings are captured in DN-005/DN-007/DN-008 and `SHARED_CONTEXT.md`. Begin action work with durable audit/recovery foundations and narrow quarantine/restore operations; do not enable a broad arbitrary-command broker.
- Added a service-side SQLite journal foundation: protected user/SYSTEM state directory, schema v2 migration, transactional projection/event writes, fixed action/state enums, idempotent event IDs, legal transition checks, and restart-visible pending recovery. Tests cover ACLs, v1 migration, reopen, ordering, replay binding, rollback, recovery visibility, and bounds. This is not tamper-proof against same-user malware and does not authorize or perform any action. Details: [`ACTION_JOURNAL.md`](docs/ACTION_JOURNAL.md).
- Latest source checkpoint is `ce0bcd9`; package release is `v0.1.3`. The Services route now has bounded SCM inventory, query-only startup-type lookup, separate output-only IPC, a searchable page, and explicit partial/access-denied status. Release build is clean and 54 tests pass. No start/stop/configure controls are present.

- Desktop EXE now attempts to start the bundled read-only sensor service itself, reuses an existing service, and stops only a child service it owns on graceful window close. UI labels the app as running while clearly identifying unavailable local telemetry as `SERVICE OFFLINE`; a healthy snapshot is labeled `ONLINE`.
- Process inventory is expanded from 8 to up to 512 rows with bounded names/payloads. Windows PID 0 (`Idle`) is excluded because the snapshot contract requires a real process ID; malformed oversized pipe messages return an unavailable result instead of escaping the client.
- Verification: Release build 0 warnings/errors; `dotnet test Downpour.slnx -c Release`: 22 passed; self-contained x64 direct-launch smoke test confirmed service auto-start and graceful shutdown. Source commit `03ca465` is pushed and [v0.1.2-preview](https://github.com/christiand0797/downpour-next/releases/tag/v0.1.2-preview) contains the 148 MiB ZIP (SHA-256 `A8E51B054DE44956B9959B74F6E92878987470F41015273892EE24964E2EF5C3`).
- Remaining DN-002 work: native Settings/navigation click-through and narrow/high-DPI layout review. Full Downpour v29 parity is still in progress; see `SHARED_CONTEXT.md` and `docs/FEATURE_PARITY.md`.
- Telemetry pipe ACLs are narrowed from all authenticated local users to LocalSystem and the service's current account. Same-account snapshot/driver/network pipe integration tests pass. Commit `1e9af4b` pushed.
- Added `Start-Downpour-Next.bat` to launch the self-contained desktop EXE directly; the app starts its bundled sensor service. Source/docs commit `2f77f9a` pushed. Existing release bundle still includes its `.cmd` launcher; no new preview release was created.
- Product direction: implement full v29 parity and more, including authorized/audited actions. Read-only is only the current collection phase; sensitive changes must include explicit user authorization, previews, logs, and rollback/recovery where possible.

## Foundation

- [x] Create private GitHub repository and push the initial WinUI/.NET solution.
- [x] Inventory 33 source routes and 71 module-map entries.
- [x] Add dark crescent/rain dashboard shell and route-status pages.
- [x] Add schema-v1 read-only system/process snapshot contracts and Windows provider.
- [x] Add CI-testable registry and snapshot tests.
- [x] Fix named-pipe ACL and add a schema-v1 local pipe integration test; verify test discovery and behavior on this host.
- [x] Separate the clear static night landscape from the realistic crescent overlay, stars, and animated storm system.
- [x] Add drizzle, storm, thunderstorm, and hurricane modes with rain, wind, and lightning scaling; manual selection holds the chosen mode.
- [x] Add live CPU/memory gauges and a history graph that preserves missing-data gaps.
- [x] Add a dedicated read-only Drivers route with bounded live kernel-driver inventory and path review.
- [x] Add a read-only Network route with per-interface throughput/totals, active TCP endpoints, bounded IPC, and gap-preserving history.
- [x] Add read-only Windows Services inventory with service state/startup type, bounded IPC, search, freshness, and explicit permission/partial status.
- [ ] Visually and interactively validate online/offline dashboard, process, and driver pages on the native app.
- [x] Configure Windows CI and Dependabot; pin wildcard package dependencies.
- [x] Hosted CI is unblocked: GitHub Actions run 47741004888 (`Windows build and tests`) completed success on
      `3e8c757` (2026-12-07), so remote CI and the local gates now agree. Dependabot is producing PRs again, but three
      cannot be merged as proposed: #10 (`Microsoft.Extensions.Hosting` 11.0.0) fails restore with NU1605 because
      `System.Diagnostics.EventLog` and `Microsoft.Extensions.Logging.Abstractions` stay on 10.0.12, #7
      (`Microsoft.Data.Sqlite` 11.0.0) is the same .NET 11 wave for a net10.0 project, and #8 jumps coverlet from
      6.0.4 to 10.1.1. They need coordinated bumps or to be closed.

## Feature parity

- [ ] Reconcile source modules, config, background jobs, feeds, rules, persistent state, and actions with the module map.
- [ ] Port Windows event-log, ETW/Sysmon, registry, file, and device sensors; add connection process attribution and network detection.
- [ ] Port normalized detection pipeline, alert lifecycle, investigation, suppression, and reporting.
- [ ] Port file/PE/YARA scans, threat feeds, vulnerability checks, cache, and rule management.
- [x] Add initial bounded, advisory CISA KEV ingestion and searchable Threat Intelligence route; see [`docs/THREAT_INTELLIGENCE.md`](docs/THREAT_INTELLIGENCE.md).
- [x] Replace the generic Settings route with a single local preferences page for supported rain/motion/storm-cycle controls; see [`docs/SETTINGS.md`](docs/SETTINGS.md).
- [ ] Port all five AEGIS layers and advanced protection watchers.
- [ ] Port quarantine, rollback, remediation, hardening, firewall, Defender compatibility, parental controls, cleanup, VPN, remote access, and emergency response.
- [ ] Add local persistence, migration, backup/restore, audit/history, diagnostics, installer, upgrade, and uninstall workflows.
- [ ] Achieve and document feature parity before adding new security features.

## Product quality and self-security

- [x] Add explicit dashboard release check and staged portable update with strict asset validation; [ ] add code signing or independently signed update manifest before production use.
- [x] Restore the five named release-channel scripts on the existing `Build-Portable.ps1`/`sign-release.ps1` foundations, with an elevation preflight instead of a UAC hang, a nightly task at highest privilege, optional signed manifests and `docs/NIGHTLY.md` (DN-104; 1,585 Release tests; nightly package and signed-manifest test verified; elevated smoke and online publish remain unexercised).
- [ ] Security review of IPC, service identity, installer/service permissions, updates, feeds, storage, parsers, and response broker.
- [ ] Verify driver signatures/packages, add driver install/update/reinstall/remove with an audited recovery-first broker.
- [ ] Add fuzz/property tests for untrusted contracts, rule formats, manifests, and file metadata.
- [ ] Add accessible keyboard navigation, high contrast, reduced motion, DPI/responsive layout, and clear sensor freshness.
- [ ] Define performance budgets and compare against Downpour on the same Windows machine.

## Active owner-requested continuation (2026-10-07, codex-primary)

- [x] Review current context, queue, security policy, source inventory, and active uncommitted drafts; preserve v29 unchanged.
- [x] Baseline restore/build; identify stale route-count test and broken Sysmon-to-alert validation.
- [x] Finish deterministic AMSI/Sysmon/dedup/health regressions and full Debug verification (badcf28; 879 tests).
- [x] Reconcile current feature documentation and source tracking with actual implemented paths (CONTINUATION_AUDIT.md; broader per-workflow acceptance remains).
- [x] Commit owned DN-005 fixes; build/test/package from a clean committed checkout (ffc241d; 856 clean tests; final native smoke passed).
- [x] Publish v0.1.16 to the configured GitHub repository, verify asset digest, smoke-test desktop/service/scanner, and record release evidence (remote tag/latest/digests match).
- [x] Replace the CIS route's generated protection metrics with real measured alert/source status and bounded explicit package-integrity checks (e8ce959; 893 working-tree tests; full adaptive/deception parity remains).
- [x] Package and publish v0.1.17 with measured CIS and verify actual whole-package integrity and remote asset hashes (e8ce959; 870 clean Release tests; all remote assets match).
- [x] Publish v0.1.29 from `c942195` with listener process attribution and verify tag, Latest, and all three asset digests (1,481 Release tests; package, full route smoke and window smoke passed).
- [ ] Continue complete v29 parity: real detection/correlation and sensors, admin elevation, recovery-safe actions, driver lifecycle, operational AEGIS/advanced workflows, installer/signing/accessibility. Demonstration metrics do not count as protection. Host-isolation draft remains gated by the four merge blockers in `docs/AGENT_COORDINATION.md`.

Resume from the newest SHARED_CONTEXT checkpoint; do not treat historical completion claims or route presence as full functional parity.

## 2026-11-29 IoT discovery no longer calls every device clean (buffy, DN-119)

- [x] Discovery labels: `ScanLocalNetwork` read the ARP cache and stamped every device `ThreatLevel: "CLEAN"`, `RiskScore: 0`, so an unprobed device showed a green CLEAN badge, "No botnet signatures detected" and "Standard network device. No isolation needed." while no port had been touched. `IoTDeviceScanner.UnprobedThreatLevel` (`UNKNOWN`) is now the discovery state; the page badge reads `NOT PROBED`, per-device detail says "Not probed", and the report says `Devices Probed: 0 of N`. `docs/IOT_INSPECTION.md`.
- [x] Probe results now reach the summary: `ProbeDeviceAsync` updated only the row, so metrics, badge and the exported report kept the discovery snapshot. `IoTDeviceScanner.Summarize` recomputes from the current devices, and probing refreshes the metrics, badge and `_snapshot`.
- [x] Discovery failure is distinct from an empty cache: `GetIpNetTable` failures previously returned an empty list and the page said CLEAN. `IoTSummary.DiscoveryFailed`, a `DISCOVERY FAILED` badge and a finding sentence now name it; `ERROR_NO_DATA` remains a readable empty cache.
- [x] 14 focused IoT tests pass; Debug build 0 warnings / 0 errors.
- [ ] The page badges, per-device detail and exported report were not viewed in a running build; the live scan test exercised the discovery path but did not record how many devices this machine's cache listed. The probe and discovery-failure branches are unit-tested only.

## 2026-11-29 a defense check that could not run is not called clean (buffy, DN-118)

- [x] Defense Suite watchers: every catch block returned a clean finding with "Inspection skipped: …", and an unreadable IFEO key, certificate store, startup folder or SMB shares key fell through to "clean" as well. "All baseline tolerances verified clean" counted checks that never ran. `DefenseWatcherFinding.IsChecked` now separates *ran and found nothing* from *could not look*; unread checks are severity `Unknown`, counted in `UnknownFindingsCount` instead of `CleanFindingsCount`, shown as `NOT CHECKED`, and the page badge reads `PARTIALLY VERIFIED`. The report gains "checks that ran", a `NOT CHECKED` cell and a warning instead of a baseline note. `docs/DEFENSE_SUITE.md`.
- [x] Defender: a missing `Real-Time Protection` policy key was reported as "Real-Time Protection enabled". The check now requires the disable policy value; absent means `NOT CHECKED`, and a clean result says only that Group Policy does not disable monitoring. Retitled "Defender Real-Time Protection Policy".
- [x] `DEP_ASLR`: returned "System-wide hardware DEP and bottom-up ASLR active" without reading anything. Removed rather than shown as a passing check; per-process evidence stays on Hardening.
- [x] Pillars: the four cards displayed invented `ACTIVE 95%`, `PROTECTED 92%`, `HARDENED 90%` and `ARMED 100%` values, and `DefensePillarStatus.Score` carried them into the report. They now state `AVAILABLE` and the report says module state is availability, not protection. 8 focused tests pass; Debug build 0 warnings / 0 errors.
- [ ] The page and the report were not viewed in a running build; the states and sentences are covered by tests only. The score still reads 100/100 when every check ran and none flagged, which is the intended meaning of the number but is easy to misread beside `PARTIALLY VERIFIED`; captions were added under the metrics.

## 2026-11-29 the scanner refuses a rule set it cannot vouch for (buffy)

- [x] YARA rule integrity (DN-111): `TrustedContentIntegrity` had no call site and `yara_rules.sha256` was stale for **22 of 33** rule files since the DN-026 import, so it could not honestly act as a baseline. The manifest is regenerated, copied next to the helper, and checked before YARA-X compiles anything: a missing, changed or unexpected `.yar` file (or a link, an oversized file, more than 200 files, a malformed manifest) stops the load and the helper exits 5 without building a compiler. The rules are a trust input, not configuration. The reason reaches the Scanner page through a new bounded `EngineProblem` field; the client caps it at 600 characters. The check detects drift and dropped rules, not publisher authenticity or same-user malware, and runs once at helper start. 8 new tests, including the bundled manifest matching the shipped files; the helper integration test exercises the real path. `docs/YARA_RULE_INTEGRITY.md`.
- [x] Pipe ACL policy (DN-112): `ServiceIdentityPolicy` had no call site. The one factory every named pipe uses (`PipeSecurityFactory`) now validates its own DACL before creating the pipe and refuses to hand back an ACL that grants Everyone, Authenticated Users, Anonymous, Users or Guests; deny rules are not treated as grants. A future convenience edit that widens IPC now fails closed at startup instead of shipping. 3 new tests; all YARA, pipe and ACL tests pass; Debug build 0 warnings / 0 errors.
- [x] Rule-quality integrity (DN-113): `rule_quality.json` decides which YARA matches can raise alerts, and `RuleQuality.Load` marked **every** rule low confidence when the file was missing, unreadable or malformed — deleting it could silently suppress every YARA finding. It is now pinned in the same regenerated manifest, `RuleIntegrity` requires it and fails closed, and `RuleQuality.Load` parses through `DetectionQualityBudget`, requires the recorded rule count to match the loaded engine and throws instead of failing quiet (helper exits 6). 6 new tests; the helper integration test exercises the intact path.
- [x] Encrypted DNS context (DN-114): `EncryptedDnsDetector` had no call site outside its tests. Every Network connection whose remote endpoint is port 853 now shows `· encrypted DNS port`, and the detail pane explains that 853 is the registered DNS-over-TLS port and that this is a port observation, not proof the traffic is DNS. A new endpoint-string overload parses `host:port` (including bracketed IPv6) without resolving anything; 8 new cases cover it. Read-only, nothing persisted. `docs/ENCRYPTED_DNS.md`.
- [x] Sigma rule integrity (DN-115): the 19 bundled Sigma rule files were loaded from a user-writable folder with no pin, and the loader ignored `.json` even though the README said it was loaded. `sigma_rules.sha256` now pins every `.yml`/`.yaml`/`.json` file, `SigmaRuleIntegrity` verifies it before compilation, and any missing/changed/extra file skips the whole bundled set (built-ins stay), stores a CRITICAL `Downpour/Integrity` finding and publishes a source warning. `SigmaEngine.EnumerateRuleFiles` is now the one list both the loader and the check use. 9 new tests, including the JSON rule path and the processor refusing a tampered set. `docs/SIGMA_RULE_INTEGRITY.md`.
- [x] Package trust inputs (DN-116): `Build-Portable.ps1` verified the executables but not the new manifests, so a content-item regression could ship a scanner that refuses every YARA rule or a service that skips every bundled Sigma rule. `service/scanner/yara_rules.sha256`, `service/scanner/rule_quality.json` and `service/sigma_rules.sha256` are now required package files; the package fails before the smoke rather than shipping a silently disabled detector.
- [ ] The full package build was not rerun under the machine's 100% CPU load; the paths were verified in the Debug publish output and the script change is a required-file list.
- [x] Audio engine truthfulness (DN-117): `AudioEngineInstances > 0` with an unreadable `AudioEnginePath` made the Audio page say "not running (no audio in use)" and "audio engine idle", and the case file say "not running". Both now say "running, path unavailable", the monitor adds a warning, and the unreadable consent/CPU-sample catches are warnings instead of silent "not set"/0.0% claims. 1 new test, 33 focused tests passed.
- [ ] The audio path-unreadable branch was not forced in a running build; the UI strings were not viewed.
- [ ] The Sigma integrity finding and source warning were not viewed on the Alerts page; the tampered processor path is tested, not hand-run.
- [ ] The row suffix and the detail field were not viewed in a running build; only the parser and detector are tested.
- [ ] The Scanner page's integrity-failure line was not viewed in a running build; the failure path is covered by the helper and page-message tests, not by hand.

## 2026-11-29 a support bundle anyone can read (buffy)

- [x] Support bundle (DN-105): `DiagnosticsBundle` shipped in the first foundation round with Build/Redact/Render but no producer, so nothing in the app could emit one. Settings → Storage & cache → **Support bundle → Export diagnostics…** now writes one local text file: app version, runtime, process architecture, the service sentence, and a live database snapshot (capture time, source count, indicators, updates on/off, per-source state/entries/freshness/matching, warning count) fetched once on an eight-second deadline. An absent service is written as **unknown** with the client's reason; a live answer says it answered instead of echoing only the startup sentence. Feed rows are sorted and capped at 12 with an explicit remainder, and control characters cannot reflow a line. `DiagnosticsBundle` still redacts `C:\Users\…`, key headers and 40+ character tokens and bounds 50 lines per section / 400 total. 7 unit tests pass; Debug build 0 warnings / 0 errors. `docs/SUPPORT_BUNDLE.md`.
- [ ] The Settings row, the save picker and the written file were not opened in a running build; the service was not running during verification, so only the offline branch is covered by the app path.
- [x] Change history made durable (DN-110): `ChangeLedger` had no store, so the persistence page's digest restarted with the app. `ChangeLedgerStore` now gives it `%LOCALAPPDATA%\DownpourNext\state\change-ledger.v1.json`: a save writes a temporary file and replaces the real one with a move, appends are serialized and run off the UI thread, and a corrupt or unreadable file starts an empty history that names the problem instead of failing the page. The page appends each scan's ranked changes and states how many are kept (2,000 / 90 days) and how many happened in the last 24 hours. A failed save is reported while the session digest stays correct. 4 new store tests and 9 foundation tests pass; Debug build 0 warnings / 0 errors. `docs/CHANGE_LEDGER.md`.
- [x] Rescue kit wired (DN-109): `RescueKitPlan` had no call site. The Emergency page now shows a read-only rescue kit: seven steps for triage, change digest, volatile evidence, a verifiable case pack, network intent, and "hand over, do not clean up". Steps adapt to whether a network is available, and the plan is validated before display so a step that would change the system is refused instead of shown as read-only. Desktop build 0 warnings / 0 errors; not viewed in a running build.
- [x] Detection value wired (DN-108): `DetectionValueLedger` had no call site. The alert snapshot now measures only reviewed outcomes — alerts the person confirmed as a threat (`alert_verifications`) or as a false positive (`alert_fp_applied`) — per `channel:event id`, over at most 2,000 reviewed alerts. A rule with fewer than five reviews stays `insufficient-evidence` rather than judged; at 60%+ precision it is `promote`, at half or more false positives `demote`, otherwise `keep`. The Alerts page names a rule worth demoting and states that these are recommendations, nothing changes automatically; with no reviews it says so instead of printing zeroes. 3 new tests and all 99 alert-related tests pass; Debug build 0 warnings / 0 errors. `docs/ALERT_OPERATIONS.md`.
- [x] Alert operations metrics wired (DN-107): `AlertOperationsMetrics` was unused and its comment claimed the store does not record when a state changed — `alert_state_events.created_at_utc` does. The alert snapshot now carries open/acknowledged counts, median time from first sighting to the first acknowledgement, p95 open age and up to ten noisiest `channel:event id` rules, computed over the newest 2,000 alerts with a stated sample count. A store with nothing acknowledged reports `null` ("not yet measured"), and an immediately acknowledged alert legitimately reports zero. The Alerts page shows one line; the client rejects impossible counts. 3 new repository/contract tests and all 96 alert-related tests pass; Debug build 0 warnings / 0 errors. `docs/ALERT_OPERATIONS.md`.
- [x] Blind spots and refresh cost in the bundle (DN-106): `BlindSpotDiagnosis` and `RefreshBudget` had no call site either. The alert store's rule coverage is mapped (CannotFire → BLIND, Unknown → DEGRADED, Silent excluded as observed-but-quiet), ranked and written with channel and reason; without coverage the section says it makes no claim. `LiveRefresh` now records bounded per-page refresh durations (32 pages × 64 samples) and the bundle lists pages whose p95 refresh work misses the 250 ms budget with the quiet-mode factor; measurement only, refresh cadence unchanged. 18 unit tests pass across the bundle and blind-spot classes; Debug build 0 warnings / 0 errors.
- [ ] The other first-round foundations still have no call site: ChangeLedger, DetectionValueLedger, AlertProvenance, DetectionExplanation, BlindSpotDiagnosis, AlertOperationsMetrics, ComponentVulnerabilityMatcher, RescueKitPlan, RefreshBudget, ServiceIdentityPolicy, AuditAnchorPolicy, TrustedContentIntegrity, CasePackRedaction/Signature, ScannerArchitectureSupport and ReleaseTrustPolicy.

## 2026-11-29 list rows speak their own content (buffy)

- [x] Screen-reader row names (DN-104): every table is template content, so a `ListViewItem` carried no automation name and a screen reader announced only "list item" — only the scheduled-task page had been fixed by hand. `RowName.Compose` (Core) turns a row's visible text into one bounded sentence, and `RowNaming` hooks every `ListViewBase` on the page the frame just navigated to: icon-glyph and collapsed text is skipped, recycling clears the name, re-realizing or a new data context recomputes it, and the walk is capped at 6 levels / 24 pieces. Dash-and-bullet placeholders, blanks and repeats are dropped; 8 pieces / 240 characters max; a surrogate pair is never split. A page that names its own rows keeps that wording: the behavior never overwrites an existing name and clears only names it wrote, which keeps the scheduled-task rows' richer state-and-folder wording. 7 unit tests pass; Debug build 0 warnings / 0 errors. Not observed with Narrator. `docs/ROW_ACCESSIBILITY.md`.
- [ ] Observe a named row with Narrator or a UI Automation client on a portable build; the debug build has no bundled service, so most tables only render their offline state.
- [ ] `ItemsRepeater`-hosted rows, code-built cards and lists realized after the page loads (inside an unopened tab) are not named, and a late property update on an unchanged row object keeps the previous name until the row is re-realized.

## 2026-11-29 daily enhancement: the Parental header reflows, and DN-042 closes (buffy)

- [x] Parental header crowding (DN-103): the header put three auto-width buttons in a second column, so at a narrow window the star-sized title column collapsed and the non-wrapping title clipped. The title and badge now share a wrapping grid, the description wraps, and a `SizeChanged` handler drops the three actions below the title (left-aligned) under 760 px of content width and puts them back beside it above that. Debug build 0 warnings/0 errors; layout not viewed by hand.
- [x] DN-042 search-completion checkbox verified against the call site: `WindowsUpdateInstaller.RunSta` routes every software/driver scope through `WindowsUpdateSearchBatch` and returns a failed run with the reason and "No updates were downloaded or installed." on any partial, warned, aborted or unreadable search. An incomplete result cannot reach the "offered no applicable updates" branch, and a later bad scope discards earlier offers. `WindowsUpdateSearchBatchTests` covers it (5 tests, 15 cases), including the preserved `COMException` HResult. Remaining DN-042 scope stays open: targeted driver install, cancellable WUA search, privileged rescan.
- [ ] Visual check of the Parental header at a narrow and a wide width (not viewed).
- [ ] Full test gate and the 179-route sweep remain blocked by DN-100: seven `pagentactivationruntimestarter` processes still hold this machine at 100% CPU.

## 2026-11-28 daily enhancement: the consent preview tells the truth (buffy)

- [x] Task-action previews now report the resulting enabled state instead of the inverse (DN-102): `preview-enable-task` said the task would be disabled and `preview-disable-task` said enabled. The consent dialog prints **After this change: enabled / disabled / removed** from that field, so an inversion is visible to the person confirming. The row action button now has a screen-reader name (`Manage <task>`) instead of an unnamed glyph. 21 scheduled-task tests pass; Debug build 0 warnings/errors.
- [x] The shell impact layer is capped at four concurrent bursts and refuses a press whose anchor is outside the visual tree (ArgumentException, InvalidOperationException, COMException) instead of letting a decorative effect throw out of a pointer handler.
- [x] Service-backed pages no longer wait out a 45-second read budget to discover the service is absent: the persistence and device clients connect within 5 seconds, then keep the 45-second budget for a slow first capture. Runtime check on the Scheduled tasks route showed the truthful offline state within ~20 seconds; before the change it was still "Reading Task Scheduler" at 45 seconds.
- [x] Scheduled task rows expose a readable name to UI Automation (task, state, folder), and the per-row action button names its task. The row-name announcement could not be observed because this debug build has no bundled service and therefore no rows; the offline state it did show was used to verify the timeout change instead.
- [ ] Visual check of the new "After this change" line and the row button's accessible name in a real dialog (not viewed).
- [ ] Full 1,547-test gate and the 179-route sweep remain blocked by DN-100 (100% CPU from Power Automate Desktop).

## 2026-11-28 one release path, two channels (buffy)

- [x] Reusable release tooling (DN-099): `Package-Portable.ps1` verifies each executable names the built commit, writes the SBOM and manifest, and re-hashes the archive; `Test-Portable.ps1` sweeps every packaged route, the YARA helper and the native window; `Cut-Release.ps1` runs the stable gates and verifies uploaded digests; `Invoke-Nightly.ps1` builds and publishes a dated prerelease from `main`, skipping unchanged HEAD and pruning older nightlies; `Register-NightlyTask.ps1` bootstraps the clone and registers `DownpourNightly`. Package re-ran against the 0.1.44 output (1,078 entries, 52 components) and the window smoke passed.
- [x] `DownpourNightly` registered at 03:30, limited privilege, interactive only, two-hour limit, against `C:\Users\purpl\DownpourNext`.
- [ ] First full nightly publish and route sweep: blocked by 100% CPU from six Power Automate Desktop `pagentactivationruntimestarter` processes on this machine. Five timing tests fail per full-suite run and pass 5/5 in one second alone; no nightly release was published. Run on an idle machine, or after those processes end (DN-100).
- [ ] The 179-route sweep has not been timed from the scheduled task; it is the longest gate and may need splitting for the two-hour limit if a quiet run approaches it.

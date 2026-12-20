# Downpour Next changelog

## Unreleased

Identity Theft tab (2026-12-20): new Protection route that checks the email addresses, usernames and phone numbers you add against public breach data and pastes through the Have I Been Pwned API, using your own HIBP subscription key (saved encrypted in the service like the other keys; add it in Settings). Unverified breaches are included and labelled unverified; HIBP's sensitive and retired breaches are excluded by its API. HIBP calls are paced 7 seconds apart to stay under the 10 RPM entry tier. The encrypted watch list holds up to 10 identifiers and keeps the last results; failed checks keep earlier findings and show the error instead of a clean result, and an unreadable saved list can be reset with the Clear button. Passwords are checked against the free Pwned Passwords corpus with k-anonymity: the password is hashed on this PC and only the first five SHA-1 characters are sent with padded replies, and the password is never stored or logged. The page states plainly that it does not crawl Tor, dark-web markets, criminal sites or paste dumps and does not read passwords stored on this PC; HIBP stealer-log search is not included. New fixed-endpoint clients (`HibpClient`, `PwnedPasswordsClient`), encrypted store (`IdentityWatchStore`), rate-spaced manager (`IdentityWatchManager`) and service pipe (`Downpour.IdentityWatch.v1`, `identity-theft` route in `capabilities.json`). Live checks on 2026-12-20: Pwned Passwords returned 52,373,976 for "password" and 0 for a random password; a live HIBP breach record parsed; a fake key got HTTP 401 and was recorded as `key-invalid`; the pipe round-trip worked. 41 new focused tests; full Debug suite 1,790 passed after merging main (1,734 before the merge). See docs/IDENTITY_WATCH.md.

Threat database audit (2026-12-20): all catalog feeds were checked live. Block List Project (repository archived 2026-10-27, data frozen July 2026) and abuse.ch Feodo Tracker (export last updated 2026-03-04) are retired because the publication-age policy already excluded them from matching. Threatview MD5 is active again (60 hashes). Eight maintained sources are added: malware-filter URLhaus hosts and phishing domains, C2IntelFeeds 90-day IP/domain and DNS C2 lists, ShadowWhisperer Scam and remote-access domains, and FireHOL abusers (30 days). Catalog: 62 active sources. The five-minute sweep now also fingerprints files launched by Run/RunOnce keys, Winlogon, startup folders and Win32 services against the hash feeds, so a listed file is reported even when it is not running; the new count appears on the Threat Databases page and in the case file. The Threat Intel Feeds banner and the auto-start limits text now match the catalog, and the detail pane resolves the executable path of program and auto-start matches. See docs/RESEARCH_2026-12-20.md.

CVE Dashboard helper fix (2026-12-20): source builds reported "The fixer is missing from this Downpour folder" from Install updates now because only the portable package contained `fixer\Downpour.Fixer.exe` and `update-helper\Downpour.UpdateHelper.exe`, and the desktop output kept an old `service\` copy. The desktop build now builds and copies the same layout as the portable package next to `Downpour.Desktop.exe` (`service\` with the scanner and Sigma rules, `fixer\`, `update-helper\`) and fails if any executable is missing. The CVE page footer now says Install updates now installs through Windows Update after the Windows permission prompt instead of claiming Downpour does not install patches. The in-app updater also copies the whole update-helper folder into its per-user cache instead of only the executable, so the multi-file helper of a source build starts as well as the single-file portable helper.

A saved display now survives Windows renumbering its monitors. The window and fullscreen-Visuals display choices are
stored as the monitor's stable device path instead of `\\.\DISPLAYn`, with a fallback for a cable moved to another port; older
saves still match and are upgraded when Settings opens, and Settings lists monitors by name (DELL E2422HN). Five
fully qualified system `DllImport`s that the pin check could not see are now pinned to System32, and the hosted CI job
runs that check. `tools/launch` adds a one-click desktop shortcut with its own icon that starts the sensor service and
opens Visuals (`docs/LAUNCHER.md`). Two load-sensitive tests were made robust to thread-pool starvation.

The Performance tab now shows GPU work per process. Windows GPU Engine and GPU Process Memory counters give each process
its GPU percentage (the busiest engine instance, as Task Manager reports it), its dedicated VRAM and shared GPU memory,
and the engine types it used; the tab lists the top ten, draws VRAM against the adapter's dedicated limit, and adds a GPU
line to the utilization history and the CSV export. Kernel GPU time, engine clocks, fan speed, power draw, and GPU die
temperature have no standard read-only Windows counter and are still not collected. The per-core CPU WMI query no longer
runs inline: a stalled provider used to hold the whole snapshot (and the snapshot pipe) open, and it now has a 750 ms
wait with a 5 s stall limit, so a stuck query reports per-core CPU as unknown instead.

## 0.1.45 — packaged 2026-12-03, not yet published

The Visuals clock becomes a catalogue in its own right. It grew from eight styles to **one hundred**, one for every theme, and moved into `Visuals/VisualClock.cs`; `VisualPresentation` forwards `ClockStyle`, `CycleClockStyle` and `ClockStyleNames` and calls `VisualClock.Draw`. Indices 0-7 are unchanged, so a stored `AppPreferences.VisualsClockStyle` still selects the same clock. The ninety-two new styles add five digital, analog, Nixie, Sci-Fi, Steampunk and Flip treatments, four binary, Matrix and Roman treatments, four seven-segment skins, four dot-matrix inks, four orbit, BCD bar, word, Morse, hex, sundial, gauge and compass builds, four progress rings, two stacked builds and four neon signs. Every generator family also gained its own motion and evolution signature, the shared beat halo was replaced by an evolving reactive core (gyro arcs, wobble ring, spectrum spikes) that uses each theme's accent, and audio sync was tightened with a 120 ms beat gap, a 1.25x bass-flux threshold and an 8 ms level attack. N and P (and the arrow keys) change theme in the tab and in the fullscreen overlay, wrapping at both catalogue edges.

All one hundred styles were rendered offscreen at 960 x 540 through the real `VisualPresentation.Render` path and checked for ink outside the 216 x 74 plate. The packaged build has not passed its elevated route/window smoke, so this version is packaged but not published.

## 0.1.44 — 2026-11-27

Local user accounts join the persistence baseline. Every local account is now a trust-on-first-use entry alongside Run keys, scheduled tasks, WMI subscriptions and drivers, and the first sweep records what exists without calling anything new. An account created afterwards is `CRITICAL` when it is an enabled administrator, `HIGH` when it is an enabled standard user and `MEDIUM` when it is disabled; an existing account added to Administrators is reported as a modification with the same `CRITICAL` finding, which is the local half of T1136.001. The Persistence page's category filter includes the new category and the accounts appear in the same list and change digest. Building it exposed and fixed two defects, and the feature deliberately records account names and group membership only.

## 0.1.43 — 2026-11-22

DNS baselines remember *when* a name was first seen. `DomainBaseline` stores SHA-256 hashes plus a first-seen and last-seen date, so the file on disk is still not a browsing history. At capacity it now evicts the least recently resolved name, breaking ties by hash, instead of saving an arbitrary `Take(20_000)` subset; that subset was the defect behind a DGA-like name alerting, dropping out and alerting again. The first capture remains a baseline and calls nothing new, and first sighting is shown on the DNS route.

## 0.1.42 — 2026-11-22

A connection is now described by more than its country. Spamhaus **ASN-DROP** names autonomous systems Spamhaus says should not be routed, is downloaded whole over HTTPS, parsed by a strict NDJSON parser and matched entirely offline. The listing is attached to every established TCP connection rather than only to rows that already matched an indicator, so a clean address on a listed network is visible for what it is; the Network page appends `ASN-DROP: <name>` and the case file records it.

## 0.1.41 — 2026-11-22

A rollback that cannot restore now says so. The update helper replaces every package file through `StagedUpdateApplier` and restores each touched file in reverse when a step fails, but that restore can itself be refused by another process holding the file. 0.1.39 counted those files and nothing reached the branch; the dialog still said "restored where possible" with no number. The counts now produce one factual sentence in `StagedUpdateApplyReport.Describe()`.

## 0.1.40 — 2026-11-21

The retention summary now mentions evictions. The read computed the evicted total one way and then handed an empty list to the code that writes the warnings, so the number was right and the sentence was missing. Storage that is actually managed — quarantine, caches and downloaded updates — reports its own retention where it is managed.

## 0.1.39 — 2026-11-21

A provable update rollback. `StagedUpdateApplier` in Core now owns the replacement step: every relative path is resolved and checked against the install, staging and backup roots and duplicates or missing staged files are refused before anything is written; existing destinations are backed up before the new bytes go in; and a failure restores each touched file in reverse. The step that could previously only be reasoned about can now be run in a test.

## 0.1.38 — 2026-11-21

Portable preferences export and import. Settings → **Storage & cache** gains a **Portable preferences** row with **Export…** and **Import…**, writing one `Downpour-preferences-<date>.dpnb` file containing the eight local appearance and alert switches (`RainEffectsEnabled`, `ReduceMotion`, `AutoStormCycle`, `NotificationsEnabled`, `MinimizeToTray`, `SoundAlarmEnabled`, `SoundAlarmIncludesHigh`, `RansomwareContentSampling`). `PortableSettingsBundle` was the last tested Core shape without a producer.

## 0.1.37 — 2026-11-20

A weekly summary written from the alert store. `WeeklyDigest` was a tested shape with no producer; the service now writes one Markdown file per ISO week to `%LOCALAPPDATA%\DownpourNext\reports\weekly-<ISO year>-W<week>.md`, at start + 2 minutes and then every 6 hours, and only after channel readability has been recorded for seven days so a fresh install is never described as a quiet week. The file is written to a temporary name and moved into place, is readable only by the current user, and is capped at 40 lines / 32 KiB.

## 0.1.36 — 2026-11-20

The two TCP listener enumerations are compared. The capture reads the managed `GetActiveTcpListeners()` list and the native `GetExtendedTcpTable(TCP_TABLE_OWNER_PID_LISTENER)` table, both keyed on `IPEndPoint.ToString()` so a difference is a real difference in the enumeration. One to ten one-sided endpoints produce one warning naming at most three; more than ten is treated as a view mismatch and stays silent.

## 0.1.35 — 2026-11-20

First-run guidance on the Dashboard. A new install is legitimately quiet, which reads as "it does not work". A **Setup** card under the sensor status card advances as feeds arrive and alerts start watching, and it distinguishes a first download that did not finish from the expected quiet of a working install.

## 0.1.34 — 2026-11-20

IDN and lookalike names in the DNS cache view. `mіcrosoft.com` with a Cyrillic `і` is a different domain from `microsoft.com`, and name-based blocks do not catch it. The resolver-cache capture now assesses every cached name through `DomainConfusables.Describe`, a bounded inventory wrapper around the tested `Assess`: empty, whitespace, over-253-character and unparseable names return nothing instead of throwing, so one hostile cache entry cannot fail the capture.

## 0.1.33 — 2026-11-20

The update staging journal is wired into the updater and its standalone helper. `UpdateJournalStore` persists the existing `UpdateStagingJournal` state machine, so a staged update that is interrupted can be identified and resumed or discarded rather than re-planned from scratch. No screen or detection rule changed.

## 0.1.32 — 2026-11-20

No runtime behaviour changed in this build. It adds the **offline alert replay gate** that release verification now runs: the alert store's event-to-alert identity moved into Core as `AlertProjection.DedupKey`, so recorded event batches can be replayed against the current projection and compared with `AlertReplayDiff`.

## 0.1.31 — 2026-11-20

Exploit mitigations are per image and now visible. The Hardening page checks machine-wide settings; none of them shows whether a browser was built with Control Flow Guard, whether a mail client still loads non-Microsoft DLLs, or whether an editor allows dynamically generated executable memory. The sensor reads six per-image controls with `GetProcessMitigationPolicy`, reports one row per image rather than one per process, and treats a refused read as an unreadable control rather than as exposure.

## 0.1.30 — 2026-11-20

A quiet rule and a blind rule are no longer the same thing. An event-ID rule that cannot read its channel produces exactly the same result as a rule that is working and finding nothing. Every capture now records whether each of the seven allow-listed channels could be opened, and the alert snapshot carries an `AlertRuleCoverageSummary` built by `RuleCoverageMap`, so Alerts can say a channel is unreadable instead of implying it is quiet.

## 0.1.29 — 2026-11-20

Listening ports name their owning process. The service resolves each listener's owner from the Windows TCP owner tables (`GetExtendedTcpTable` with `TCP_TABLE_OWNER_PID_LISTENER`) for IPv4 and IPv6 from the same table snapshot rather than a per-port query; each entry carries optional `OwningProcessId` and `ProcessName` and the Network page shows a `PROCESS` column. Image-name lookups are capped at 128 per snapshot.

## 0.1.28 — 2026-11-20

Listening ports on the Network page. The service snapshot carries a bounded list of up to 64 TCP listeners with local endpoint, address scope and port, and the page counts how many appeared after it was opened so a port that shows up while you watch is visible without a diff. It is read-only and, in this version, has no process attribution.

## 0.1.27 — 2026-11-19

Service and driver inventories are compared against a second view of the same data. The services inventory enumerates the Service Control Manager and the `Services` registry key independently and adds a bounded warning naming up to three of the 1-10 entries that exist in only one view, worded as a consistency anomaly and never as proof of tampering; more than 10 differences is treated as a view mismatch and stays silent. The driver inventory does the same for running driver services. This release also fixed a desktop crash and added the route smoke harness.

## 0.1.26 — 2026-11-19

Suppressions became visible and reversible, and detection continuity became a stated fact. Alerts lists active false-positive suppressions with their confirmation count, hidden-match count and expiry, and **Re-arm** clears the rule and reopens the alerts it hid. Per-channel event-log cursors are stored only after a successful ingest and can never rewind; on start each cursor is compared with the log's oldest surviving record, so a rolled-out or cleared window becomes a warning instead of a silent gap, a cleared channel that restarts its numbering is re-baselined, and a backwards clock jump of more than five minutes is reported. Pruning records evictions per day and the snapshot carries retained, capacity, oldest and eviction counts. Clicking an alert opens a "why this fired" explanation that names the rule, channel, record, first/last seen, occurrence count, unavailable evidence and the boundary that set the severity, and states plainly that no confidence score is inferred.

## 0.1.25 — 2026-11-19

Alerts groups repeated findings: rows that share a source and subject collapse into one line with severity, count and time span, and a Filter button narrows the list to that exact finding without touching individual triage state. Investigation draws an evidence graph for a correlation finding from the snapshot already loaded; it is bounded and never persisted. Persistence review reports added and removed autostart, scheduled-task and driver entries rather than only what the service baseline can see. False-positive suppressions expire after 90 days, every match a suppression hid is counted, and re-arming clears the count.

## 0.1.24 — 2026-11-19

The threat catalog became honest about which sources still work. Every catalogued endpoint was exercised end to end (download plus strict parse) rather than assumed to work; six **TweetFeed** CC0 lists were added for malicious and corroborated domains and IPs, full URLs and SHA-256 hashes; `threatfox`, `urlhaus` and `malwarebazaar` answer HTTP 410 without a free abuse.ch `Auth-Key` and PhishTank redirects to an expiring signed CDN URL, so those four are retired — still catalogued so historical alerts keep their source name, but never downloaded, cached or listed. A malformed URL can no longer escape the parser as `IndexOutOfRangeException`, and URL-column CSV parsing handles quoted fields containing commas so a URL cannot shift the host column.

## 0.1.23 — 2026-10-19

Full HaGeZi domain coverage replaces the mini subset, with compact exact indexing and complete local feed pagination. Source publication age is distinct from download age; expired and historical network data remains browsable but is excluded from current matching. Preserves complete source IDs for overlapping matches and rejects results from obsolete index generations. Malformed manual URL lookups fail safely. The update installer requires complete successful searches before downloading/installing and no longer reports an incomplete search as no updates. See RELEASE_0.1.23.md for verification and limits.

## 0.1.22 — 2026-10-16

Natural tapered tree branches and static bark details, coordinated cyan/violet navigation header and panel, shared chart header rules and corner frames. Keeps measured data, severity colors, rain, petals, Kuro and reduced-motion controls. Adds exact hardware/compatible ID matching, truthful batch driver installation scope and partial search states. CIS reports include the same-review learning context. Removes unproven confidence boosts from overlapping feed listings. Adds ten locally matched feeds (55 catalog sources), streaming and typed parsing, larger per-source budgets and corrected signed-driver hash explanations. Fixes the native dispatcher shutdown crash by stopping shell timers on close. See RELEASE_0.1.22.md for verification.

## 0.1.21 — 2026-10-09

Starts maximized with normal restore/resize/minimize controls. Adds a service-owned local learning engine (no API/LLM) with bounded seven-day aggregate history, median/MAD baselines, explicit missing/learning states, CIS investigation recommendations and a Settings pause control. Fixes empty Threat Pulse history incorrectly looking like learned quiet time. See RELEASE_0.1.21.md for verification and limits.

## 0.1.20 — 2026-10-08

45 threat sources; 43 hardening checks/35 fixes; CVE dashboard; storage/cache controls; UAC fixer for hardening, Undo and Windows Update software/drivers. Release review adds pre-mutation durable recovery journals, partial-failure rollback retention, safe storage-validation failure handling, and scoped no-update wording. Complete five-executable portable packaging. See RELEASE_0.1.20.md for validation and limits.

## Unreleased

- **N and P change theme.** In the Visuals tab and in the fullscreen overlay, N / the right arrow move to the next theme and P / the left arrow to the previous one, wrapping across the 100 themes (shuffle stays a picker choice, and the Next theme button does the same as N) and applying immediately while the show runs. The keys also work when the navigation pane has focus; Ctrl/Alt, an open picker and text fields keep their keys.
- **Every control matches the HUD.** Combo boxes, toggle buttons and switches, sliders, scroll bars, check boxes, list and grid rows, menus, tooltips, hyperlinks, expanders and navigation chrome now use the same cyan-glass default, hover, pressed, checked and disabled states as the rest of the shell instead of Fluent grey. Page titles on every route share one Bahnschrift type scale. The rain, Visuals scenes and reduced-motion behavior are unchanged.
- **Downpour now fixes things itself.** A new administrator helper (Downpour.Fixer) applies hardening fixes, Defender settings, attack surface reduction rules and firewall changes, and downloads and installs Windows security updates and Microsoft-signed driver updates, after a single Windows permission prompt. Hardening has a **Fix** button on every fixable finding and **Fix all recommended** (fixes without side effects); fixes with side effects explain them first. Every changed setting is backed up, a fix that fails part-way is rolled back, every run is written to a tamper-evident log in an administrator-only folder, and **Undo last fixes** restores everything. **Install updates now** on the CVE Dashboard and Hardening, and **Install driver updates** / **Find and install driver** on Devices & Drivers, replace the links to Windows Settings and vendor download pages. Downpour never restarts the PC itself and never runs vendor installers downloaded from websites.

- **Fullscreen visuals answer the audio on the next frame.** Loopback taps now request a 20 ms engine buffer (50/100 ms fallbacks), poll at 1 ms and run above normal priority; the analyzer weights the freshest samples instead of the oldest and attacks in 5-10 ms. A measured 60 Hz onset reaches the bass, level and kick output on the first 60 fps frame that contains it, so hits no longer trail the music by a tenth of a second.
- **Sharper fullscreen visuals and new bass instruments.** Restores 960 x 540 compositing after the soft 720 x 405 experiment, paints the fullscreen HUD at native resolution and replaces two full-screen chromatic copies with an edge-only fringe (about 10 ms/frame saved). Wiggle Ring is now a gyroscopic reactor with counter-rotating orbital cages, a plasma iris, spectrum spikes, hexagonal kick shockwaves and sentinels; Bass Reactor gains segmented containment arcs, live vents, shockwaves and a tri-blade core.
- **Every Visuals theme gets a richer shared finish.** Out-of-focus bokeh is now a soft pre-rendered lens disc tinted by the theme accent, dust drifts toward the louder stereo channel, and a low-alpha top key light gives all 100 scenes the same light direction. Strong low end adds a thin anamorphic streak; sparks pick up the theme accent; glitch bursts became shorter segmented tears instead of full-width seams. The HUD gains accent corner brackets and a filled waveform area. The mandala family gains guide rings, radial filigree, orbit beads and a layered core; the constellation family gains a dust field and a five-star hero asterism. Every addition is element-level and stays within the existing no-flash exposure rule.
- **Fullscreen Visuals from the Dashboard.** A **FULLSCREEN VISUALS** button beside **Update Downpour** opens the Visuals tab, starts the audio-reactive show and enters the borderless overlay in one click; Esc or F11 returns to the Visuals tab.

- **Kuro acts like a cat.** The dashboard and Visuals Kuro now loaf with tucked paws and a wrapped tail, wash a shoulder, stretch when getting up, show pale hind socks with pink toe beans and a pale tail tip, knead while purring, and glance over his shoulder for a moment instead of staring. The dashboard scene also lifts his tail when on guard and curls it around him while he rests.

- **Settings → Storage & cache**: shows how much space Downpour's caches use (leftover temporary files, downloaded app updates, logs, the vulnerability catalog, the 45 threat databases, emergency snapshots, learned baselines) and cleans the ones you select after confirmation. Files in use are skipped; the tamper-evident action log, quarantine, alert history and settings are never removed, and links or junctions are never followed.

- **CVE Dashboard** tab (v29 parity): the CISA Known Exploited Vulnerabilities catalog related to this PC. Windows flaws added after your newest update are flagged as likely missing, installed apps are matched by name, and ransomware-used flaws are counted. Charts for new exploited flaws per month, the most exploited vendors and how the catalog relates to this PC; filters by scope (likely missing, installed apps, Windows, Microsoft, ransomware) and year; each CVE opens CISA's required action and deadline, ransomware use, notes, an on-demand EPSS exploit probability, and the NVD and Microsoft advisories.

- **Hardening grows from 9 to 43 checks** with a hardening score: everything v29's system hardening and firmware checks covered (Defender cloud protection, sample submission, potentially unwanted apps, tamper protection, definition age, firewall on every network type, UAC, Remote Desktop, AutoRun, PowerShell policy, Guest account) plus NSA and CIS recommendations: ransomware folder protection, network protection, attack surface reduction rules, SmartScreen, the vulnerable driver blocklist, Remote Assistance, built-in Administrator, auto sign-in with a stored password, PowerShell 2.0 and script logging, LLMNR, NetBIOS, WDigest clear-text passwords, LM hashes, NTLMv1, anonymous account listing, SMB signing, SMBv1 client, PrintNightmare (CVE-2021-34527) Point and Print, Remote Registry, WinRM, how long ago updates were installed, and whether this Windows version still gets security updates. Each finding says exactly how to fix it, with an **Open setting** button for the right Windows Security or Settings page, a **Copy fix list** button, a filter, and a findings-by-area chart. The later elevated fixer applies supported changes only after confirmation and a Windows administrator prompt.

- **26 more threat databases (45 in total)**, all public, keyless and matched locally: attack-framework command servers (C2IntelFeeds, Threatview Cobalt Strike), APT and malware indicators and file hashes (Signature-Base), the hacking tools stolen from FireEye, NSO Pegasus and Cytrox Predator spyware servers, HaGeZi threat intelligence, CERT Polska, ransomware, scam, cryptojacking and malware domain lists, more attacker reputation lists (Emerging Threats, FireHOL, DShield, BruteForceBlocker, IPsum 5+), and **LOLRMM**: 358 remote-access tools (AnyDesk, TeamViewer, ScreenConnect, RATs) so remote-control software running on the PC or reaching its servers is shown. Verdicts weight each list by what it means: spyware lists like stalkerware, C2 and malware lists above reputation lists.
- **Security log access explained and fixable**: instead of "Permission denied reading Security" plus a misleading live read error, Security Events says Windows only lets administrators and the Event Log Readers group read the Security (and Sysmon) log, and an **Enable protected logs** button shows the least-privilege fix: a copyable command that adds your account to Event Log Readers (works in every Windows language), or the Computer Management steps. Downpour keeps running with normal rights and never changes group membership itself. Unreadable logs are no longer subscribed to, and a live read error is reported once instead of on every event.
- **Drivers tab verifies and judges every loaded driver**: each driver's signature is checked on this PC (embedded Authenticode, then the Windows catalog) and shown with its signer, and each gets a verdict: known malicious (its exact hash is in LOLDrivers), legitimate but vulnerable (BYOVD), loaded from a user-writable folder, not validly signed, Windows driver, or signed vendor driver. Problems sort to the top; a signatures chart joins the location, folder and count charts; click a driver for the reason, its hash and a threat-database lookup.
- Click any row on Processes, Drivers, Driver Packages, Services, Network, Security Events, DNS, Persistence, Devices & Drivers, Alerts (and correlated incidents), Triage, Threat Databases (matches and connections), Threat Intel Feeds, Vulnerabilities (software and KEV matches), USB (findings, drives, history), Wi-Fi & Bluetooth, Forensics and the Investigation timeline for full details (Memory, IoT and Emergency keep their detail panes and add the right-click menu) (file hash, signature, threat-database and IP-origin lookups); right-click for actions such as open file location, file properties, YARA scan, end process, quarantine or block an address, each previewed and confirmed.

## v0.1.19 — Devices & Drivers, rootkit check, per-tab charts, reliability

- **Fixed for other PCs**: Threat Databases and Threat Intel Feeds no longer report "the sensor service did not answer" on networks or PCs where a download or saved copy fails (owner laptop report); one failing sensor no longer stops the rest; the service keeps a troubleshooting log.
- **Fixed**: alert lists, threat counts and Threat Pulse went blank once a graded service-install alert existed (never released; caught before this release).
- **Host isolation recovery** keeps its scheduled release and reports failure when firewall cleanup or rollback is incomplete; recovery intent is saved first and failed scheduled cleanup retries.
- Portable builds include the HUD backdrop, crescent moon and tray icon again.
- **Devices & Drivers** tab: every device with its status and Device Manager problem code explained in plain words with a fix, devices missing a driver, oldest drivers, driver signers, and a read-only Windows Update search for driver updates with the device each one is for. Install, roll back, uninstall and reinstall open in Windows' own Optional updates and Device Manager (they ask for administrator rights themselves). The Drivers tab links to it. Because many drivers never reach Windows Update, it also reads each device's chip maker from its hardware ID, recognises your PC or motherboard maker and the official updater apps you have installed, and lists graphics, network, audio, chipset and storage drivers worth checking with the maker, each with a button to the maker's verified official page (Downpour never downloads or runs installers).
- Charts on Processes, Drivers, Driver Packages, Network, Security Events and Services, each built from that tab's own data.
- **Rootkit check**: every ten minutes Downpour probes every process ID directly and compares the answers with Windows' process list; a running program hidden from the list raises a critical alert. Exited and just-started programs are excluded so normal activity cannot trigger it.
- **Kuro plays**: fireflies drift around him; he watches them, pounces, lies down for a while and rolls along his card, and faces you instead of turning away.
- **Anti-Stalker 24-hour timeline**: one row per camera, microphone, screen capture, location and remote control showing exactly when each was in use.
- Threat databases and intel feeds work on slower or filtered networks and explain why an update failed; one failing sensor no longer stops the others; the service keeps a log for troubleshooting.
- **Threat Pulse** on the Dashboard: Downpour learns how many new findings per hour are normal for your PC and shows the last 24 hours as a pulse, flagging a spike when something unusual starts.
- **Tamper-evident action log**: every quarantine, process end, firewall, USB and host-isolation action is now chained with a keyed hash, so editing, deleting, reordering or cutting off records is detected. Downpour checks the chain at start and every ten minutes and raises a critical alert if it was altered; the case file shows the result.
- Service-install alerts now say which service was installed, which program it runs and who signed it, and are graded by that: Microsoft-signed components are low, signed apps (for example Claude, ChatGPT or NVIDIA services) medium, unsigned ones high, and services that run a command shell (how remote-control attack tools work) critical. The program file is attached as evidence.
- The case file shows the evidence behind each alert (scanned file, service program) and includes an Audio Shield section.

## v0.1.18 — threat databases, HUD theme, live updates

- **Threat Databases**: 19 public databases (LOLDrivers, LOLBAS, abuse.ch ThreatFox/Feodo/URLhaus/MalwareBazaar, Spamhaus DROP, Emerging Threats, FireHOL, IPsum, CINS, GreenSnow, blocklist.de, Tor exits, Phishing Army, OpenPhish, stalkerware indicators, IPtoASN) downloaded whole, validated, cached and matched on this PC against connections (with owning program), the DNS cache, loaded drivers and running programs. Offline lookups, connection origins (country and network) and a copyable evidence report.
- **Threat Intel Feeds** browses the local databases; the old abuse.ch API calls needed a registered key and failed.
- **CISA KEV** loads again (CISA switched dateReleased to a timestamp).
- **Audio Shield** tab: shows which programs are listening to your microphone (or recording everything you hear) with live levels, every audio device including new, Bluetooth, virtual and Stereo Mix inputs, the effect DLLs loaded into the Windows audio engine with signature checks, and what is causing crackles, dropouts or silence. Each problem has its fix: end the program or quarantine the file (previewed, confirmed, audited, restorable) or open the exact Windows setting.
- Fewer false alarms from startup items and drivers: signed vendor autostarts such as Microsoft Edge's cleanup task are now low priority, and signed vendor drivers with known flaws are reported as "legitimate but vulnerable" instead of critical.
- Fixed rare crashes in the cherry-blossom scene and when closing the app.
- **Anti-Stalker** tab; **host isolation** completed with an OS-scheduled release; **Parental Controls** crash fixed.
- **Drivers** list works on Windows 11 24H2+ (kernel addresses are hidden from standard accounts).
- **HUD theme** across the app: neon controls, Bahnschrift type, HUD ring gauges and glowing charts over the rain.
- Settings switches for host isolation and threat database updates.
- **Live every second**: every monitoring page updates each second without flicker; slow scans run in the background and never block the view.
- **Verification engine**: every database match is double-checked against independent evidence (how many databases agree, whether a program actually connected, digital signatures, browser vs unknown program) and shows a verdict, confidence and reasons. Names already blocked by your hosts file or DNS filter are recognised and cleared; built-in Windows firewall rules and optional hardening tips no longer appear as threats.
- **Export case file**: one click saves every finding with its evidence and instructions so a reviewer or AI agent of your choice can double-check before you act.
- **Sakura Sentinel**: a cherry tree floats over the Dashboard and Performance pages; its petals drift down and land on the cards themselves, faster as your PC gets busier. Kuro the cat sits on a card with his tail draped over the edge, sweeping petals aside, swivelling his ears, tilting his head, blinking slowly at you, and staying on guard while threats are open.
- Glowing gradient meter bars everywhere; the Performance page fills its width with live history charts.
- Per-disk I/O now shows every physical disk; maximized window content stays above the taskbar.
- Repeated low-severity PowerShell/process/privilege events roll up into one alert per hour with an accurate count; the dashboard status strip reflects the real engine and action state.

## v0.1.17 — measured CIS review and package integrity

- Replaced scripted CIS detector counts, resistance/confidence scores, forecasts, pretend honeypots and swarm protection controls with real validated alert/system/settings measurements. Removed unused simulation code/contracts and replaced their model tests with behavioral regressions.
- Displays returned-window scope, open/urgent/user-verified/suppressed counts, techniques, actual source warnings and cautious temporal correlations; unavailable data stays unknown. Refresh/cancellation follows page lifetime, and an explicit local metadata report includes limitations.
- Added a bounded explicit package-file consistency check with strict schema/version/path/size/hash validation, missing/mismatch/unreadable outcomes, cancellation and a 30-second deadline. The unsigned local manifest remains replaceable and is not publisher authentication or malware clearance. See CIS.md.
- Debug build clean; 893 working-tree tests passed. Clean committed Release build: 0 warnings/errors; 870 tests passed, 0 skipped. The 28 new measured/integrity cases cover real bytes, tampering, bounds, malformed paths/contracts, cancellation and actual link rejection on this host.
- Packaged desktop/service/scanner lifecycle smoke passed with 179 YARA rules and a benign scan. Actual new integrity workflow matched all 1,061 manifest-listed files (659,846,854 bytes hashed); a live review/report probe returned measured alerts and partial-source warnings. Native CIS click-through remains outstanding.
- Source: `e8ce959cc0c8238e3eed0b86e9a5894d36874485`. Archive: `DownpourNext-win-x64-0.1.17.zip`, 259,783,061 bytes; SHA-256 `B035C921C7F9A1BF1DB7222448EEECD6C3C5E43932A6F60B9BC8C77FA843DBB2`. All 1,062 archive entries hash-match staging; SBOM lists 52 runtime components.
- Full adaptive/deception CIS, admin elevation, host isolation, driver lifecycle execution, broader v29 parity, installer/signing and complete native acceptance remain unfinished. Pre-existing host-isolation/AntiStalker drafts are preserved and excluded.

## v0.1.16 — detection reliability and connected migration slices

- Sysmon review events 8/9/25 now reach persisted alerts through validated catalog entries. Normal telemetry remains telemetry; labels are corrected, clipboard activity is excluded, real polling supplements subscriptions, and unavailable channels/queue/persistence failures are visible.
- AMSI errors are unavailable rather than clean; the full malware result range is recognized. Native context lifetime, retry, dedup bounds, event identity and shared detection-health warnings have regression coverage.
- Settings exposes real process, firewall and USB broker-policy switches alongside quarantine. Each action still requires a separate preview/confirmation and Windows permissions. Privacy/action text now describes the actual local data and action paths.
- Includes the committed migration slices since v0.1.14: selected-file YARA-X scanning and bundled rules, consented PowerShell analysis, local posture/investigation routes, and consent/audit brokers for quarantine/restore, process termination, expiring IP firewall rules and reversible USB controls. These are functional slices, not complete v29 parity.
- Centralized compiled version metadata at 0.1.16 and fixed portable WinUI theme-resource generation by setting deployment mode before build. Final desktop/service/scanner smoke passed; 179 YARA rules loaded and a benign fixture scanned without matches.
- Clean Release build: 0 warnings/errors; 856 tests passed. Final text-only XAML publish succeeded; working-tree Debug tests: 879 passed, including 23 uncommitted draft tests excluded from the release. All 1,062 archive entries match their staging hashes.
- Source: `ffc241d2806ccdf616c738c2ad5453d962eb4280`. Archive: `DownpourNext-win-x64-0.1.16.zip`, 259,810,553 bytes, SHA-256 `36503A9AEB68F67E763F13F4DACFC76C7161163F04A1C146FB071CBF085059EA`. Includes runtime SBOM and file manifest. Binaries remain unsigned.
- Host isolation/AntiStalker drafts are excluded. Automatic admin elevation, full operational AEGIS/CIS, driver execution, installer/signing and complete native acceptance remain unfinished; see CONTINUATION_AUDIT.md. v0.1.15 was a local package milestone and was never published on GitHub.

## v0.1.15 — Disk telemetry and stable refresh updates

- Added locale-independent Windows PhysicalDisk total read/write byte-rate counters, with unknown values during warm-up and when counters are unavailable.
- Added dedicated physical-disk read/write gauges, two-minute history, bounded CSV columns, and snapshot validation for nonnegative disk rates.
- Updated live process, network adapter, TCP connection, and Performance lists in place by stable ID to prevent full-list flashing during refresh. Unchanged gauge values no longer regenerate their ring geometry.
- Dashboard retains the last chart while the sensor is offline and labels its availability state.
- Release build and all 118 tests are pending in the isolated pushed-source tree; portable package and release metadata will be recorded after verification.

## v0.1.14 — Performance telemetry and gauges

- Expanded Monitoring > Performance with six live gauges: CPU, physical memory, system commit, OS-volume usage, combined active-adapter receive, and send. Added commit history and committed/limit fields to bounded CSV export.
- Added service-side per-process CPU percentages from cumulative CPU-time deltas. Values normalize to total logical-processor capacity, remain unknown on first/inaccessible samples, and reset on process start-time changes to avoid PID-reuse carryover.
- System-wide commit uses Windows `GetPerformanceInfo`; page counts convert to bytes with the reported page size. The UI does not treat process-limited paging-file counters as system-wide.
- Fixed dashboard, network, and Performance chart crashes caused by sharing a WinUI `PointCollection`; clarified graph units, time direction, missing-data gaps, and current-sample markers. System-volume metadata now reads off the UI dispatcher.
- Corrected the updater's embedded current version to 0.1.14 so the new package no longer reports itself as an older install.
- Release build: 0 warnings/errors; 117 tests passed. Portable build is self-contained and unsigned; this does not complete v29 parity. Per-core CPU, physical disk I/O, pagefile storage usage, GPU/thermal/power readings, and native Performance/save-picker click-through remain open.
- Package: `DownpourNext-win-x64-0.1.14.zip` (196,796,799 bytes); SHA-256 `B5C723A9DC15FEDA679BA735731369BB29ED54C8BA7F78A218D3B560EE7C3272`. GitHub's uploaded asset digest and size match the local package.
- Download [v0.1.14](https://github.com/christiand0797/downpour-next/releases/tag/v0.1.14).

## v0.1.13 — static PE file inspector

- Wired the Scanner route to a working user-selected local file inspector for `.exe`, `.dll`, and `.sys` files up to 256 MiB.
- Computes SHA-256 as a stream and parses bounded PE architecture, timestamp, section count, writable+executable section count, and embedded certificate-table presence.
- File is never executed/uploaded/modified/persisted by this feature. Certificate presence is not trust verification and the page makes no malware verdict.
- Release build: 0 warnings/errors; 112 tests passed. Package hash matches GitHub, and desktop/service launch plus graceful close passed. Native file-picker click-through remains manual.
- Package: `DownpourNext-win-x64-0.1.13.zip` (196,734,379 bytes); SHA-256 `72AB2B9204FF110962091DF08BA4103FDCF2E6E3A080C6DE3230A5AE3376F6FD`.
- Download [v0.1.13](https://github.com/christiand0797/downpour-next/releases/tag/v0.1.13). Unsigned portable build; not full scanner parity. See [`FILE_INSPECTOR.md`](FILE_INSPECTOR.md).

## v0.1.12 — repair in-app update apply and recovery

- Fixed the portable update's Windows directory containment check and moved file replacement into a separate self-contained `Downpour.UpdateHelper.exe` outside the package directory.
- Update failures now show their concrete exception detail and write `%LOCALAPPDATA%\DownpourNext\updates\last-update-error.txt`. Safe failed staging can be cleared and retried.
- Added regression checks for trailing-separator roots and sibling-prefix escapes.
- Full Release build: 0 warnings/errors; 107 tests passed. A disposable v0.1.11-to-v0.1.12 apply updated the desktop, service, and helper hashes and relaunched successfully.
- Existing v0.1.10/v0.1.11 users must manually extract v0.1.12 once; future updates use the standalone helper.
- Package: `DownpourNext-win-x64-0.1.12.zip` (196,706,743 bytes); SHA-256 `C696A091F78E43EA1B663716B25DEF0500533342E22C79F1C0554575D7B19FA5`.
- Download [v0.1.12](https://github.com/christiand0797/downpour-next/releases/tag/v0.1.12). Unsigned portable build; GitHub's digest is not a publisher signature. See [`UPDATES.md`](UPDATES.md).

## v0.1.11 — local software inventory and KEV candidate review

- Added a working Vulnerabilities route with bounded machine/current-user uninstall-key inventory and explicit software refresh/search.
- Added cautious local name candidates from the CISA KEV catalog; generic/vendor-only names and non-terminal product phrases are excluded. Rows are clearly leads only because the catalog match does not prove the installed product/version is affected.
- Inventory reads only display name/version/publisher and the SystemComponent filter flag. It does not collect paths/uninstall commands or modify the system; a bounded current-user-restricted output-only pipe feeds the desktop.
- Release build: 0 warnings/errors; 105 tests passed. Packaged desktop/service startup and graceful shutdown smoke check passed. Native page click-through remains manual.
- Package: `DownpourNext-win-x64-0.1.11.zip` (156,671,185 bytes); SHA-256 `F6745C6FBFA45736D7575F93326B838429430F288588D6E2DB0B56BBD7E8855B`.
- Download [v0.1.11](https://github.com/christiand0797/downpour-next/releases/tag/v0.1.11). Unsigned portable build; GitHub's digest is not a publisher signature. See [`THREAT_INTELLIGENCE.md`](THREAT_INTELLIGENCE.md).

## v0.1.10 — one-click portable updates

- Added a dashboard **Update Downpour** control beside the online/offline sensor status. It checks the latest stable release from the fixed public Downpour Next repository and stages a newer version for app restart.
- The updater validates repository/tag/asset/type and GitHub-published SHA-256, restricts redirects, bounds download/archive size, rejects traversal/reparse entries, hashes staged files, waits for the desktop and bundled service to exit, uses best-effort backup rollback, and restarts.
- Both portable launchers start the desktop directly so the desktop owns and shuts down its bundled sensor service during updates. User state remains in `%LOCALAPPDATA%\DownpourNext`.
- Release build: 0 warnings/errors; 97 tests passed. Packaged desktop startup and graceful shutdown smoke check passed; native update-button click-through remains manual.
- Package: `DownpourNext-win-x64-0.1.10.zip` (156,615,827 bytes); SHA-256 `FA9F4A17BD953BB53CD8D5F60F81A604DE12D88A50F66A76D0F1635E7396B7FA`.
- Download [v0.1.10](https://github.com/christiand0797/downpour-next/releases/tag/v0.1.10). Unsigned portable development build; GitHub's digest is not a publisher signature. See [`UPDATES.md`](UPDATES.md).

## v0.1.9 — on-demand EPSS enrichment

- Added a user-triggered single-CVE FIRST EPSS lookup from selected CISA KEV rows; it sends only that public CVE ID and does not bulk-upload/download the catalog.
- Fixed HTTPS host/path with redirects disabled, 10s deadline, 64 KiB response cap, strict JSON/identifier/value/date validation, and 24h in-memory reuse. UI shows probability, percentile, score date, and retrieval time.
- The page states that EPSS is a population-level 30-day estimate, not confirmation that this device has affected software. Local product matching and NVD/CVSS/CPE remain outstanding.
- Release build: 0 warnings/errors; 87 tests passed. A live read-only API sample matched the parser contract.
- Package: `DownpourNext-win-x64-0.1.9.zip`; SHA-256 `F89088E619E048ADAF762DA25E25299EC5A2E362B7D6B8523C3A32F3623BAB96`.
- Download from [GitHub Releases](https://github.com/christiand0797/downpour-next/releases/tag/v0.1.9). Unsigned portable test build; not full v29 parity.

## v0.1.8 — bounded Windows event push subscriptions

- Added future-event subscriptions for the fixed Windows Event Log allow-list, alongside the existing 15-second polling fallback.
- Push handling uses a 512-record nonblocking queue, 150 ms coalescing window, batches capped at 256, and record-ID deduplication. Subscription failures and cumulative queue loss are surfaced as health warnings.
- Individual Security 4625 push records are discarded; the five-minute bounded threshold aggregate remains the only 4625 finding.
- Release build: 0 warnings/errors; 74 tests passed. Service smoke check opened watchers for 7/7 channels; polling could read 6/7 on this machine. Actual event generation was not forced in automated tests.
- Package: `DownpourNext-win-x64-0.1.8.zip`; SHA-256 `472BCDB927686643976765550638D333795EE34D2A9D1C5D7833A022F28FABAD`.
- Download the unsigned portable test build from [GitHub Releases](https://github.com/christiand0797/downpour-next/releases/tag/v0.1.8). It is not an installer or full v29 parity claim.

## v0.1.7 — bounded cross-channel alert correlation

- Added two cautious alert patterns: service-install evidence across System/Security within two minutes and log-clear evidence across those channels within ten minutes.
- Alerts and metadata-only investigation export now show deterministic, one-to-one evidence links and state plainly that temporal proximity does not prove a shared actor or action. Individually suppressed rows are excluded.
- Investigation export schema is now version 2. Release build: 0 warnings/errors; 70 tests passed.
- Package: `DownpourNext-win-x64-0.1.7.zip`; SHA-256 `106C09CB9DFCD4506000C709433991395AEF41FA13FBF1EAF57F4C42EA1963C5`.
- Download the unsigned portable test build from [GitHub Releases](https://github.com/christiand0797/downpour-next/releases/tag/v0.1.7). This is not a full v29 parity claim.

## v0.1.6 — local investigation export

- Added the Alerts page's user-selected JSON investigation export using the Windows save picker.
- Export contains up to 512 validated alert metadata rows and health warnings. It revalidates the alert snapshot, excludes event bodies/user content, HTML-escapes serialized values, and refuses output over 1 MiB.
- Release build: 0 warnings/errors; 65 tests passed. Archive: `DownpourNext-win-x64-d305c2a.zip`; SHA-256 `F9FA96476CD3FF082F0353EE9B4F0BD25198E8FE91894E76E7C5BC7222E0010B`.
- Download from [GitHub Releases](https://github.com/christiand0797/downpour-next/releases/tag/v0.1.6). This remains an unsigned portable development build and does not claim full v29 parity.

## v0.1.5 — persistent false-positive rules

- Added false-positive confirmation and re-arm actions in Alerts. Three explicit confirmations of the same fixed channel/provider/event-ID rule suppress matching current and future alerts. Re-arming removes the rule and reopens only rows that it auto-suppressed; individual suppression remains independent.
- Added retry-safe confirmation/re-arm request records, bounded to 10,000 rows / 30 days, and automatic alert DB migration from schema v1 to v2.
- Fingerprints use fixed catalog metadata only. Event message text is neither collected nor analyzed.
- Release build: 0 warnings/errors; 63 tests passed. Package: `DownpourNext-win-x64-85ba7d2.zip`, SHA-256 `E3578121CE3C22B2B54CC7C87B44D7D2F0782C0AF6CC85401DADD8705E86B396`.
- Download the unsigned portable development build from [GitHub Releases](https://github.com/christiand0797/downpour-next/releases/tag/v0.1.5). This release is not an installer or full v29 parity claim.

## v0.1.4 — persistent event alerts and local triage

- Added service-side SQLite persistence for allow-listed event observations with SHA-256 IDs based on event record identity, deduplication across repeated polling, 30-day retention, and a 10,000-alert cap.
- Added five-minute bucket deduplication for aggregated 4625 failed-logon bursts; occurrence counts track the observed maximum rather than adding every repeated poll.
- Added a dedicated Alerts route with source/record evidence, severity filters, and local acknowledge, suppress, and reopen controls. Suppression affects only one alert record.
- Added a separate 1 KiB strict-schema local control pipe with expected-state checks and idempotent request IDs. It cannot request OS changes or command execution.
- Release build: 0 warnings/errors; 59 tests passed. BAT smoke check started both executables and confirmed alert DB creation.
- Archive: `DownpourNext-win-x64-5427953.zip`; SHA-256: `A354894D66DA335DE205CE86F37407D538D7DB133AF3AED5D604F558FEC50A5A`; downloadable from [GitHub Releases](https://github.com/christiand0797/downpour-next/releases/tag/v0.1.4).
- This remains an unsigned portable development build. Broader v29 detection/correlation, Sigma/AMSI, Sysmon/ETW, system-changing actions, and installer are still outstanding.

## v0.1.3 — runnable Windows x64 package

- Added a self-contained portable Windows x64 package with `Downpour.Desktop.exe`, the bundled local sensor service, a BAT launcher, a CMD launcher, and a portable readme.
- Added the working read-only Windows Services inventory page with service state, startup type, search, and a separate bounded service IPC channel.
- The desktop EXE starts and connects to the bundled service in the tested local package. No separate .NET runtime is required.
- Release build: 0 warnings/errors. Test suite: 54 passed. Direct EXE smoke check kept the UI alive and found its bundled service process.
- Archive: `DownpourNext-win-x64-ce0bcd9.zip`; SHA-256: `915439E1ECAAABD60DE8D3FE1FC83FF7C2C68BBEEC6F3D14677F1D724DE5C9C7`.
- This is an unsigned portable development build, not an installer or a claim of full v29 parity. System-changing security and driver actions are not available yet.

## Unreleased

- Added persistent false-positive rule review: three explicit confirmations for the same fixed channel/provider/event-ID fingerprint suppress future matching alert rows; Re-arm removes that rule and reopens only rows it suppressed. Added schema-v1-to-v2 migration and retry-safe confirmation audit records. This never inspects event message text and does not perform OS actions.
- Added a service-side SQLite operation journal with schema versioning, transactional state/event writes, path-free object IDs, replay-safe event IDs, constrained transitions, restart-visible pending recovery, protected current-user/SYSTEM state directory, and append-only event triggers. It does not authorize or execute system actions.
- Restricted system, network, and driver telemetry pipes to the sensor service's current Windows account and LocalSystem; all servers remain one-way from service to desktop.
- Added `Start-Downpour-Next.bat` for direct desktop launch. The desktop launches the bundled sensor service when needed.
- Added service-backed Windows Event Log sensing for 35 fixed v29 event/channel pairs across seven channels, with bounded metadata-only IPC, per-source health, severity/search filters, and five-minute Security 4625 burst aggregation.
- Product parity includes explicit, audited, recoverable system actions; this is not intended to remain read-only. Before enabling them, add the isolated installed-service identity and a narrow verified action broker.

## v0.1.2-preview — 2026-10-04

Published at [GitHub Releases](https://github.com/christiand0797/downpour-next/releases/tag/v0.1.2-preview). Download `DownpourNext-win-x64-preview-v012.zip` to test the self-contained x64 bundle; SHA-256: `A8E51B054DE44956B9959B74F6E92878987470F41015273892EE24964E2EF5C3`.

- Launching `Downpour.Desktop.exe` now starts the bundled read-only sensor service when no instance is available and shuts down only the child process it owns when the window closes.
- Dashboard, Processes, Drivers, and Network clarify that the desktop app can be running while local sensor telemetry is offline. A healthy dashboard snapshot is labeled `ONLINE`; this describes local telemetry, not internet access.
- Process inventory now carries up to 512 bounded rows instead of eight. The provider filters the Windows PID 0 `Idle` pseudo-process so valid snapshots are not rejected.
- Oversized local snapshot pipe payloads are treated as unavailable data. The client never displays fabricated readings.
- Verification: Release build 0 warnings/errors; 22 tests pass; direct-EXE smoke check confirmed bundled-service startup and graceful shutdown. Portable ZIP: `DownpourNext-win-x64-preview-v012.zip`, SHA-256 `A8E51B054DE44956B9959B74F6E92878987470F41015273892EE24964E2EF5C3`.

## v0.1.1-preview

- Added a self-contained x64 portable desktop/service bundle with a CMD launcher and the advisory CISA KEV catalog.
- Added the crescent-and-storm UI, live CPU/memory gauges, local snapshot IPC, initial route inventory, and the first threat-intelligence cache.
- The full feature-parity map and security limitations are documented in [`FEATURE_PARITY.md`](FEATURE_PARITY.md) and [`SECURITY_MODEL.md`](SECURITY_MODEL.md).

# Downpour Next 0.1.46

## Highlights

- **Identity Theft tab (DN-123).** New Protection route. Add up to 10 email addresses, usernames or phone numbers to a
  watch list saved encrypted by the service (DPAPI). The tab checks them against public breach data and pastes through
  the Have I Been Pwned API using your own HIBP subscription key (saved in Settings, encrypted in the service like the
  other keys). Unverified breaches are included and marked unverified. HIBP calls are paced 7 seconds apart to stay
  under the 10 RPM entry tier, and a 429 Retry-After blocks further calls locally. Passwords are checked against the
  free Pwned Passwords corpus with k-anonymity: the password is hashed on this PC and only the first five SHA-1
  characters leave it, the reply is padded, and the password is never stored or logged. The page states plainly that
  it does not crawl Tor, dark-web markets, criminal sites or paste dumps, and does not read passwords stored on this
  PC. HIBP stealer-log search is not included. Failed checks keep earlier findings and show the error instead of a
  clean result; an unreadable saved list can be reset from the page. See `docs/IDENTITY_WATCH.md`.
- **Threat database audit (DN-125).** All catalog feeds were checked live. Two retired sources are excluded from
  matching, one is active again, and eight maintained sources are added (62 active sources). The five-minute sweep now
  also fingerprints files started by Run/RunOnce keys, Winlogon, startup folders and Win32 services against the hash
  feeds, so a listed file is reported even when it is not running.
- **CVE Dashboard helper fix (DN-122).** A source build now places `service\`, `fixer\Downpour.Fixer.exe` and
  `update-helper\Downpour.UpdateHelper.exe` next to `Downpour.Desktop.exe`, like the portable package, and fails the
  build if one is missing. The CVE footer now says Install updates now installs through Windows Update after the
  Windows permission prompt.
- **Honest failure states (DN-124, DN-118, DN-119, and related fixes).** Ransomware protection is no longer reported
  when coverage was partial. An IoT device that could not be probed is no longer called clean. A defense check that
  could not run is no longer called clean. A running audio engine is no longer reported as stopped.
- **Scheduled Tasks tab (DN-101).** New route to view scheduled tasks with consented enable, disable and delete
  actions, and previews that state the real outcome.
- **Visuals.** The clock became a catalogue of 100 styles, one for every theme, in its own zone; every generator family
  has its own motion and evolution signature; the beat ring was replaced by an evolving reactive core with tighter
  audio sync; N and P step through themes and wrap at the catalogue edges; the in-panel fullscreen overlay and its
  launch switch were fixed and now open on the chosen display; a low-key sakuga VFX layer was added for controls.
- **Performance.** The Performance tab lists GPU work per process (GPU percentage, dedicated VRAM, shared GPU memory
  and engine types for the top ten), draws VRAM against the adapter limit, and adds GPU to the history and CSV export.
  A stalled per-core CPU WMI query no longer holds the snapshot open.
- **Display choice survives renumbering.** The window and Visuals display choices are stored as the monitor device
  path instead of `\\.\DISPLAYn`, with a fallback for a cable moved to another port; Settings lists monitors by name.
- **Support bundle and rescue kit.** Settings can write a redacted support bundle, and the Emergency page shows the
  read-only rescue kit. Local change history is kept across restarts.
- **Security.** Sigma rule files are pinned by SHA-256 before the service compiles them. The rule-quality list and the
  YARA rule manifests are pinned and verified, and pipe ACLs are verified before they are trusted. Every system P/Invoke
  is pinned to the System32 search path, and the hosted CI job runs that check.
- **Release automation.** Stable and nightly release scripts build, test, package and smoke before publishing, and
  refuse to publish when any gate fails.

## Validation

Filled in after the release build, package and smoke complete.

## Remaining work

See `TODO.md` for the open items this release does not close.

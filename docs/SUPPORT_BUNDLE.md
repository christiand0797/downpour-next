# Support bundle

Settings → Storage & cache → **Export diagnostics…** writes one local text file so a problem can be
described without screenshotting eight pages. Nothing is uploaded; the file is written where the person
chooses, through the standard save picker, and the row states the size it wrote.

## What it contains

| Section | Facts |
| --- | --- |
| Application | app version, .NET runtime description, process architecture |
| Sensor service | whether the service answered this export's snapshot request, plus the desktop's current service-startup sentence |
| Threat databases | capture time, source count, total indicators, whether updates are on; per source: id, state, entry count, publication freshness, whether matching is enabled; warning count |
| What Downpour cannot see | the alert catalog's blocked rules ranked blind before degraded, with the channel and reason; a count of rules that were merely quiet |
| Refresh cost | pages whose p95 refresh work exceeds the 250 ms budget, with the quiet-mode factor and sample count |
| What this bundle leaves out | a plain statement of the exclusions below |

The source list is sorted by id, capped at 12 rows with an explicit "... N more source(s) not listed."
Warnings are counted, not repeated: their text can already be read on the Threat databases page.

Refresh cost is measured, not guessed: `LiveRefresh` records how long each page's refresh work took, and
`RefreshBudget` turns the bounded samples into a p95 per page. Only pages over budget are listed; a page
inside its budget is stated once with the slowest measured route instead of filling the file. The report
never changes refresh cadence.

Blind spots come from the alert store's rule coverage, read once with a four-second deadline. A rule that
cannot fire — its channel is not collected, or an event field is missing — is **BLIND**; a rule whose
inputs cannot be checked is **DEGRADED**; a rule that is merely quiet has readable inputs and is not a
blind spot, so it is counted separately instead of being called unobserved. Without coverage the section
says it makes no claim rather than implying every channel is readable.

## What it never contains

- File contents, command lines, clipboard or browser data.
- Account names, alert titles, indicator values, feed display names or labels.
- Feed keys, authorization headers or long tokens.

`DiagnosticsBundle.Redact` runs on every line and section name before the file is written: profile paths
become `%USERPROFILE%`, `Auth-Key`/`Authorization`/`X-Api-Key` values become `[redacted header]`, and any
token-like run of 40 or more characters becomes `[redacted token]`. Lines are capped at 600 characters,
50 lines per section and 400 lines in total.

## Absent service

The snapshot is requested once, with an eight-second deadline. If the service does not answer, the
Threat databases section says the state is **unknown** and repeats the client's reason. It never renders
an empty table as a healthy install, and it does not retry in the background.

## Files

- `src/Downpour.Core/DiagnosticsReport.cs` — assembles the sections from the inputs above; one line per
  fact, control characters replaced so a feed name cannot reflow the bundle.
- `src/Downpour.Core/DiagnosticsBundle.cs` — bounds, redaction and rendering (now with a call site).
- `src/Downpour.Desktop/Pages/SettingsPage.xaml(.cs)` — the row, the deadline and the save picker.
- `src/Downpour.Core/AlertBlindSpots.cs` — coverage to ranked blind spots, excluding quiet rules.
- `tests/Downpour.Tests/DiagnosticsReportTests.cs` — nine tests: facts, offline wording, known failure
  reason, ordering and cap, warning count, control characters, redaction, blind spots, no-claim case.
- `tests/Downpour.Tests/AlertBlindSpotsTests.cs` — seven tests: ranking, quiet exclusion, detail
  preservation, empty coverage, malformed rows, control characters, bound.

Not verified by hand: the row and the exported file were not opened in a running build, and the service
was not running during verification, so only the offline branch is covered by the app path.

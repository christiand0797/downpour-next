# Local change history

The Persistence page compares each scan with the previous scan of that view, so its digest starts over when the app
restarts. The change history answers the longer question — *what appeared on this PC last Tuesday* — without turning the
page into a database.

## What is kept

- One entry per change the page already displays: area (autorun, scheduled task, driver), the key already built for the
  digest (`category|location|name`), the label shown on screen, and whether it was added or removed.
- No commands, file contents, credentials, or activity beyond the persistence item itself.
- At most **2,000 entries**, retained **90 days**. `ChangeLedger` also drops the same change repeating within one hour,
  so a live refresh cannot flood the file; a distinct change later is recorded again.

## Where

`%LOCALAPPDATA%\DownpourNext\state\change-ledger.v1.json`

The page writes only when a scan actually produced changes. The session digest above the history line remains the
authority for "since the previous scan"; the file is the durable view.

## Failure behaviour

| Situation | What happens |
| --- | --- |
| First run | No file; the line says nothing is recorded yet. |
| Corrupt or unreadable file | History starts empty and the line names the problem. The page keeps working. |
| Save fails (disk, permissions) | The write is reported, not thrown: "could not be saved; the digest above is still correct". Entries already added stay in memory for the session. |

A save writes `change-ledger.v1.json.tmp` and replaces the real file with one move, so a crash during a save leaves the
previous complete history rather than a torn one. Appends are serialized by a semaphore and run off the UI thread.

## Files

- `src/Downpour.Core/ChangeLedger.cs` — bounds, dedupe window, retention, JSON round-trip (pre-existing).
- `src/Downpour.Core/ChangeLedgerStore.cs` — durable file, atomic replace, load/save failure reporting.
- `src/Downpour.Desktop/Pages/PersistencePage.xaml(.cs)` — appends each scan's ranked changes and renders the history line.
- `tests/Downpour.Tests/ChangeLedgerStoreTests.cs` — reopen, hourly dedupe, corrupt-file recovery, failed save.

Not verified by hand: the history line was not viewed in a running build, and no restart was performed to observe the
file being reloaded.

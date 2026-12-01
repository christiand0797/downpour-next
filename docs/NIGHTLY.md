# Release channels and the nightly task

Downpour Next ships on two channels from the same commit:

| Channel | Tag | Audience | Published by |
| --- | --- | --- | --- |
| Stable | `v0.1.45` | Latest release | `tools/release/Cut-Release.ps1` |
| Nightly | `nightly-20261128` | Prerelease, never Latest | `tools/release/Invoke-Nightly.ps1` |

Both channels build the same portable x64 package and pass the same gates. A nightly is a verified
build of `main`; it is not a different code path and it is never promoted to Latest automatically.
Promotion is a stable cut from the same commit, so the artifacts people are told to trust always
come from `Cut-Release.ps1`.

## What the nightly does

1. Refuses a dirty tree, a non-`main` branch, or a clone whose `origin` is not
   `christiand0797/downpour-next`.
2. `git fetch origin main` and `merge --ff-only`. A diverged clone fails; nothing is discarded.
3. Skips when `HEAD` is the commit the previous nightly already published (unless `-Force`).
4. Runs `Build-Portable.ps1`: restore, Release build, full test suite, five published executables.
5. Runs `Package-Portable.ps1`: verifies every executable reports the built commit, writes the
   CycloneDX SBOM, the file manifest and the archive, then re-opens the archive and re-hashes every
   entry.
6. Runs `Test-Portable.ps1`: every route in `capabilities.json` opens, answers telemetry and closes
   with its owned service, the YARA helper scans a benign fixture, and the native window starts
   maximized, restores, resizes and closes gracefully. A second launch uses
   `--visuals-fullscreen` and must open the borderless overlay before closing cleanly. This gate needs
   an elevated shell: each launch starts the administrator-requesting Release desktop.
7. Publishes `nightly-YYYYMMDD` as a **prerelease** at that exact commit, then compares the uploaded
   asset digests with the local files.
8. Deletes nightly releases older than seven days (tags included). Stable releases are never touched.
9. Writes `artifacts/nightly/<date>-report.md` with the commit, test count, digests and the next
   queued `WORK_QUEUE.json` tasks.

A failed test gate is rerun once, in full, against the same binaries. The first attempt's failing
tests are named in the log, the report and the release notes, and a failure that repeats stops the
nightly. This exists because the first build in a fresh clone can miss the suite's own wall-clock
budgets (the 200,000-domain index and the ten-second pipe connects) while Windows Defender scans two
gigabytes of new binaries: the first run of this task failed five timing tests and all five passed in
one second once the clone was warm. It is not a way past a real regression, and `-NoTestRetry`
disables it.

A failure stops at the failing gate and leaves the previous nightly and the stable release in place.
The log is `artifacts/nightly/logs/nightly-<date>.log`; `artifacts/nightly/state.json` records the
last commit, tag and result.

## Signing

`-SigningKeyPath` is optional on `Cut-Release.ps1`, `Invoke-Nightly.ps1` and `Package-Portable.ps1`.
When present, `sign-release.ps1` signs `release-manifest.json` with an RSA-3072-or-stronger key
before the archive is written. The signature travels inside the package, is listed in the checksum
file and is uploaded as a release asset. The key is read from the path you name, verified against
its own public half, and never copied, printed or committed. The executables remain unsigned by
Authenticode either way, and the evidence file records `signed: false` when no key is supplied.

Verified on 2026-12-01 against the 0.1.44 stage with an ephemeral RSA-3072 key: `Package-Portable.ps1`
wrote `release-manifest.json.sig` next to the manifest, put it inside the archive, listed it in the
checksum file, recorded `signed: true` with its digest in the evidence, and the package README describes
the package as signed. The signature verified against the key, and a single flipped manifest byte was
rejected. The signed test package, its ephemeral key and its evidence were deleted afterwards, and the
stage was repackaged unsigned so its manifest, README and archive describe the same contents.

## What it does not do

The schedule keeps the build, test, package, smoke and release loop running daily; it does not write
new features by itself. Code changes still come from a reviewed commit on `main`, and the nightly
ships them only after every gate passes. That is deliberate: an unattended process that edits its own
detection logic or action broker would be a supply-chain risk with no reviewer.

## Privileges

Three of the steps have a privilege requirement, and each one fails with an explanation instead of a
raw access error:

- **Nightly and stable runs need an elevated shell** because the packaged smoke starts the Release
desktop, which carries `requireAdministrator`. The scheduled task is registered at `Highest` for that
reason; running `Invoke-Nightly.ps1 -NoPublish -SkipSmoke` or `Cut-Release.ps1 -NoPublish -SkipSmoke` is
the deliberate way to work unelevated. `-SkipSmoke` without `-NoPublish` is refused: an unverified
package is never tagged or published.
- **Registering or removing the scheduled task needs an elevated shell** (the task runs at `Highest`),
  but `-WhatIf` previews registration without touching Task Scheduler and works unelevated.
- **A publishing run needs `gh` on PATH and authenticated, and `HEAD` equal to `origin/main`.**
  `-NoPublish` drops both requirements and never advances `state.json`, so the next scheduled run
  still treats the commit as unpublished.

## Setup

```powershell
# Once: shallow clone of main at %USERPROFILE%\DownpourNext, then register the task.
pwsh ./tools/release/Register-NightlyTask.ps1 -Bootstrap

# Inspect it.
Get-ScheduledTask -TaskName DownpourNightly
Get-ScheduledTaskInfo -TaskName DownpourNightly

# Run it now instead of waiting for 03:30.
Start-ScheduledTask -TaskName DownpourNightly

# Preview registration without touching Task Scheduler.
pwsh ./tools/release/Register-NightlyTask.ps1 -WhatIf

# Remove it.
pwsh ./tools/release/Register-NightlyTask.ps1 -Unregister
```

The task runs as the signed-in user at **highest** privilege, only while that user is logged on. The
elevation is required rather than incidental: the portable desktop is the Release build, which embeds
`app.admin.manifest` (`requireAdministrator`) because the Cooling tab talks to PawnIO, so a limited
task would stop at a UAC prompt nobody is there to answer at 03:30. Registering the task elevated is
what lets the smoke run unattended; it does not touch any service or system setting. The task still
runs as that same user, so `gh` uses their own credential store and no token is stored in the task,
the repository or the package. The interactive logon is also what makes the native window smoke
meaningful. The task starts when the machine was unavailable at the scheduled time
(`-StartWhenAvailable`), keeps running on battery, and is limited to two hours.

Registering or removing it therefore needs an elevated PowerShell. `-WhatIf` previews the command
without contacting Task Scheduler and works unelevated.

The dedicated clone matters: the agent worktree this tooling is developed in is temporary, and a
scheduled task pointing into it would fail silently after cleanup. `-RepoPath` can point anywhere
that is a clone of `downpour-next` on `main`.

## Manual use

```powershell
# Normal nightly, honouring the unchanged-HEAD skip.
pwsh ./tools/release/Invoke-Nightly.ps1

# Rebuild and republish today's nightly even without new commits.
pwsh ./tools/release/Invoke-Nightly.ps1 -Force

# Local build and smoke only; no GitHub release.
pwsh ./tools/release/Invoke-Nightly.ps1 -NoPublish -Force

# Build and package only, on an unelevated shell (the smoke needs elevation).
pwsh ./tools/release/Invoke-Nightly.ps1 -NoPublish -SkipSmoke

# Sign the manifest from an offline key while building locally.
pwsh ./tools/release/Invoke-Nightly.ps1 -NoPublish -Force -SigningKeyPath D:\keys\downpour-release.pem

# Keep more history.
pwsh ./tools/release/Invoke-Nightly.ps1 -KeepDays 30
```

## Cutting a stable release

```powershell
# Notes are generated from commit subjects when docs/RELEASE_<version>.md is absent; review, then run.
pwsh ./tools/release/Cut-Release.ps1 -Version 0.1.45

# Package and smoke without pushing or publishing.
pwsh ./tools/release/Cut-Release.ps1 -Version 0.1.45 -NoPublish

# Preflight and notes preview; writes and commits nothing.
pwsh ./tools/release/Cut-Release.ps1 -Version 0.1.45 -DryRun
```

`Cut-Release.ps1` refuses a dirty tree, an existing tag (local or remote) and a non-`main` branch
unless `-KeepWorktree` is explicit. It also checks elevation in preflight, because the packaged smoke
launches the administrator-requesting desktop: a release that cannot be smoked must fail before it
writes notes, bumps the version or creates a commit with no tag. It commits the version bump and
notes, builds from that commit, packages, smokes, tags, pushes the commit and tag, publishes as
Latest, and verifies the uploaded digests. If any gate fails, nothing is pushed and nothing is
published. `-SkipSmoke` is for inspecting a local package with `-NoPublish`, not for cutting a release.

A gate that fails after the release commit does not wedge the cut: re-running the same version resumes
from the existing `Release v<version>` commit instead of failing on an empty commit. If a failed push
left a local tag behind, the refusal names the `git tag -d v<version>` that clears it.

## Reusable pieces

- `Package-Portable.ps1` — manifest, optional manifest signature, SBOM, archive verification,
  checksums, evidence JSON.
- `Test-Portable.ps1` — packaged route sweep, YARA helper, native window smoke and visuals overlay.
  `-Display 2` checks that the overlay lands off the primary monitor instead of silently staying on it.
- `sign-release.ps1` — detached RSA signature for a release manifest, with a self-test.
- `tools/ci/run-gates.ps1` — restore/build/test/replay gate for a plain build (no packaging).

The old `artifacts/v<version>-package.ps1` copies were the same logic with a version pasted in; they
are no longer needed and are not part of the repository.

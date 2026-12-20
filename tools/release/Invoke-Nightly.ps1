#Requires -Version 7.0
<#
.SYNOPSIS
    Builds, verifies and publishes a nightly prerelease from main when there is new work to ship.

.DESCRIPTION
    Designed for Windows Task Scheduler (see Register-NightlyTask.ps1), but safe to run by hand.

        1. Refuse a dirty tree, a non-main branch or a repository that is not downpour-next.
        2. Fetch and fast-forward main. A diverged clone fails instead of discarding anything.
        3. Skip when HEAD is the commit the last nightly already published, unless -Force.
        4. Build-Portable.ps1, then Package-Portable.ps1 with the nightly-YYYYMMDD label.
        5. Test-Portable.ps1 (every route, YARA helper, native window).
        6. Publish prerelease nightly-YYYYMMDD at the built commit, never marked Latest.
        7. Delete nightly releases older than -KeepDays.
        8. Record state and write artifacts\nightly\<date>-report.md, including the next queued
           WORK_QUEUE tasks, so the morning starts with a real list instead of a guess.

    A publishing run also requires gh (authenticated) and HEAD to equal origin/main, so a release tag can
    never point at an unpushed commit; -NoPublish skips both checks and never advances the published state.
    The packaged smoke needs an elevated shell because the Release desktop requests administrator rights
    (the scheduled task registers at highest privilege), and that is checked before the build starts.

    A failed step leaves the previous nightly and the stable release untouched. Logs and reports live
    under artifacts\nightly\, which is gitignored.

.PARAMETER RepoPath
    Repository to build. Defaults to this script's repository. The scheduled task points it at a
    dedicated clone so a worktree being cleaned up cannot break the schedule.

.PARAMETER Date
    Nightly label date (yyyyMMdd). Defaults to today.

.PARAMETER KeepDays
    Delete nightly releases older than this many days. Defaults to 7; 0 keeps everything.

.PARAMETER Force
    Rebuild and republish even when HEAD matches the last published nightly.

.PARAMETER SkipBuild
    Reuse the existing published folder (must already match HEAD).

.PARAMETER SkipSmoke
    Skip the packaged smoke. Not recommended.

.PARAMETER NoTestRetry
    Fail on the first failing test run. By default a failed test gate is rerun once in full and the
    first attempt's failures are recorded; a failure that repeats still stops the nightly.

.PARAMETER NoPublish
    Build, package and smoke locally without creating a GitHub release.

.EXAMPLE
    pwsh ./tools/release/Invoke-Nightly.ps1

.EXAMPLE
    pwsh ./tools/release/Invoke-Nightly.ps1 -RepoPath "$env:USERPROFILE\DownpourNext" -Force
#>
[CmdletBinding()]
param(
    [string]$RepoPath,
    [string]$Date = (Get-Date -Format 'yyyyMMdd'),
    [int]$KeepDays = 7,
    [switch]$Force,
    [switch]$SkipBuild,
    [switch]$SkipSmoke,
    [switch]$NoTestRetry,
    [switch]$NoPublish,
    [string]$SigningKeyPath
)

$ErrorActionPreference = 'Stop'
$env:GIT_TERMINAL_PROMPT = '0'
# Unattended builds have no console to notice a wedged build server. Node reuse and the shared
# Roslyn compiler server have both stalled here; MSBuild reads these environment names as
# properties, so the child Build-Portable.ps1 inherits them.
$env:MSBUILDDISABLENODEREUSE = '1'
$env:UseSharedCompilation = 'false'

$scriptRepo = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$repo = if ($RepoPath) { (Resolve-Path -LiteralPath $RepoPath).Path } else { $scriptRepo }
$githubRepo = 'christiand0797/downpour-next'
$remoteUrl = "https://github.com/$githubRepo.git"
$tag = "nightly-$Date"

$artifacts = Join-Path $repo 'artifacts'
$nightlyDir = Join-Path $artifacts 'nightly'
$logDir = Join-Path $nightlyDir 'logs'
[IO.Directory]::CreateDirectory($logDir) | Out-Null
$logPath = Join-Path $logDir ("nightly-$Date-" + (Get-Date -Format 'HHmmss') + '.log')
$statePath = Join-Path $nightlyDir 'state.json'
$reportPath = Join-Path $nightlyDir "$Date-report.md"

$state = [ordered]@{
    lastCommit = $null
    lastTag    = $null
    lastRunUtc = $null
    lastResult = 'never'
    lastError  = $null
}

function Write-Log {
    param([string]$Message)
    $line = "[$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')] $Message"
    Write-Host $line
    Add-Content -LiteralPath $logPath -Value $line
}

function Fail {
    param([string]$Message)
    Write-Log "FAILED: $Message"
    $state.lastRunUtc = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
    $state.lastResult = 'failed'
    $state.lastError = $Message
    $state | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $statePath -Encoding utf8
    exit 1
}

function Test-Elevated {
    $principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Invoke-Git {
    param([string[]]$Arguments)
    $output = & git -C $repo @Arguments
    if ($LASTEXITCODE -ne 0) { Fail ("git " + ($Arguments -join ' ') + " failed with exit code $LASTEXITCODE") }
    return $output
}

function Get-TestCount {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return 0 }
    $text = Get-Content -LiteralPath $Path -Raw
    $matches = [regex]::Matches($text, 'Passed:\s+(\d+),\s+Skipped:')
    if ($matches.Count -eq 0) { return 0 }
    return [int]$matches[$matches.Count - 1].Groups[1].Value
}

# Load the previous state before any preflight can call Fail. Fail rewrites state.json, and a failed
# preflight must not erase the last published commit (that would make the next run rebuild and republish it).
if (Test-Path -LiteralPath $statePath) {
    try {
        $previous = Get-Content -LiteralPath $statePath -Raw | ConvertFrom-Json
        if ($previous.lastCommit) { $state.lastCommit = [string]$previous.lastCommit }
        if ($previous.lastTag) { $state.lastTag = [string]$previous.lastTag }
    } catch {
        Write-Log "Ignoring unreadable state file: $($_.Exception.Message)"
    }
}

Write-Log "Downpour Next nightly $Date starting in $repo"

# --- Preflight and sync ----------------------------------------------------

if (-not (Test-Path -LiteralPath (Join-Path $repo 'Downpour.slnx'))) { Fail "Not a Downpour repository: $repo" }
if (-not (Get-Command git -ErrorAction SilentlyContinue)) { Fail 'git is not on PATH.' }
if (-not $NoPublish) {
    if (-not (Get-Command gh -ErrorAction SilentlyContinue)) {
        Fail 'The GitHub CLI (gh) is not on PATH and this run would publish. Pass -NoPublish for a local run.'
    }
    & gh auth status *> $null
    if ($LASTEXITCODE -ne 0) { Fail 'gh is not authenticated and this run would publish. Run gh auth login, or pass -NoPublish.' }
}
if ($SkipSmoke -and -not $NoPublish) {
    Fail '-SkipSmoke cannot publish: a nightly without the packaged smoke is not a verified build. Add -NoPublish, or run the smoke.'
}
if (-not $SkipSmoke -and -not (Test-Elevated)) {
    Fail ('The packaged smoke launches the Release desktop, which embeds a requireAdministrator manifest, so ' +
        'it would stop at a UAC prompt nobody is there to answer. Run the nightly from an elevated PowerShell ' +
        '(the scheduled task registers at highest privilege), or pass -SkipSmoke for a build-only run.')
}

$origin = (& git -C $repo remote get-url origin 2>$null)
if ($LASTEXITCODE -ne 0 -or -not $origin -or $origin -notmatch 'downpour-next') {
    Fail "The repository's origin does not point at downpour-next: $origin"
}

$branch = (& git -C $repo rev-parse --abbrev-ref HEAD).Trim()
if ($branch -ne 'main') { Fail "The nightly builds main; HEAD is on '$branch'." }

$dirty = @(& git -C $repo status --porcelain)
if ($dirty.Count -gt 0) {
    Fail ("The nightly clone has uncommitted changes and will not discard them.`n" + ($dirty -join "`n"))
}

Write-Log 'Fetching origin/main'
& git -C $repo fetch --prune origin main | Out-Null
if ($LASTEXITCODE -ne 0) { Fail 'git fetch failed.' }
& git -C $repo merge --ff-only origin/main | Out-Null
if ($LASTEXITCODE -ne 0) { Fail 'main has diverged from origin/main; the nightly does not merge or rebase automatically.' }

$head = (& git -C $repo rev-parse HEAD).Trim()
$shortHead = $head.Substring(0, 12)
Write-Log "HEAD is $shortHead"

if (-not $NoPublish) {
    $originHead = (& git -C $repo rev-parse origin/main).Trim()
    if ($LASTEXITCODE -ne 0 -or $originHead -ne $head) {
        Fail "HEAD $shortHead is not origin/main; a published nightly must point at a pushed commit. Push main or pass -NoPublish."
    }
}

if ($state.lastCommit -eq $head -and -not $Force) {
    Write-Log "Skipping: $shortHead is already the last published nightly ($($state.lastTag))."
    $state.lastRunUtc = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
    $state.lastResult = 'skipped-no-changes'
    $state | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $statePath -Encoding utf8
    Get-Content -LiteralPath $statePath -Raw | Write-Host
    exit 0
}

# --- Build -----------------------------------------------------------------

$buildLog = Join-Path $logDir "build-$Date.log"
$retryLog = Join-Path $logDir "test-retry-$Date.log"
$testCount = 0
$firstAttemptFailures = @()
$testRetryUsed = $false
if ($SkipBuild) {
    Write-Log 'Skipping the build (-SkipBuild).'
} else {
    Write-Log "Building (log: $buildLog)"
    & pwsh -NoProfile -File (Join-Path $repo 'Build-Portable.ps1') -Configuration Release *>&1 |
        Tee-Object -FilePath $buildLog | ForEach-Object { Add-Content -LiteralPath $logPath -Value $_ }
    if ($LASTEXITCODE -ne 0) {
        $failureText = if (Test-Path -LiteralPath $buildLog) { Get-Content -LiteralPath $buildLog -Raw } else { '' }
        $failureMatch = [regex]::Match($failureText, 'Failed!\s+-\s+Failed:\s+(\d+),\s+Passed:\s+(\d+)')
        if (-not $failureMatch.Success) {
            Fail "Build-Portable.ps1 failed before the test gate. See $buildLog"
        }
        $firstAttemptFailures = @(
            [regex]::Matches($failureText, '\[xUnit\.net[^\]]*\]\s+(\S+)\s+\[FAIL\]') |
                ForEach-Object { $_.Groups[1].Value } |
                Sort-Object -Unique
        )
        $firstLine = ($failureText -split "`n" | Where-Object { $_ -match 'Failed!\s+-\s+Failed:' } | Select-Object -Last 1).Trim()
        if ($NoTestRetry) { Fail "The test gate failed and -NoTestRetry is set: $firstLine" }
        Write-Log "Test gate failed on attempt 1: $firstLine"
        Write-Log ('Failing tests: ' + ($firstAttemptFailures -join ', '))
        Write-Log 'Rerunning the full suite once against the same binaries (a cold clone can miss its timing budgets).'

        & dotnet test (Join-Path $repo 'Downpour.slnx') -c Release --no-build --no-restore --nologo `
            --blame-hang-timeout 10m *>&1 |
            Tee-Object -FilePath $retryLog | ForEach-Object { Add-Content -LiteralPath $logPath -Value $_ }
        if ($LASTEXITCODE -ne 0) {
            $retryText = Get-Content -LiteralPath $retryLog -Raw
            $retryFailures = @(
                [regex]::Matches($retryText, '\[xUnit\.net[^\]]*\]\s+(\S+)\s+\[FAIL\]') |
                    ForEach-Object { $_.Groups[1].Value } |
                    Sort-Object -Unique
            )
            Fail ('The test gate failed twice. First attempt: ' + ($firstAttemptFailures -join ', ') +
                '. Rerun: ' + ($retryFailures -join ', '))
        }
        $testCount = Get-TestCount -Path $retryLog
        if ($testCount -le 0) { Fail "The retry log has no passing test count. See $retryLog" }
        $testRetryUsed = $true
        Write-Log "Retry passed with $testCount tests. Republishing without the test gate."

        & pwsh -NoProfile -File (Join-Path $repo 'Build-Portable.ps1') -Configuration Release -SkipTests *>&1 |
            Tee-Object -FilePath (Join-Path $logDir "publish-$Date.log") |
            ForEach-Object { Add-Content -LiteralPath $logPath -Value $_ }
        if ($LASTEXITCODE -ne 0) { Fail "The publish after the retry failed with exit code $LASTEXITCODE" }
    } else {
        $testCount = Get-TestCount -Path $buildLog
        if ($testCount -le 0) { Fail "The build log has no passing test count. See $buildLog" }
        Write-Log "Release tests passed: $testCount"
    }
}

$buildProps = Get-Content -LiteralPath (Join-Path $repo 'Directory.Build.props') -Raw
if ($buildProps -notmatch '<Version>(\d+\.\d+\.\d+)</Version>') {
    Fail 'Directory.Build.props <Version> must be major.minor.patch; assembly and file versions are derived from it.'
}
$version = $matches[1]

# --- Package ---------------------------------------------------------------

Write-Log "Packaging as nightly-$Date"
$packageArguments = @('-Version', $version, '-Commit', $head, '-TestCount', $testCount, '-Label', "nightly-$Date", '-AllowExistingArchive')
if ($SigningKeyPath) { $packageArguments += @('-SigningKeyPath', $SigningKeyPath) }
$packageOutput = & pwsh -NoProfile -File (Join-Path $repo 'tools/release/Package-Portable.ps1') @packageArguments *>&1
$packageOutput | ForEach-Object { Write-Host $_; Add-Content -LiteralPath $logPath -Value $_ }
if ($LASTEXITCODE -ne 0) { Fail "Packaging failed with exit code $LASTEXITCODE" }

$evidencePath = Join-Path $artifacts "vnightly-$Date-evidence.json"
if (-not (Test-Path -LiteralPath $evidencePath)) { Fail "Package evidence was not written: $evidencePath" }
$evidence = Get-Content -LiteralPath $evidencePath -Raw | ConvertFrom-Json
if ($evidence.sourceCommit -ne $head) { Fail 'The package evidence names a different commit.' }
$releaseAssets = @(
    @{ name = (Split-Path -Leaf $evidence.zip); path = [string]$evidence.zip },
    @{ name = (Split-Path -Leaf $evidence.sbom); path = [string]$evidence.sbom },
    @{ name = (Split-Path -Leaf $evidence.sums); path = [string]$evidence.sums }
)
if ($evidence.signed) {
    if (-not $evidence.signature) { Fail 'The package evidence says it is signed but names no signature file.' }
    $releaseAssets += @{ name = (Split-Path -Leaf $evidence.signature); path = [string]$evidence.signature }
}
$releasePaths = @($releaseAssets | ForEach-Object { $_.path })

# --- Smoke -----------------------------------------------------------------

if ($SkipSmoke) {
    Write-Log 'Skipping the packaged smoke (-SkipSmoke).'
} else {
    Write-Log 'Running the packaged route, scanner and window smoke'
    & pwsh -NoProfile -File (Join-Path $repo 'tools/release/Test-Portable.ps1') `
        -Version $version -Label "nightly-$Date" -PackagePath (Join-Path $artifacts "DownpourNext-win-x64-$version") *>&1 |
        ForEach-Object { Write-Host $_; Add-Content -LiteralPath $logPath -Value $_ }
    if ($LASTEXITCODE -ne 0) { Fail "Packaged smoke failed with exit code $LASTEXITCODE" }
}

# --- Notes and publish -----------------------------------------------------

$commits = @(& git -C $repo log --no-merges --since='36 hours ago' --pretty=format:'- %s' HEAD)
if ($commits.Count -eq 0) { $commits = @('- No non-merge commits in the last 36 hours.') }

$notesPath = Join-Path $nightlyDir "$Date-notes.md"
$validation = if ($testCount -gt 0) { "$testCount Release tests passed" } else { 'the existing build was reused' }
$retrySentence = if ($testRetryUsed) {
    "A first test attempt failed (``$($firstAttemptFailures -join '``, ``')``); the full suite was rerun once and passed."
} else {
    ''
}
$smokeSentence = if ($SkipSmoke) {
    '- The packaged smoke was skipped (-SkipSmoke); this build is not release-verified.'
} else {
    '- Every packaged route, the YARA helper and the native window smoke passed.'
}
$notes = @"
# Downpour Next nightly $Date

Prerelease built from ``main`` at ``$head``.

## Commits in the last 36 hours

$($commits -join "`n")

## Validation

- Release build and $validation.
$retrySentence
$smokeSentence
- $(if ($evidence.signed) { 'release-manifest.json is signed with the offline release key; the executables are not Authenticode-signed.' } else { 'Unsigned portable package.' }) This is a prerelease, not the latest stable build.

Full history: https://github.com/$githubRepo/compare/$($state.lastCommit ?? 'main')...$head
"@

if ($NoPublish) {
    Write-Log 'Not publishing (-NoPublish); the local package and evidence are complete.'
} else {
    $createRelease = $true
    $existing = & gh release view $tag -R $githubRepo --json tagName,targetCommitish 2>$null
    if ($LASTEXITCODE -eq 0) {
        $existingRelease = $existing | ConvertFrom-Json
        if ($existingRelease.targetCommitish -eq $head) {
            # Same commit: replace the assets and notes in place, so a failed upload cannot leave the day
            # without a release. Only a release pointing at another commit has to be recreated.
            $createRelease = $false
            Write-Log "Release $tag already points at $shortHead; replacing its assets and notes"
            & gh release upload $tag -R $githubRepo --clobber @releasePaths
            if ($LASTEXITCODE -ne 0) { Fail "gh release upload failed with exit code $LASTEXITCODE" }
            & gh release edit $tag -R $githubRepo --notes-file $notesPath
            if ($LASTEXITCODE -ne 0) { Fail "gh release edit failed with exit code $LASTEXITCODE" }
        } else {
            # Uploading over a release whose tag is on another commit would leave the tag behind while the
            # new assets describe this one. Recreate it so the tag, target and notes move together.
            Write-Log "Release $tag points at $($existingRelease.targetCommitish); replacing it with a release at $shortHead"
            & gh release delete $tag -R $githubRepo --yes --cleanup-tag | Out-Null
            if ($LASTEXITCODE -ne 0) { Fail "Could not remove the previous $tag release; nothing was uploaded." }
        }
    }
    if ($createRelease) {
        Write-Log "Creating prerelease $tag at $shortHead"
        & gh release create $tag -R $githubRepo --title "Downpour Next nightly $Date" `
            --notes-file $notesPath --prerelease --target $head @releasePaths
        if ($LASTEXITCODE -ne 0) { Fail "gh release create failed with exit code $LASTEXITCODE" }
    }

    Write-Log 'Verifying the published release and its assets'
    $releaseJson = & gh release view $tag -R $githubRepo --json assets,targetCommitish
    if ($LASTEXITCODE -ne 0) { Fail 'Could not read the published release.' }
    $release = $releaseJson | ConvertFrom-Json
    if ($release.targetCommitish -ne $head) {
        Fail "Nightly $tag points at $($release.targetCommitish), not $head."
    }
    $remoteAssets = $release.assets
    foreach ($local in $releaseAssets) {
        $remote = $remoteAssets | Where-Object { $_.name -eq $local.name }
        if (-not $remote) { Fail "Published release is missing asset $($local.name)" }
        $localHash = (Get-FileHash -LiteralPath $local.path -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($remote.digest) {
            if ($remote.digest -ne "sha256:$localHash") {
                Fail "Uploaded digest mismatch for $($local.name): $($remote.digest) != sha256:$localHash"
            }
        } elseif ([int64]$remote.size -ne (Get-Item -LiteralPath $local.path).Length) {
            Fail "Uploaded size mismatch for $($local.name)"
        }
    }
    Write-Log 'Uploaded assets match the local files.'

    if ($KeepDays -gt 0) {
        Write-Log "Pruning nightly releases older than $KeepDays days"
        $cutoff = [DateTime]::UtcNow.AddDays(-$KeepDays)
        $releases = & gh release list -R $githubRepo --limit 200 --json tagName,createdAt | ConvertFrom-Json
        foreach ($release in $releases) {
            if ($release.tagName -notmatch '^nightly-\d{8}$') { continue }
            if ([DateTime]$release.createdAt -ge $cutoff) { continue }
            Write-Log "Deleting old nightly $($release.tagName)"
            & gh release delete $release.tagName -R $githubRepo --yes --cleanup-tag | Out-Null
        }
    }
}

# --- Report ----------------------------------------------------------------

$queue = @()
$queuePath = Join-Path $repo 'WORK_QUEUE.json'
if (Test-Path -LiteralPath $queuePath) {
    $queueData = Get-Content -LiteralPath $queuePath -Raw | ConvertFrom-Json
    $queue = @($queueData.tasks | Where-Object { $_.status -eq 'queued' } | Select-Object -First 5)
}
$queueLines = if ($queue.Count -gt 0) {
    ($queue | ForEach-Object { "- ``$($_.id)`` $($_.title) ($($_.priority))" }) -join "`n"
} else {
    '- The queue has no queued tasks; choose the next enhancement in TODO.md.'
}

$report = @"
# Nightly $Date

- Result: **passed**
- Commit: ``$head``
- Version: $version
- Tests: $testCount$(if ($testRetryUsed) { " (passed on rerun; first attempt failed: $($firstAttemptFailures -join ', '))" })
- Archive: ``$(Split-Path -Leaf $evidence.zip)`` ($($evidence.zipBytes) bytes)
- SHA-256: ``$($evidence.zipSha256)``
- Release: $(if ($NoPublish) { 'not published (-NoPublish)' } else { "https://github.com/$githubRepo/releases/tag/$tag" })

## Next queued work

$queueLines

Logs: ``$logPath``
"@
[IO.File]::WriteAllText($reportPath, $report + [Environment]::NewLine)

# A local-only run must not look like a published nightly, or the next scheduled run would skip this commit.
if (-not $NoPublish) {
    $state.lastCommit = $head
    $state.lastTag = $tag
}
$state.lastRunUtc = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
$state.lastResult = 'passed'
$state.lastError = $null
$state | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $statePath -Encoding utf8

Write-Log "Nightly $Date passed. Report: $reportPath"
exit 0

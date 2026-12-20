<#
.SYNOPSIS
    Runs the repository's release gates without GitHub-hosted runners.

.DESCRIPTION
    Restores, builds and tests the solution, then optionally runs the tracked package-layout smoke
    against an existing portable folder. Exits non-zero at the first failing gate so a self-hosted workflow fails
    exactly where a person would stop.

.PARAMETER Configuration
    Build configuration. Release is the release gate; Debug is accepted for quick checks.

.PARAMETER SkipBuild
    Reuse the current build output.

.PARAMETER SkipTests
    Skip the test gate (not recommended for a release).

.PARAMETER PackagePath
    Portable folder to smoke-test. When omitted, packaging is not exercised.

.EXAMPLE
    pwsh ./tools/ci/run-gates.ps1 -Configuration Release

.EXAMPLE
    pwsh ./tools/ci/run-gates.ps1 -PackagePath artifacts/DownpourNext-win-x64-0.1.44
#>
[CmdletBinding()]
param(
    [ValidateSet('Debug', 'Release')]
    [string]$Configuration = 'Release',
    [switch]$SkipBuild,
    [switch]$SkipTests,
    [string]$PackagePath,
    [string]$SmokeScript
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
Push-Location $root
try {
    if (-not $SkipBuild) {
        Write-Output "==> Restore"
        dotnet restore Downpour.slnx
        if ($LASTEXITCODE -ne 0) { throw "dotnet restore failed with exit code $LASTEXITCODE" }

        Write-Output "==> Build ($Configuration)"
        dotnet build Downpour.slnx -c $Configuration --no-restore -v:m
        if ($LASTEXITCODE -ne 0) { throw "dotnet build failed with exit code $LASTEXITCODE" }
    }

    Write-Output '==> Native import pins'
    $importCheck = Join-Path $root 'tools/ci/harden-dllimports.py'
    $pyLauncher = Get-Command py -ErrorAction SilentlyContinue
    $python = Get-Command python -ErrorAction SilentlyContinue
    if ((Test-Path -LiteralPath $importCheck) -and ($pyLauncher -or $python)) {
        if ($pyLauncher) { & $pyLauncher.Source -3 $importCheck --check }
        else { & $python.Source $importCheck --check }
        if ($LASTEXITCODE -ne 0) { throw "Unpinned native imports found; run py -3 tools/ci/harden-dllimports.py (exit $LASTEXITCODE)" }
    }
    else {
        Write-Output '    Import pin check skipped (python or the check script is unavailable).'
    }

    if (-not $SkipTests) {
        Write-Output "==> Test ($Configuration)"
        dotnet test Downpour.slnx -c $Configuration --no-build
        if ($LASTEXITCODE -ne 0) { throw "dotnet test failed with exit code $LASTEXITCODE" }

        Write-Output '==> Alert replay gate'
        dotnet test Downpour.slnx -c $Configuration --no-build --filter "FullyQualifiedName~AlertReplayGateTests"
        if ($LASTEXITCODE -ne 0) { throw "Alert replay gate failed with exit code $LASTEXITCODE" }
    }

    if ($PackagePath) {
        $package = Resolve-Path -LiteralPath $PackagePath
        $smoke = if ($SmokeScript) { Resolve-Path -LiteralPath $SmokeScript } else { Join-Path $root 'tools/ci/smoke-package.ps1' }
        Write-Output "==> Package smoke ($package)"
        & pwsh -NoProfile -File $smoke -PackagePath $package
        if ($LASTEXITCODE -ne 0) { throw "Packaged smoke failed with exit code $LASTEXITCODE" }
    }

    Write-Output 'All requested gates passed.'
}
finally { Pop-Location }

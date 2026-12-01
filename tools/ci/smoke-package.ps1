#Requires -Version 5.1
<#
.SYNOPSIS
    Validates the layout and executables of a portable Downpour Next package.

.DESCRIPTION
    This is the clean-checkout package gate used by tools/ci/run-gates.ps1. It reads only the
    package named by -PackagePath and never starts the desktop or touches the host's firewall,
    service or settings. A missing, empty or wrong-architecture file fails the gate.

.PARAMETER PackagePath
    Portable package folder produced by Build-Portable.ps1.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$PackagePath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$package = (Resolve-Path -LiteralPath $PackagePath).ProviderPath
if (-not (Test-Path -LiteralPath $package -PathType Container)) {
    throw "Package path is not a folder: $package"
}

$expected = @(
    'Downpour.Desktop.exe',
    'service\Downpour.Service.exe',
    'service\scanner\Downpour.Scanner.exe',
    'update-helper\Downpour.UpdateHelper.exe',
    'fixer\Downpour.Fixer.exe',
    'Start-Downpour-Next.cmd',
    'Start-Downpour-Next.bat'
)
foreach ($relative in $expected) {
    $file = Join-Path $package $relative
    if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { throw "Package is missing $relative" }
    if ((Get-Item -LiteralPath $file).Length -eq 0) { throw "Package file is empty: $relative" }
}

$launcher = Join-Path $package 'Start-Downpour-Next.cmd'
if (-not (Select-String -LiteralPath $launcher -Pattern 'Downpour.Desktop.exe' -SimpleMatch -Quiet)) {
    throw 'Start-Downpour-Next.cmd does not launch Downpour.Desktop.exe.'
}

function Assert-PortableExecutable([string]$Relative) {
    $file = Join-Path $package $Relative
    $stream = [System.IO.File]::OpenRead($file)
    try {
        $reader = [System.IO.BinaryReader]::new($stream)
        if ($reader.ReadUInt16() -ne 0x5A4D) { throw "$Relative is not a PE image." }
        $stream.Position = 0x3C
        $peOffset = $reader.ReadInt32()
        $stream.Position = $peOffset
        if ($reader.ReadUInt32() -ne 0x00004550) { throw "$Relative has no PE signature." }
        $machine = $reader.ReadUInt16()
        if ($machine -ne 0x8664) { throw "$Relative is not an x64 image (machine 0x$($machine.ToString('X4')))." }
    }
    finally { $stream.Dispose() }
}

foreach ($relative in @('Downpour.Desktop.exe', 'service\Downpour.Service.exe', 'service\scanner\Downpour.Scanner.exe',
        'update-helper\Downpour.UpdateHelper.exe', 'fixer\Downpour.Fixer.exe')) {
    Assert-PortableExecutable $relative
}

Write-Output "Package smoke passed: $package"
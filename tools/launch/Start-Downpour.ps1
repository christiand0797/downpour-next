#Requires -Version 5.1
<#
.SYNOPSIS
    One-click launcher for a local Downpour Next build: starts the sensor service if it is not running, then opens the
    desktop on a route (Visuals by default, which starts the show by itself).

.DESCRIPTION
    Meant to be the target of a desktop shortcut (see New-DownpourShortcut.ps1), run by powershell.exe with a hidden
    window. It only starts the two executables this repository builds; it passes the desktop nothing but the
    allow-listed --open-route / --display / --visuals-fullscreen arguments, which the desktop validates again.

    The window opens on the display saved in Settings > Display (stored as the monitor's stable device path, so it
    survives Windows renumbering \\.\DISPLAYn). -Display overrides that for one launch with a 1-based index, counted
    left to right as Settings lists them.

.PARAMETER Route
    The route to open. Defaults to visuals.

.PARAMETER Display
    Optional 1-based display index for this launch only.

.PARAMETER Fullscreen
    Also open the borderless fullscreen Visuals overlay (Visuals route only). F11 or Esc closes it.

.PARAMETER Configuration
    Which local build to start. Defaults to Debug, which runs without an elevation prompt.
#>
[CmdletBinding()]
param(
    [ValidatePattern('^[a-z0-9-]{1,64}$')]
    [string]$Route = 'visuals',

    [ValidateRange(1, 16)]
    [int]$Display,

    [switch]$Fullscreen,

    [ValidateSet('Debug', 'Release')]
    [string]$Configuration = 'Debug'
)

$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$framework = 'net10.0-windows10.0.19041.0'
$desktop = Join-Path $root "src\Downpour.Desktop\bin\$Configuration\$framework\win-x64\Downpour.Desktop.exe"
$service = Join-Path $root "src\Downpour.Service\bin\$Configuration\$framework\Downpour.Service.exe"

function Show-LaunchError([string]$message) {
    Add-Type -AssemblyName PresentationFramework
    [System.Windows.MessageBox]::Show($message, 'Downpour Next', 'OK', 'Error') | Out-Null
    exit 1
}

if (-not (Test-Path -LiteralPath $desktop)) {
    Show-LaunchError "Downpour Next has not been built yet.`n`nExpected:`n$desktop`n`nRun 'dotnet build Downpour.slnx -c $Configuration' in`n$root"
}

# The desktop reads data from the local sensor service; start it once, hidden, unless one is already running.
if ((Test-Path -LiteralPath $service) -and -not (Get-Process -Name 'Downpour.Service' -ErrorAction SilentlyContinue)) {
    Start-Process -FilePath $service -WorkingDirectory (Split-Path $service) -WindowStyle Hidden
}

# A second desktop would only open a second window: bring the running one forward instead.
$running = Get-Process -Name 'Downpour.Desktop' -ErrorAction SilentlyContinue |
    Where-Object { $_.Path -and $_.Path -ieq $desktop } | Select-Object -First 1
if ($running) {
    Add-Type -Namespace DownpourLauncher -Name Win32 -MemberDefinition @'
[System.Runtime.InteropServices.DefaultDllImportSearchPaths(System.Runtime.InteropServices.DllImportSearchPath.System32)]
[System.Runtime.InteropServices.DllImport("user32.dll")] public static extern bool ShowWindow(System.IntPtr window, int command);
[System.Runtime.InteropServices.DefaultDllImportSearchPaths(System.Runtime.InteropServices.DllImportSearchPath.System32)]
[System.Runtime.InteropServices.DllImport("user32.dll")] public static extern bool SetForegroundWindow(System.IntPtr window);
'@
    if ($running.MainWindowHandle -ne [IntPtr]::Zero) {
        [DownpourLauncher.Win32]::ShowWindow($running.MainWindowHandle, 9) | Out-Null   # SW_RESTORE
        [DownpourLauncher.Win32]::SetForegroundWindow($running.MainWindowHandle) | Out-Null
        exit 0
    }
    # Hidden in the tray: the tray icon restores it; starting another copy would duplicate the window.
    Add-Type -AssemblyName PresentationFramework
    [System.Windows.MessageBox]::Show("Downpour Next is already running in the notification area.`n`nClick its tray icon to bring the window back.", 'Downpour Next', 'OK', 'Information') | Out-Null
    exit 0
}

$arguments = @('--open-route', $Route)
if ($Display) { $arguments += @('--display', [string]$Display) }
if ($Fullscreen -and $Route -eq 'visuals') { $arguments += '--visuals-fullscreen' }

# Normal is explicit so the window does not inherit this hidden launcher's show state.
Start-Process -FilePath $desktop -WorkingDirectory (Split-Path $desktop) -ArgumentList $arguments -WindowStyle Normal

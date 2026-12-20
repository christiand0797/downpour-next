# One-click launcher for a local build

`tools/launch` holds a desktop shortcut for running a **locally built** Downpour Next (the portable release has its
own `Start-Downpour-Next.bat`).

| File | Purpose |
| --- | --- |
| `Start-Downpour.ps1` | Starts `Downpour.Service` hidden if it is not already running, then opens `Downpour.Desktop` with `--open-route visuals` (the show starts by itself). A running desktop is brought forward instead of opening a second window. |
| `New-DownpourShortcut.ps1` | Writes `Downpour Next.lnk` to the current user's Desktop with the launcher icon and centres it on a chosen monitor. |
| `DownpourLauncher.ico` | Launcher icon (16-256 px): a neon storm drop with a lightning bolt. |

## Create or re-centre the shortcut

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File tools/launch/New-DownpourShortcut.ps1
```

- `-Monitor '*DELL*'` (default) picks the monitor by its EDID name from `WmiMonitorID`, so it is the right screen even
  after Windows renumbers `\\.\DISPLAYn`.
- `-Arguments '-Fullscreen'` makes the shortcut open the borderless Visuals overlay as well; `-Arguments '-Route dashboard'`
  opens another route.
- The icon is placed through the shell's `IFolderView.SelectAndPositionItems` on the desktop view. With
  **Auto arrange icons** on, Windows ignores positions; the script says so and the shortcut is still created.

## Launch options

`Start-Downpour.ps1 [-Route visuals] [-Display <1-16>] [-Fullscreen] [-Configuration Debug|Release]`

The desktop opens on the display saved in **Settings > Display**. That choice is stored as the monitor's
device-interface path (`\\?\DISPLAY#DELF135#…`), which survives renumbering; older saves that hold `\\.\DISPLAYn`
still match by name and are upgraded the next time Settings opens. `-Display` overrides it for one launch with an index
counted left to right. The Debug build runs without an elevation prompt; `-Configuration Release` uses the
`requireAdministrator` manifest and asks for elevation.

Only the two executables this repository builds are started, and the desktop receives nothing but its allow-listed
launch arguments, which it validates again (`DesktopLaunchOptions`).

## Known behaviour

A desktop started with a minimized show state (for example from some terminal hosts) is minimized at first paint and
the default **Minimize to tray** setting then hides it to the notification area. The launcher starts the desktop with
`-WindowStyle Normal` to avoid this; if the window seems missing, click the tray icon.

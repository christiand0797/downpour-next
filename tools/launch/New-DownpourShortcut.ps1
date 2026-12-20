#Requires -Version 5.1
<#
.SYNOPSIS
    Creates a "Downpour Next" desktop shortcut with the launcher icon and centres it on a chosen monitor.

.DESCRIPTION
    The shortcut runs Start-Downpour.ps1 through powershell.exe with a hidden window, so one click starts the sensor
    service (if needed) and opens the desktop on the Visuals route. The monitor is found by its EDID name
    (WmiMonitorID, e.g. "DELL E2422HN"), not by \\.\DISPLAYn, so it is the right screen even after Windows renumbers
    displays. The icon is placed with the shell's own IFolderView.SelectAndPositionItems on the desktop view. If the
    desktop has "Auto arrange icons" on, Windows ignores positions; the shortcut is still created and that is reported.

    Run it again at any time; it overwrites the shortcut and re-centres it. Nothing outside the current user's
    Desktop folder is changed.

.PARAMETER Monitor
    Wildcard matched against monitor names. Defaults to *DELL*.

.PARAMETER Name
    Shortcut name. Defaults to "Downpour Next".

.PARAMETER Arguments
    Extra arguments for Start-Downpour.ps1, e.g. "-Fullscreen".
#>
[CmdletBinding()]
param(
    [string]$Monitor = '*DELL*',
    [ValidatePattern('^[\w .-]{1,64}$')]
    [string]$Name = 'Downpour Next',
    [string]$Arguments = ''
)

$ErrorActionPreference = 'Stop'
$launcher = Join-Path $PSScriptRoot 'Start-Downpour.ps1'
$icon = Join-Path $PSScriptRoot 'DownpourLauncher.ico'
foreach ($required in $launcher, $icon) {
    if (-not (Test-Path -LiteralPath $required)) { throw "Missing $required" }
}

# 1. The shortcut itself.
$desktopFolder = [Environment]::GetFolderPath('Desktop')
$linkPath = Join-Path $desktopFolder "$Name.lnk"
$powershell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$shell = New-Object -ComObject WScript.Shell
$link = $shell.CreateShortcut($linkPath)
$link.TargetPath = $powershell
$link.Arguments = "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$launcher`" $Arguments".Trim()
$link.WorkingDirectory = $PSScriptRoot
$link.IconLocation = "$icon,0"
$link.Description = 'Start Downpour Next with Visuals'
$link.WindowStyle = 7   # minimized, so no console flashes before -WindowStyle Hidden applies
$link.Save()
[Runtime.InteropServices.Marshal]::ReleaseComObject($shell) | Out-Null
Write-Host "Shortcut: $linkPath"

# 2. Which monitor: EDID name -> hardware id (DELF135) -> the attached display whose interface path carries it.
$monitors = Get-CimInstance -Namespace root\wmi -ClassName WmiMonitorID -ErrorAction SilentlyContinue | ForEach-Object {
    [pscustomobject]@{
        Name     = -join ($_.UserFriendlyName | Where-Object { $_ } | ForEach-Object { [char]$_ })
        Hardware = ($_.InstanceName -split '\\')[1]
    }
}
$target = $monitors | Where-Object { $_.Name -like $Monitor } | Select-Object -First 1
if (-not $target) {
    Write-Warning "No monitor matches '$Monitor' (found: $(($monitors.Name) -join ', ')). The shortcut was created where Windows put it."
    exit 0
}

Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;

public static class DownpourDesktopIcon
{
    [StructLayout(LayoutKind.Sequential)] struct RECT { public int Left, Top, Right, Bottom; }
    [StructLayout(LayoutKind.Sequential)] public struct POINT { public int X, Y; }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct MONITORINFOEX { public int Size; public RECT Monitor; public RECT Work; public uint Flags;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)] public string Device; }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct DISPLAY_DEVICE { public int Size;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)] public string DeviceName;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)] public string DeviceString;
        public int StateFlags;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)] public string DeviceID;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)] public string DeviceKey; }

    delegate bool MonitorEnumProc(IntPtr monitor, IntPtr dc, IntPtr rect, IntPtr data);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)] [DllImport("user32.dll")]
    static extern bool SetProcessDpiAwarenessContext(IntPtr value);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)] [DllImport("user32.dll")]
    static extern bool EnumDisplayMonitors(IntPtr dc, IntPtr clip, MonitorEnumProc callback, IntPtr data);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)] [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    static extern bool GetMonitorInfo(IntPtr monitor, ref MONITORINFOEX info);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)] [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    static extern bool EnumDisplayDevices(string device, uint index, ref DISPLAY_DEVICE info, uint flags);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)] [DllImport("shell32.dll")]
    static extern int SHGetDesktopFolder(out IShellFolder folder);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)] [DllImport("ole32.dll")]
    static extern void CoTaskMemFree(IntPtr memory);

    [ComImport, Guid("000214E6-0000-0000-C000-000000000046"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    interface IShellFolder
    {
        [PreserveSig] int ParseDisplayName(IntPtr window, IntPtr bindContext, [MarshalAs(UnmanagedType.LPWStr)] string name,
            out uint eaten, out IntPtr pidl, ref uint attributes);
    }

    [ComImport, Guid("9BA05972-F6A8-11CF-A442-00A0C90A8F39")]
    class ShellWindowsClass { }

    // Only FindWindowSW is called; the earlier members hold their vtable slots.
    [ComImport, Guid("85CB6900-4D95-11CF-960C-0080C7F4EE85"), InterfaceType(ComInterfaceType.InterfaceIsDual)]
    interface IShellWindows
    {
        void Count(); void Item(); void NewEnum(); void Register(); void RegisterPending(); void Revoke();
        void OnNavigate(); void OnActivated();
        [return: MarshalAs(UnmanagedType.IDispatch)]
        object FindWindowSW([MarshalAs(UnmanagedType.Struct)] ref object location, [MarshalAs(UnmanagedType.Struct)] ref object root,
            int windowClass, out int window, int options);
    }

    [ComImport, Guid("6D5140C1-7436-11CE-8034-00AA006009FA"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    interface IServiceProvider
    {
        [PreserveSig] int QueryService(ref Guid service, ref Guid riid, [MarshalAs(UnmanagedType.IUnknown)] out object result);
    }

    [ComImport, Guid("000214E2-0000-0000-C000-000000000046"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    interface IShellBrowser
    {
        void GetWindow(out IntPtr window); void ContextSensitiveHelp(bool enter);
        void InsertMenusSB(IntPtr a, IntPtr b); void SetMenuSB(IntPtr a, IntPtr b, IntPtr c); void RemoveMenusSB(IntPtr a);
        void SetStatusTextSB(IntPtr a); void EnableModelessSB(bool a); void TranslateAcceleratorSB(IntPtr a, ushort b);
        void BrowseObject(IntPtr a, uint b); void GetViewStateStream(uint a, out IntPtr b); void GetControlWindow(uint a, out IntPtr b);
        void SendControlMsg(uint a, uint b, IntPtr c, IntPtr d, out IntPtr e);
        void QueryActiveShellView([MarshalAs(UnmanagedType.IUnknown)] out object view);
    }

    [ComImport, Guid("CDE725B0-CCC9-4519-917E-325D72FAB4CE"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    interface IFolderView
    {
        void GetCurrentViewMode(out uint mode); void SetCurrentViewMode(uint mode);
        void GetFolder(ref Guid riid, [MarshalAs(UnmanagedType.IUnknown)] out object folder);
        void Item(int index, out IntPtr pidl); void ItemCount(uint flags, out int count);
        void Items(uint flags, ref Guid riid, [MarshalAs(UnmanagedType.IUnknown)] out object items);
        void GetSelectionMarkedItem(out int index); void GetFocusedItem(out int index);
        void GetItemPosition(IntPtr pidl, out POINT point); void GetSpacing(out POINT point);
        void GetDefaultSpacing(out POINT point);
        [PreserveSig] int GetAutoArrange();
        void SelectItem(int index, uint flags);
        void SelectAndPositionItems(uint count, [MarshalAs(UnmanagedType.LPArray)] IntPtr[] pidls,
            [MarshalAs(UnmanagedType.LPArray)] POINT[] points, uint flags);
    }

    /// <summary>Work area of the attached display whose interface path contains the hardware id, in physical pixels.</summary>
    public static int[] FindWorkArea(string hardwareId)
    {
        SetProcessDpiAwarenessContext(new IntPtr(-4)); // per-monitor v2: the desktop view works in physical pixels
        int[] found = null;
        MonitorEnumProc callback = (monitor, dc, rect, data) =>
        {
            var info = new MONITORINFOEX { Size = Marshal.SizeOf(typeof(MONITORINFOEX)) };
            if (!GetMonitorInfo(monitor, ref info)) return true;
            for (uint index = 0; index < 8; index++)
            {
                var device = new DISPLAY_DEVICE { Size = Marshal.SizeOf(typeof(DISPLAY_DEVICE)) };
                if (!EnumDisplayDevices(info.Device, index, ref device, 1)) break; // EDD_GET_DEVICE_INTERFACE_NAME
                if (device.DeviceID != null && device.DeviceID.IndexOf("#" + hardwareId + "#", StringComparison.OrdinalIgnoreCase) >= 0)
                {
                    found = new[] { info.Work.Left, info.Work.Top, info.Work.Right, info.Work.Bottom };
                    return false;
                }
            }
            return true;
        };
        EnumDisplayMonitors(IntPtr.Zero, IntPtr.Zero, callback, IntPtr.Zero);
        GC.KeepAlive(callback);
        return found;
    }

    /// <summary>Moves a desktop item to the point; returns "auto-arrange" when Windows will ignore positions.</summary>
    public static string Position(string fileName, int x, int y)
    {
        var shellWindows = (IShellWindows)new ShellWindowsClass();
        object location = null, root = null;
        int window;
        // SWC_DESKTOP = 8, SWFO_NEEDDISPATCH = 1
        object desktop = shellWindows.FindWindowSW(ref location, ref root, 8, out window, 1);
        var provider = (IServiceProvider)desktop;
        var topLevelBrowser = new Guid("4C96BE40-915C-11CF-99D3-00AA004AE837");
        var browserId = typeof(IShellBrowser).GUID;
        object browserObject;
        Marshal.ThrowExceptionForHR(provider.QueryService(ref topLevelBrowser, ref browserId, out browserObject));
        object viewObject;
        ((IShellBrowser)browserObject).QueryActiveShellView(out viewObject);
        var view = (IFolderView)viewObject;

        IShellFolder folder;
        Marshal.ThrowExceptionForHR(SHGetDesktopFolder(out folder));
        uint eaten, attributes = 0;
        IntPtr pidl;
        Marshal.ThrowExceptionForHR(folder.ParseDisplayName(IntPtr.Zero, IntPtr.Zero, fileName, out eaten, out pidl, ref attributes));
        try
        {
            var autoArrange = view.GetAutoArrange() == 0;
            // SVSI_POSITIONITEM = 0x80
            view.SelectAndPositionItems(1, new[] { pidl }, new[] { new POINT { X = x, Y = y } }, 0x80);
            return autoArrange ? "auto-arrange" : "ok";
        }
        finally { CoTaskMemFree(pidl); }
    }
}
'@

$area = [DownpourDesktopIcon]::FindWorkArea($target.Hardware)
if (-not $area) {
    Write-Warning "'$($target.Name)' is not an active display right now. The shortcut was created where Windows put it."
    exit 0
}

# Centre the icon cell (about 76 x 86 px at 100% scale, scaled with the display) in that display's work area.
Start-Sleep -Milliseconds 800   # let Explorer add the new item to the desktop view first
$cellWidth = 76; $cellHeight = 86
$x = [int](($area[0] + $area[2]) / 2 - $cellWidth / 2)
$y = [int](($area[1] + $area[3]) / 2 - $cellHeight / 2)
$result = [DownpourDesktopIcon]::Position("$Name.lnk", $x, $y)
if ($result -eq 'auto-arrange') {
    Write-Warning "Desktop 'Auto arrange icons' is on, so Windows keeps the icon in its column. Turn it off (right-click the desktop > View) and run this again to centre it on $($target.Name)."
} else {
    Write-Host "Centred on $($target.Name) at ($x, $y)."
}

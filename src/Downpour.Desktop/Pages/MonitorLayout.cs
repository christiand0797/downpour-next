using System.Runtime.InteropServices;
using Downpour.Core;

namespace Downpour_Desktop.Pages;

/// <summary>
/// One attached display, in physical screen coordinates. <see cref="Device"/> is the GDI name (\\.\DISPLAY2), which
/// Windows renumbers when monitors reconnect; <see cref="MonitorPath"/> is the monitor's device-interface path, which
/// stays the same for the same monitor on the same port, and <see cref="Name"/> is its EDID name (DELL E2422HN).
/// </summary>
internal sealed record MonitorScreen(string Device, int X, int Y, int Width, int Height, bool Primary, string Name = "", string MonitorPath = "")
{
    /// <summary>The value Settings saves for this display: the stable monitor path when Windows reports one.</summary>
    public string Id => DisplayIdentity.PreferredId(Device, MonitorPath);
}

/// <summary>
/// Monitor enumeration for Settings and window placement. Win32's EnumDisplayMonitors is used instead of
/// DisplayArea.FindAll because the latter returns an empty list in this unpackaged host. QueryDisplayConfig adds each
/// monitor's EDID name and stable device path; when it fails the list still works by device name alone.
/// </summary>
internal static class MonitorLayout
{
    private const uint MonitorInfoPrimary = 1;

    public static IReadOnlyList<MonitorScreen> All()
    {
        var found = new List<MonitorScreen>();
        try
        {
            MonitorEnumProc callback = (monitor, _, _, _) =>
            {
                var info = new MonitorInfo { Size = Marshal.SizeOf<MonitorInfo>() };
                if (GetMonitorInfo(monitor, ref info))
                {
                    var work = info.Work;
                    found.Add(new MonitorScreen(
                        info.Device,
                        work.Left,
                        work.Top,
                        work.Width,
                        work.Height,
                        (info.Flags & MonitorInfoPrimary) != 0));
                }
                return true;
            };
            EnumDisplayMonitors(IntPtr.Zero, IntPtr.Zero, callback, IntPtr.Zero);
            GC.KeepAlive(callback);
        }
        catch
        {
            // No monitors listed means the pickers keep only their automatic entry; placement stays unchanged.
        }

        var targets = DisplayTargets.ByGdiName();
        return found
            .Select(screen => targets.TryGetValue(DisplayIdentity.DeviceKey(screen.Device), out var target)
                ? screen with { Name = target.Name, MonitorPath = target.Path }
                : screen)
            .OrderBy(screen => screen.X)
            .ThenBy(screen => screen.Y)
            .ToList();
    }

    /// <summary>The attached display a saved id refers to (stable path or legacy device name), or null.</summary>
    public static MonitorScreen? Find(string? saved) => Find(saved, All());

    public static MonitorScreen? Find(string? saved, IReadOnlyList<MonitorScreen> monitors)
    {
        var index = DisplayIdentity.FindIndex(
            saved,
            monitors.Select(screen => new DisplayIdentityCandidate(screen.Device, screen.MonitorPath)).ToList());
        return index >= 0 ? monitors[index] : null;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Rect
    {
        public int Left;
        public int Top;
        public int Right;
        public int Bottom;
        public int Width => Right - Left;
        public int Height => Bottom - Top;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct MonitorInfo
    {
        public int Size;
        public Rect Monitor;
        public Rect Work;
        public uint Flags;

        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)]
        public string Device;
    }

    private delegate bool MonitorEnumProc(IntPtr monitor, IntPtr dc, IntPtr rect, IntPtr data);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("user32.dll")]
    private static extern bool EnumDisplayMonitors(IntPtr dc, IntPtr clip, MonitorEnumProc callback, IntPtr data);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern bool GetMonitorInfo(IntPtr monitor, ref MonitorInfo info);
}

/// <summary>
/// Reads the active display paths with QueryDisplayConfig and maps each source's GDI name (DISPLAY2) to its monitor's
/// EDID friendly name and device-interface path. Read-only, bounded to a small number of paths, and any failure
/// returns an empty map so callers fall back to device names.
/// </summary>
internal static class DisplayTargets
{
    private const uint QdcOnlyActivePaths = 0x2;
    private const int ErrorSuccess = 0;
    private const int ErrorInsufficientBuffer = 122;
    private const uint GetSourceName = 1;
    private const uint GetTargetName = 2;
    private const int ModeInfoSize = 64;
    private const uint MaximumPaths = 64;

    internal readonly record struct Target(string Name, string Path);

    public static Dictionary<string, Target> ByGdiName()
    {
        var map = new Dictionary<string, Target>(StringComparer.OrdinalIgnoreCase);
        try
        {
            for (var attempt = 0; attempt < 3; attempt++)
            {
                if (GetDisplayConfigBufferSizes(QdcOnlyActivePaths, out var pathCount, out var modeCount) != ErrorSuccess) return map;
                if (pathCount == 0 || pathCount > MaximumPaths || modeCount > MaximumPaths * 2) return map;

                var paths = new PathInfo[pathCount];
                var modes = Marshal.AllocHGlobal((int)(Math.Max(modeCount, 1) * ModeInfoSize));
                try
                {
                    var status = QueryDisplayConfig(QdcOnlyActivePaths, ref pathCount, paths, ref modeCount, modes, IntPtr.Zero);
                    if (status == ErrorInsufficientBuffer) continue;
                    if (status != ErrorSuccess) return map;
                }
                finally
                {
                    Marshal.FreeHGlobal(modes);
                }

                for (var index = 0; index < pathCount && index < paths.Length; index++)
                {
                    var path = paths[index];
                    var source = new SourceDeviceName
                    {
                        Header = new DeviceInfoHeader
                        {
                            Type = GetSourceName,
                            Size = (uint)Marshal.SizeOf<SourceDeviceName>(),
                            AdapterId = path.Source.AdapterId,
                            Id = path.Source.Id,
                        },
                    };
                    if (DisplayConfigGetDeviceInfo(ref source) != ErrorSuccess) continue;

                    var target = new TargetDeviceName
                    {
                        Header = new DeviceInfoHeader
                        {
                            Type = GetTargetName,
                            Size = (uint)Marshal.SizeOf<TargetDeviceName>(),
                            AdapterId = path.Target.AdapterId,
                            Id = path.Target.Id,
                        },
                    };
                    if (DisplayConfigGetDeviceInfo(ref target) != ErrorSuccess) continue;

                    var key = DisplayIdentity.DeviceKey(source.ViewGdiDeviceName);
                    // A cloned source drives several monitors; the first one names it.
                    if (key.Length > 0 && !map.ContainsKey(key))
                        map[key] = new Target(Clean(target.MonitorFriendlyDeviceName, 64), Clean(target.MonitorDevicePath, 128));
                }
                return map;
            }
        }
        catch
        {
            // Names are a convenience; device names alone still place the window.
        }
        return map;
    }

    private static string Clean(string? value, int limit) =>
        string.IsNullOrWhiteSpace(value)
            ? ""
            : new string(value.Where(character => !char.IsControl(character)).Take(limit).ToArray()).Trim();

    [StructLayout(LayoutKind.Sequential)]
    private struct Luid
    {
        public uint LowPart;
        public int HighPart;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct PathSourceInfo
    {
        public Luid AdapterId;
        public uint Id;
        public uint ModeInfoIndex;
        public uint StatusFlags;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct PathTargetInfo
    {
        public Luid AdapterId;
        public uint Id;
        public uint ModeInfoIndex;
        public uint OutputTechnology;
        public uint Rotation;
        public uint Scaling;
        public uint RefreshNumerator;
        public uint RefreshDenominator;
        public uint ScanLineOrdering;
        public int TargetAvailable;
        public uint StatusFlags;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct PathInfo
    {
        public PathSourceInfo Source;
        public PathTargetInfo Target;
        public uint Flags;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct DeviceInfoHeader
    {
        public uint Type;
        public uint Size;
        public Luid AdapterId;
        public uint Id;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct SourceDeviceName
    {
        public DeviceInfoHeader Header;

        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)]
        public string ViewGdiDeviceName;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct TargetDeviceName
    {
        public DeviceInfoHeader Header;
        public uint Flags;
        public uint OutputTechnology;
        public ushort EdidManufactureId;
        public ushort EdidProductCodeId;
        public uint ConnectorInstance;

        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 64)]
        public string MonitorFriendlyDeviceName;

        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)]
        public string MonitorDevicePath;
    }

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("user32.dll")]
    private static extern int GetDisplayConfigBufferSizes(uint flags, out uint pathCount, out uint modeCount);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("user32.dll")]
    private static extern int QueryDisplayConfig(
        uint flags,
        ref uint pathCount,
        [Out] PathInfo[] paths,
        ref uint modeCount,
        IntPtr modes,
        IntPtr topologyId);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern int DisplayConfigGetDeviceInfo(ref SourceDeviceName request);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern int DisplayConfigGetDeviceInfo(ref TargetDeviceName request);
}

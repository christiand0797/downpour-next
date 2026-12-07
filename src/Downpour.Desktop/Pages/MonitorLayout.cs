using System.Runtime.InteropServices;

namespace Downpour_Desktop.Pages;

/// <summary>One attached display, in physical screen coordinates, with its Windows device name as the saved id.</summary>
internal sealed record MonitorScreen(string Device, int X, int Y, int Width, int Height, bool Primary);

/// <summary>
/// Monitor enumeration for Settings and window placement. Win32's EnumDisplayMonitors is used instead of
/// DisplayArea.FindAll because the latter returns an empty list in this unpackaged host. The device name
/// (\\.\DISPLAY2) is stable for a connected monitor and is what the saved preference stores.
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
        return found.OrderBy(screen => screen.X).ThenBy(screen => screen.Y).ToList();
    }

    public static MonitorScreen? Find(string? device)
    {
        if (string.IsNullOrWhiteSpace(device)) return null;
        var wanted = Key(device);
        return All().FirstOrDefault(screen => string.Equals(Key(screen.Device), wanted, StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>Compares the monitor name (DISPLAY8), ignoring the path prefix or any reformatting of it.</summary>
    private static string Key(string? device)
    {
        if (string.IsNullOrWhiteSpace(device)) return "";
        var trimmed = device.Trim();
        var slash = trimmed.LastIndexOf('\\');
        return slash >= 0 ? trimmed[(slash + 1)..] : trimmed;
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

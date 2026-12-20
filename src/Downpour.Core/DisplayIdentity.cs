namespace Downpour.Core;

/// <summary>One attached display as the matcher sees it: its GDI device name and, when Windows reports one, its monitor
/// device-interface path.</summary>
public readonly record struct DisplayIdentityCandidate(string DeviceName, string? MonitorPath);

/// <summary>
/// Matches a saved display choice against the displays attached now. A choice is saved as the monitor's
/// device-interface path (<c>\\?\DISPLAY#DELF135#5&amp;42e27f4&amp;0&amp;UID192770#{e6f07b5f-…}</c>) when Windows reports
/// one, because the GDI device name (<c>\\.\DISPLAY2</c>) is renumbered whenever monitors are reconnected or the driver
/// restarts. Older saves hold only the device name and still match by it. Matching is pure and bounded so it can be
/// tested without a monitor.
/// </summary>
public static class DisplayIdentity
{
    private const string InterfacePathPrefix = @"\\?\";

    /// <summary>The value to save for a display: its stable monitor path when known, otherwise its device name.</summary>
    public static string PreferredId(string deviceName, string? monitorPath) =>
        IsMonitorPath(monitorPath) ? monitorPath!.Trim() : (deviceName ?? "").Trim();

    /// <summary>True for a monitor device-interface path rather than a GDI device name.</summary>
    public static bool IsMonitorPath(string? value) =>
        !string.IsNullOrWhiteSpace(value) && value.Trim().StartsWith(InterfacePathPrefix, StringComparison.Ordinal) &&
        HardwareId(value).Length > 0;

    /// <summary>
    /// The index of the display a saved id refers to, or -1. A saved monitor path matches the same path first; if that
    /// exact connection is gone (the cable moved to another port, which changes the instance segment), it matches the
    /// one attached monitor with the same hardware id, and nothing when that model is attached more than once. A saved
    /// device name matches by its trailing name (DISPLAY2), ignoring the path prefix.
    /// </summary>
    public static int FindIndex(string? saved, IReadOnlyList<DisplayIdentityCandidate> displays)
    {
        if (string.IsNullOrWhiteSpace(saved) || displays.Count == 0) return -1;
        var wanted = saved.Trim();

        if (IsMonitorPath(wanted))
        {
            for (var index = 0; index < displays.Count; index++)
            {
                if (string.Equals(displays[index].MonitorPath?.Trim(), wanted, StringComparison.OrdinalIgnoreCase))
                    return index;
            }

            var hardware = HardwareId(wanted);
            var found = -1;
            for (var index = 0; index < displays.Count; index++)
            {
                if (!string.Equals(HardwareId(displays[index].MonitorPath), hardware, StringComparison.OrdinalIgnoreCase)) continue;
                if (found >= 0) return -1;
                found = index;
            }
            return found;
        }

        var name = DeviceKey(wanted);
        for (var index = 0; index < displays.Count; index++)
        {
            if (string.Equals(DeviceKey(displays[index].DeviceName), name, StringComparison.OrdinalIgnoreCase))
                return index;
        }
        return -1;
    }

    /// <summary>The model segment of a monitor path (DELF135 in <c>\\?\DISPLAY#DELF135#…</c>), or empty.</summary>
    public static string HardwareId(string? monitorPath)
    {
        if (string.IsNullOrWhiteSpace(monitorPath)) return "";
        var trimmed = monitorPath.Trim();
        if (!trimmed.StartsWith(InterfacePathPrefix, StringComparison.Ordinal)) return "";
        var segments = trimmed.Split('#');
        return segments.Length >= 3 ? segments[1].Trim() : "";
    }

    /// <summary>The monitor name (DISPLAY8) of a GDI device name, ignoring the path prefix or any reformatting.</summary>
    public static string DeviceKey(string? deviceName)
    {
        if (string.IsNullOrWhiteSpace(deviceName)) return "";
        var trimmed = deviceName.Trim();
        var slash = trimmed.LastIndexOf('\\');
        return slash >= 0 ? trimmed[(slash + 1)..] : trimmed;
    }
}

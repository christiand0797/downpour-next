using System;
using System.IO;

namespace Downpour_Desktop.Cooling;

/// <summary>
/// Diagnostics for the cooling path. Hardware failures (a driver that is not installed, a token
/// without elevation) otherwise surface only as zeros, so the reason is written next to the app's
/// other temporary logs.
/// </summary>
internal static class CoolingLog
{
    private static readonly string LogPath =
        Path.Combine(Path.GetTempPath(), "Downpour-cooling.log");

    /// <summary>
    /// Drives every motherboard header down and back up, logging the tachometer response. Opt-in so
    /// a normal run never spins fans for diagnostics.
    /// </summary>
    public static bool DiagnosticMode =>
        Environment.GetEnvironmentVariable("FANCONTROL_DIAG") == "1";

    public static void Log(string message)
    {
        try
        {
            File.AppendAllText(LogPath, $"{DateTime.Now:HH:mm:ss.fff} {message}{Environment.NewLine}");
        }
        catch (Exception)
        {
            // Diagnostics must never break fan control.
        }
    }
}

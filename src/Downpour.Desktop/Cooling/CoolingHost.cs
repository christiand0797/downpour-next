using System;

namespace Downpour_Desktop.Cooling;

/// <summary>
/// Owns the single hardware session behind the Cooling tab. The sampling loop keeps running after
/// the tab is left, so curves and manual speeds stay enforced while the user is elsewhere in
/// Downpour, and it is released when the window closes.
/// </summary>
public static class CoolingHost
{
    private static FanService? _fans;

    public static FanService Fans
    {
        get
        {
            if (_fans is null)
            {
                CoolingLog.Log("Cooling: opening the hardware session");
                _fans = new FanService();
                _fans.Start();
            }

            return _fans;
        }
    }

    /// <summary>Stops sampling and (per the saved preference) hands every fan back to the firmware.</summary>
    public static void Shutdown()
    {
        FanService? fans = _fans;
        _fans = null;
        fans?.Shutdown();
    }
}

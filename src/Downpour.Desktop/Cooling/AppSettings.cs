namespace Downpour_Desktop.Cooling;

public sealed class AppSettings
{
    /// <summary>Hand the fans back to the BIOS firmware when the app closes.</summary>
    public bool RestoreBiosOnExit { get; set; } = true;

    /// <summary>Speed used when a curve's temperature source stops reporting (fail-safe).</summary>
    public double SafetyPercent { get; set; } = 100;

    public List<ChannelSetting> Channels { get; set; } = new();
}

public sealed class ChannelSetting
{
    public string Key { get; set; } = string.Empty;

    public FanMode Mode { get; set; } = FanMode.Bios;

    public double ManualPercent { get; set; } = 50;

    public string? TempSourceKey { get; set; }

    public List<CurvePoint> Points { get; set; } = new();
}

namespace Downpour_Desktop.Pages;

/// <summary>One pickable display. An empty id means the documented automatic behavior.</summary>
internal sealed record DisplayChoice(string Id, string Label);

/// <summary>
/// Lists the displays attached to this PC for Settings. The saved id is the Windows monitor device name
/// (\\.\DISPLAY2), which is checked again when the window or overlay opens; a monitor that is no longer attached is
/// kept visible in the list so the choice is explained rather than silently rewritten.
/// </summary>
internal static class DisplayChoices
{
    public const string AutomaticWindowLabel = "Automatic (Windows chooses)";
    public const string FollowWindowLabel = "Same display as the Downpour window";

    public static IReadOnlyList<DisplayChoice> ForWindow(string savedId) => Build(AutomaticWindowLabel, savedId);

    public static IReadOnlyList<DisplayChoice> ForVisuals(string savedId) => Build(FollowWindowLabel, savedId);

    /// <summary>The saved monitor, or null when the automatic behavior applies or the monitor is gone.</summary>
    public static MonitorScreen? Monitor(string? savedId) => MonitorLayout.Find(savedId);

    private static List<DisplayChoice> Build(string automaticLabel, string savedId)
    {
        var choices = new List<DisplayChoice> { new("", automaticLabel) };
        var monitors = MonitorLayout.All();

        for (var index = 0; index < monitors.Count; index++)
        {
            var monitor = monitors[index];
            var primary = monitor.Primary ? " · primary" : "";
            choices.Add(new DisplayChoice(
                monitor.Device,
                $"Display {index + 1} — {monitor.Width}×{monitor.Height}{primary}"));
        }

        if (savedId.Length > 0 && !choices.Any(choice => string.Equals(choice.Id, savedId, StringComparison.OrdinalIgnoreCase)))
            choices.Add(new DisplayChoice(savedId, "Saved display — not connected"));
        return choices;
    }
}

namespace Downpour_Desktop.Pages;

/// <summary>One pickable display. An empty id means the documented automatic behavior.</summary>
internal sealed record DisplayChoice(string Id, string Label);

/// <summary>
/// Lists the displays attached to this PC for Settings. A choice saves the monitor's stable device path when Windows
/// reports one (the \\.\DISPLAYn name is renumbered when monitors reconnect); older saves hold the device name and still
/// match. The saved id is checked again when the window or overlay opens; a monitor that is no longer attached is kept
/// visible in the list so the choice is explained rather than silently rewritten.
/// </summary>
internal static class DisplayChoices
{
    public const string AutomaticWindowLabel = "Automatic (Windows chooses)";
    public const string FollowWindowLabel = "Same display as the Downpour window";
    public const string DisconnectedLabel = "Saved display — not connected";

    public static IReadOnlyList<DisplayChoice> ForWindow(string savedId) => Build(AutomaticWindowLabel, savedId, MonitorLayout.All());

    public static IReadOnlyList<DisplayChoice> ForVisuals(string savedId) => Build(FollowWindowLabel, savedId, MonitorLayout.All());

    /// <summary>The saved monitor, or null when the automatic behavior applies or the monitor is gone.</summary>
    public static MonitorScreen? Monitor(string? savedId) => MonitorLayout.Find(savedId);

    /// <summary>
    /// The entry to show as selected for a saved id: the exact entry, or the attached monitor a legacy device name or a
    /// moved cable still identifies, or the "not connected" entry. Never throws, so a mismatched save cannot break
    /// Settings.
    /// </summary>
    public static DisplayChoice Selected(IReadOnlyList<DisplayChoice> choices, string savedId)
    {
        var exact = choices.FirstOrDefault(choice => string.Equals(choice.Id, savedId, StringComparison.OrdinalIgnoreCase));
        if (exact is not null) return exact;
        var monitor = Monitor(savedId);
        return (monitor is null ? null : choices.FirstOrDefault(choice => string.Equals(choice.Id, monitor.Id, StringComparison.OrdinalIgnoreCase)))
            ?? choices[0];
    }

    /// <summary>Describes a display for a label: "DELL E2422HN · 1920×1080 · primary".</summary>
    public static string Describe(MonitorScreen monitor)
    {
        var name = monitor.Name.Length > 0 ? $"{monitor.Name} · " : "";
        var primary = monitor.Primary ? " · primary" : "";
        return $"{name}{monitor.Width}×{monitor.Height}{primary}";
    }

    private static List<DisplayChoice> Build(string automaticLabel, string savedId, IReadOnlyList<MonitorScreen> monitors)
    {
        var choices = new List<DisplayChoice> { new("", automaticLabel) };
        for (var index = 0; index < monitors.Count; index++)
            choices.Add(new DisplayChoice(monitors[index].Id, $"Display {index + 1} — {Describe(monitors[index])}"));

        if (savedId.Length > 0 && MonitorLayout.Find(savedId, monitors) is null)
            choices.Add(new DisplayChoice(savedId, DisconnectedLabel));
        return choices;
    }
}

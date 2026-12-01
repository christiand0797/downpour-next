namespace Downpour.Core;

/// <summary>
/// One-shot handoff from a shortcut (the Dashboard's START VISUALS button) to the Visuals page.
/// Requests expire so a navigation that never completes cannot start the show on a later visit.
/// </summary>
public static class VisualsStartRequest
{
    private static readonly object Gate = new();
    private static bool _pending;
    private static DateTimeOffset _requestedAt;

    internal static TimeSpan Lifetime { get; set; } = TimeSpan.FromSeconds(5);

    /// <summary>Replaceable for deterministic tests; production uses the wall clock.</summary>
    internal static Func<DateTimeOffset> Clock { get; set; } = static () => DateTimeOffset.UtcNow;

    public static void Request()
    {
        lock (Gate)
        {
            _pending = true;
            _requestedAt = Clock();
        }
    }

    public static bool Consume()
    {
        lock (Gate)
        {
            bool pending = _pending && Clock() - _requestedAt <= Lifetime;
            _pending = false;
            return pending;
        }
    }

    public static void Clear()
    {
        lock (Gate) _pending = false;
    }
}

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

    public static void Request()
    {
        lock (Gate)
        {
            _pending = true;
            _requestedAt = DateTimeOffset.UtcNow;
        }
    }

    public static bool Consume()
    {
        lock (Gate)
        {
            bool pending = _pending && DateTimeOffset.UtcNow - _requestedAt <= Lifetime;
            _pending = false;
            return pending;
        }
    }

    public static void Clear()
    {
        lock (Gate) _pending = false;
    }
}

using System.Collections.Concurrent;
using Downpour.Core;

namespace Downpour_Desktop;

/// <summary>
/// Keeps the last few refresh durations for each page so a slow route is reported with a number instead of a guess.
/// Bounded on both axes: at most 32 pages, at most 64 samples each. Measurement never changes when a page refreshes.
/// </summary>
public static class RefreshTelemetry
{
    private const int MaximumRoutes = 32;
    private const int SamplesPerRoute = 64;

    private static readonly ConcurrentDictionary<string, ConcurrentQueue<TimeSpan>> Samples = new(StringComparer.Ordinal);

    public static void Record(string route, TimeSpan duration)
    {
        if (string.IsNullOrWhiteSpace(route) || duration < TimeSpan.Zero) return;
        if (Samples.Count >= MaximumRoutes && !Samples.ContainsKey(route)) return;
        var queue = Samples.GetOrAdd(route, _ => new ConcurrentQueue<TimeSpan>());
        queue.Enqueue(duration);
        while (queue.Count > SamplesPerRoute && queue.TryDequeue(out _)) { }
    }

    public static IReadOnlyList<RouteBudget> Snapshot() =>
        RefreshBudget.Evaluate(Samples.SelectMany(pair => pair.Value.Select(duration => new RefreshSample(pair.Key, duration))));
}

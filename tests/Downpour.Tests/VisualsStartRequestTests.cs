using Downpour.Core;

namespace Downpour.Tests;

public sealed class VisualsStartRequestTests
{
    [Fact]
    public void RequestedStartIsConsumedOnce()
    {
        VisualsStartRequest.Clear();
        VisualsStartRequest.Request();
        Assert.True(VisualsStartRequest.Consume());
        Assert.False(VisualsStartRequest.Consume());
    }

    [Fact]
    public void ClearedRequestDoesNotStart()
    {
        VisualsStartRequest.Request();
        VisualsStartRequest.Clear();
        Assert.False(VisualsStartRequest.Consume());
    }

    [Fact]
    public void ExpiredRequestDoesNotStart()
    {
        Func<DateTimeOffset> original = VisualsStartRequest.Clock;
        DateTimeOffset now = new(2026, 12, 1, 12, 0, 0, TimeSpan.Zero);
        try
        {
            VisualsStartRequest.Clock = () => now;
            VisualsStartRequest.Request();
            now = now.AddSeconds(6);
            Assert.False(VisualsStartRequest.Consume());
        }
        finally
        {
            VisualsStartRequest.Clock = original;
        }
    }
}

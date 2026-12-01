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
        TimeSpan original = VisualsStartRequest.Lifetime;
        try
        {
            VisualsStartRequest.Lifetime = TimeSpan.Zero;
            VisualsStartRequest.Request();
            Thread.Sleep(5);
            Assert.False(VisualsStartRequest.Consume());
        }
        finally
        {
            VisualsStartRequest.Lifetime = original;
        }
    }
}

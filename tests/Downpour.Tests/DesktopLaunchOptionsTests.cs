using Downpour.Core;

namespace Downpour.Tests;

public sealed class DesktopLaunchOptionsTests
{
    private static DesktopLaunchOptions Parse(params string[] arguments) =>
        DesktopLaunchOptions.Parse(new[] { @"C:\Downpour\Downpour.Desktop.exe" }.Concat(arguments).ToArray());

    [Fact]
    public void NoArgumentsStartsNormally()
    {
        var options = DesktopLaunchOptions.Parse(new[] { @"C:\Downpour\Downpour.Desktop.exe" });

        Assert.Same(DesktopLaunchOptions.None, options);
        Assert.Null(options.RouteId);
    }

    [Fact]
    public void ARouteIsAccepted()
    {
        var options = Parse("--open-route", "possible-threats");

        Assert.Equal("possible-threats", options.RouteId);
        Assert.Null(options.DisplayIndex);
        Assert.False(options.VisualsFullscreen);
    }

    [Fact]
    public void VisualsCanAskForTheFullscreenOverlay()
    {
        var options = Parse("--open-route", "visuals", "--visuals-fullscreen");

        Assert.Equal("visuals", options.RouteId);
        Assert.True(options.VisualsFullscreen);
    }

    [Fact]
    public void TheFullscreenOverlayIsVisualsOnly()
    {
        var options = Parse("--open-route", "dashboard", "--visuals-fullscreen");

        Assert.Equal("dashboard", options.RouteId);
        Assert.False(options.VisualsFullscreen);
    }

    [Fact]
    public void ADisplayIsAcceptedWithARoute()
    {
        var options = Parse("--open-route", "visuals", "--display", "2", "--visuals-fullscreen");

        Assert.Equal("visuals", options.RouteId);
        Assert.Equal(2, options.DisplayIndex);
        Assert.True(options.VisualsFullscreen);
    }

    [Theory]
    [InlineData("0")]
    [InlineData("17")]
    [InlineData("-1")]
    [InlineData("two")]
    [InlineData("+1")]
    public void ADisplayOutsideTheBoundedRangeIsRejected(string display)
    {
        Assert.Same(DesktopLaunchOptions.None, Parse("--open-route", "visuals", "--display", display));
    }

    [Theory]
    [InlineData("")]
    [InlineData(@"..\..\Windows\System32")]
    [InlineData("visuals;calc")]
    [InlineData("visuals extra")]
    public void AnUnsafeOrOversizedRouteIsRejected(string route)
    {
        Assert.Same(DesktopLaunchOptions.None, Parse("--open-route", route));
    }

    [Fact]
    public void AnUnknownArgumentDiscardsTheWholeRequest()
    {
        Assert.Same(DesktopLaunchOptions.None, Parse("--open-route", "visuals", "--shutdown"));
    }

    [Fact]
    public void ADuplicatedRouteIsRejected()
    {
        Assert.Same(DesktopLaunchOptions.None, Parse("--open-route", "visuals", "--open-route", "dashboard"));
    }

    [Fact]
    public void ARouteWithoutAValueIsRejected()
    {
        Assert.Same(DesktopLaunchOptions.None, Parse("--open-route"));
    }

    [Fact]
    public void AnOverlongRouteIsRejected()
    {
        Assert.Same(DesktopLaunchOptions.None, Parse("--open-route", new string('a', 65)));
    }
}

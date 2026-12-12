using Downpour.Core;

namespace Downpour.Tests;

public sealed class DisplayIdentityTests
{
    private const string DellOnPortA = @"\\?\DISPLAY#DELF135#5&42e27f4&0&UID192770#{e6f07b5f-ee97-4a90-b076-33f57bf4eaa7}";
    private const string DellOnPortB = @"\\?\DISPLAY#DELF135#5&42e27f4&0&UID4353#{e6f07b5f-ee97-4a90-b076-33f57bf4eaa7}";
    private const string Vizio = @"\\?\DISPLAY#VIZ1004#5&42e27f4&0&UID192768#{e6f07b5f-ee97-4a90-b076-33f57bf4eaa7}";

    private static readonly DisplayIdentityCandidate[] TwoDisplays =
    [
        new(@"\\.\DISPLAY1", Vizio),
        new(@"\\.\DISPLAY2", DellOnPortA),
    ];

    [Fact]
    public void PreferredIdIsTheStablePathWhenWindowsReportsOne()
    {
        Assert.Equal(DellOnPortA, DisplayIdentity.PreferredId(@"\\.\DISPLAY2", DellOnPortA));
        Assert.Equal(@"\\.\DISPLAY2", DisplayIdentity.PreferredId(@"\\.\DISPLAY2", ""));
        Assert.Equal(@"\\.\DISPLAY2", DisplayIdentity.PreferredId(@"\\.\DISPLAY2", null));
        Assert.Equal(@"\\.\DISPLAY2", DisplayIdentity.PreferredId(@"\\.\DISPLAY2", "not a path"));
    }

    [Fact]
    public void SavedPathSurvivesDeviceRenumbering()
    {
        // Saved while the Dell was DISPLAY8; Windows now calls it DISPLAY2.
        var renumbered = new DisplayIdentityCandidate[] { new(@"\\.\DISPLAY1", Vizio), new(@"\\.\DISPLAY2", DellOnPortA) };
        Assert.Equal(1, DisplayIdentity.FindIndex(DellOnPortA, renumbered));
    }

    [Fact]
    public void SavedPathMatchesCaseInsensitivelyAndIgnoresSurroundingSpace()
    {
        Assert.Equal(1, DisplayIdentity.FindIndex("  " + DellOnPortA.ToLowerInvariant() + " ", TwoDisplays));
    }

    [Fact]
    public void MovedCableMatchesTheOnlyMonitorOfThatModel()
    {
        var moved = new DisplayIdentityCandidate[] { new(@"\\.\DISPLAY1", Vizio), new(@"\\.\DISPLAY3", DellOnPortB) };
        Assert.Equal(1, DisplayIdentity.FindIndex(DellOnPortA, moved));
    }

    [Fact]
    public void TwoMonitorsOfTheSameModelAreNotGuessedBetween()
    {
        var twins = new DisplayIdentityCandidate[] { new(@"\\.\DISPLAY1", DellOnPortB), new(@"\\.\DISPLAY3", DellOnPortB.Replace("UID4353", "UID9")) };
        Assert.Equal(-1, DisplayIdentity.FindIndex(DellOnPortA, twins));
    }

    [Fact]
    public void ExactPathWinsEvenWhenTheModelIsAttachedTwice()
    {
        var twins = new DisplayIdentityCandidate[] { new(@"\\.\DISPLAY1", DellOnPortB), new(@"\\.\DISPLAY3", DellOnPortA) };
        Assert.Equal(1, DisplayIdentity.FindIndex(DellOnPortA, twins));
    }

    [Fact]
    public void LegacyDeviceNameStillMatchesByName()
    {
        Assert.Equal(1, DisplayIdentity.FindIndex(@"\\.\DISPLAY2", TwoDisplays));
        Assert.Equal(1, DisplayIdentity.FindIndex("display2", TwoDisplays));
        Assert.Equal(-1, DisplayIdentity.FindIndex(@"\\.\DISPLAY8", TwoDisplays));
    }

    [Fact]
    public void LegacyDeviceNameMatchesDisplaysWithoutAPath()
    {
        var namesOnly = new DisplayIdentityCandidate[] { new(@"\\.\DISPLAY1", null), new(@"\\.\DISPLAY2", "") };
        Assert.Equal(1, DisplayIdentity.FindIndex(@"\\.\DISPLAY2", namesOnly));
        Assert.Equal(-1, DisplayIdentity.FindIndex(DellOnPortA, namesOnly));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public void EmptySaveMeansAutomatic(string? saved)
    {
        Assert.Equal(-1, DisplayIdentity.FindIndex(saved, TwoDisplays));
    }

    [Fact]
    public void NoDisplaysMatchesNothing()
    {
        Assert.Equal(-1, DisplayIdentity.FindIndex(DellOnPortA, []));
    }

    [Theory]
    [InlineData(DellOnPortA, "DELF135")]
    [InlineData(@"\\?\DISPLAY#VIZ1004#x", "VIZ1004")]
    [InlineData(@"\\?\DISPLAY", "")]
    [InlineData(@"\\.\DISPLAY2", "")]
    [InlineData("", "")]
    [InlineData(null, "")]
    public void HardwareIdIsTheModelSegment(string? path, string expected)
    {
        Assert.Equal(expected, DisplayIdentity.HardwareId(path));
    }

    [Fact]
    public void MalformedPathIsTreatedAsADeviceName()
    {
        Assert.False(DisplayIdentity.IsMonitorPath(@"\\?\DISPLAY"));
        Assert.Equal(-1, DisplayIdentity.FindIndex(@"\\?\DISPLAY", TwoDisplays));
    }
}

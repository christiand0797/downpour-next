using Downpour.Core;

namespace Downpour.Tests;

/// <summary>
/// The N/P selection must always land on a theme (never shuffle), wrap at both catalogue ends and continue from
/// the theme on screen while shuffling.
/// </summary>
public sealed class ThemeCycleTests
{
    [Fact]
    public void ShuffleStepsFromTheThemeOnScreen() =>
        Assert.Equal(58, ThemeCycle.StepSelection(0, 100, 57, ThemeCycle.Next));

    [Fact]
    public void ShuffleOnTheLastThemeWrapsToTheFirst() =>
        Assert.Equal(1, ThemeCycle.StepSelection(0, 100, 100, ThemeCycle.Next));

    [Fact]
    public void ShuffleOnTheFirstThemeWrapsToTheLast() =>
        Assert.Equal(100, ThemeCycle.StepSelection(0, 100, 1, ThemeCycle.Previous));

    [Fact]
    public void ShuffleWhileStoppedStartsAtTheFirstTheme() =>
        Assert.Equal(1, ThemeCycle.StepSelection(0, 100, null, ThemeCycle.Next));

    [Fact]
    public void ShuffleWhileStoppedStartsAtTheLastTheme() =>
        Assert.Equal(100, ThemeCycle.StepSelection(0, 100, null, ThemeCycle.Previous));

    [Fact]
    public void SelectedThemeStepsByOne() =>
        Assert.Equal(58, ThemeCycle.StepSelection(57, 100, null, ThemeCycle.Next));

    [Fact]
    public void LastThemeWrapsToTheFirst() =>
        Assert.Equal(1, ThemeCycle.StepSelection(100, 100, null, ThemeCycle.Next));

    [Fact]
    public void FirstThemeWrapsToTheLast() =>
        Assert.Equal(100, ThemeCycle.StepSelection(1, 100, null, ThemeCycle.Previous));

    [Fact]
    public void UnknownOnScreenThemeFallsBackToTheEdge() =>
        Assert.Equal(1, ThemeCycle.StepSelection(0, 100, 999, ThemeCycle.Next));

    [Fact]
    public void EmptyCatalogueHasNoSelection() =>
        Assert.Equal(0, ThemeCycle.StepSelection(0, 0, null, ThemeCycle.Next));

    [Fact]
    public void FullTurnReturnsToTheSameTheme() =>
        Assert.Equal(2, ThemeCycle.StepSelection(2, 100, null, 100));

    [Fact]
    public void LargeNegativeStepWraps() =>
        Assert.Equal(100, ThemeCycle.StepSelection(1, 100, null, -101));
}

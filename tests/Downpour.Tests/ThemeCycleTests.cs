using Downpour.Core;

namespace Downpour.Tests;

/// <summary>The N/P theme step must wrap at both ends and never leave the picker's list.</summary>
public sealed class ThemeCycleTests
{
    [Fact]
    public void EmptyPickerStaysAtZero() => Assert.Equal(0, ThemeCycle.Step(0, 0, ThemeCycle.Next));

    [Fact]
    public void NextMovesByOne() => Assert.Equal(2, ThemeCycle.Step(1, 4, ThemeCycle.Next));

    [Fact]
    public void PreviousMovesByOne() => Assert.Equal(1, ThemeCycle.Step(2, 4, ThemeCycle.Previous));

    [Fact]
    public void NextWrapsAtTheEnd() => Assert.Equal(0, ThemeCycle.Step(3, 4, ThemeCycle.Next));

    [Fact]
    public void PreviousWrapsAtTheStart() => Assert.Equal(3, ThemeCycle.Step(0, 4, ThemeCycle.Previous));

    [Fact]
    public void LargeStepWraps() => Assert.Equal(1, ThemeCycle.Step(0, 4, 9));

    [Fact]
    public void LargeNegativeStepWraps() => Assert.Equal(3, ThemeCycle.Step(0, 4, -9));

    [Fact]
    public void UnsetSelectionStartsAtTheFirstEntry() => Assert.Equal(1, ThemeCycle.Step(-1, 4, ThemeCycle.Next));

    [Fact]
    public void OutOfRangeSelectionNormalizes() => Assert.Equal(1, ThemeCycle.Step(99, 4, ThemeCycle.Next));

    [Fact]
    public void FullTurnReturnsToTheSameEntry() => Assert.Equal(2, ThemeCycle.Step(2, 4, 8));
}

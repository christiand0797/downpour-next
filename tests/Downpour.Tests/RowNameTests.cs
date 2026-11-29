using Downpour.Core;

namespace Downpour.Tests;

public sealed class RowNameTests
{
    [Fact]
    public void Compose_JoinsVisiblePartsInReadingOrder()
    {
        Assert.Equal("chrome.exe, 4242, 128 MB", RowName.Compose(["chrome.exe", "4242", "128 MB"]));
    }

    [Fact]
    public void Compose_CollapsesWhitespaceAndDropsRepeats()
    {
        Assert.Equal("Windows Update, Running", RowName.Compose(["  Windows   Update ", null, "", "windows update", "Running"]));
    }

    [Fact]
    public void Compose_SkipsPlaceholdersThatCarryNoWords()
    {
        Assert.Equal("SVCHOST, Automatic", RowName.Compose(["—", "·", "SVCHOST", "-", "Automatic"]));
        // Only dash-and-bullet placeholders are dropped; symbols that are real row content stay.
        Assert.Equal("😀😀", RowName.Compose(["😀😀"]));
    }

    [Fact]
    public void Compose_ReturnsNullWhenNothingIsReadable()
    {
        Assert.Null(RowName.Compose(null));
        Assert.Null(RowName.Compose([]));
        Assert.Null(RowName.Compose(["   ", "", null]));
        Assert.Null(RowName.Compose(["—", "·"]));
    }

    [Fact]
    public void Compose_StopsAtThePartLimit()
    {
        Assert.Equal("a1, b2, c3", RowName.Compose(["a1", "b2", "c3", "d4", "e5"], maxParts: 3));
    }

    [Fact]
    public void Compose_ShortensLongTextWithoutEndingOnHalfAPair()
    {
        var joined = RowName.Compose([new string('a', 200), new string('b', 200)]);
        Assert.NotNull(joined);
        Assert.Equal(RowName.DefaultMaxLength, joined.Length);
        Assert.EndsWith("\u2026", joined);
        Assert.DoesNotContain("ab", joined, StringComparison.Ordinal);

        var pairs = RowName.Compose(["😀😀😀😀"], maxLength: 6);
        Assert.Equal("😀😀\u2026", pairs);
        Assert.False(char.IsHighSurrogate(pairs![^2]));
    }

    [Fact]
    public void Compose_RefusesUnusableLimits()
    {
        Assert.Null(RowName.Compose(["anything"], maxLength: 1));
        Assert.Null(RowName.Compose(["anything"], maxParts: 0));
    }
}

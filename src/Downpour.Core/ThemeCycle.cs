namespace Downpour.Core;

/// <summary>
/// The Visuals theme selection rule shared by the picker, the N/P shortcuts and the Next theme button. Index 0 is
/// the shuffle entry and indexes 1..themeCount are the catalogue themes. Stepping never selects shuffle; it wraps
/// across the catalogue, and while the picker is shuffling it starts from the theme on screen so the next press
/// continues from what the viewer is watching. The selection is resolved in one place so the boundary cases can be
/// tested without a window.
/// </summary>
public static class ThemeCycle
{
    /// <summary>The step for N / the right arrow key.</summary>
    public const int Next = 1;

    /// <summary>The step for P / the left arrow key.</summary>
    public const int Previous = -1;

    /// <summary>
    /// Returns the next picker index (always 1..themeCount, never 0), wrapping at both ends of the catalogue.
    /// A named selection steps from itself; shuffle steps from the on-screen theme when it is known and otherwise
    /// lands on the first theme for Next and the last theme for Previous. An empty catalogue has no selection and
    /// returns 0.
    /// </summary>
    /// <param name="selectedIndex">The picker index; 0 means shuffle.</param>
    /// <param name="themeCount">The number of named themes in the catalogue.</param>
    /// <param name="shownThemeIndex">The 1-based catalogue index of the theme on screen, or null when none is known.</param>
    /// <param name="step">1 for the next theme, -1 for the previous one.</param>
    public static int StepSelection(int selectedIndex, int themeCount, int? shownThemeIndex, int step)
    {
        if (themeCount <= 0) return 0;
        if (selectedIndex is >= 1 && selectedIndex <= themeCount)
            return Wrap(selectedIndex, themeCount, step);
        if (shownThemeIndex is int shown && shown >= 1 && shown <= themeCount)
            return Wrap(shown, themeCount, step);
        return step >= 0 ? 1 : themeCount;
    }

    private static int Wrap(int index, int count, int step)
    {
        int offset = (index - 1 + step) % count;
        if (offset < 0) offset += count;
        return offset + 1;
    }
}

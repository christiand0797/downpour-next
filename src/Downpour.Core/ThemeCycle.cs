namespace Downpour.Core;

/// <summary>
/// Moves a Visuals theme selection by one entry and wraps at both ends. Index 0 is the shuffle entry and
/// every other index is a theme, so the picker and the keyboard shortcuts ({N} / {P}) share one rule and a
/// theme change never lands outside the list or needs a special case for the ends.
/// </summary>
public static class ThemeCycle
{
    /// <summary>The step for N / the right arrow key.</summary>
    public const int Next = 1;

    /// <summary>The step for P / the left arrow key.</summary>
    public const int Previous = -1;

    /// <summary>
    /// Returns the index <paramref name="step"/> entries away from <paramref name="index"/>, wrapping in both
    /// directions. An empty list has no selection, so it stays at 0; an unset or out-of-range index starts
    /// from the first entry, and any step size (including a negative one beyond one full turn) is reduced.
    /// </summary>
    public static int Step(int index, int count, int step)
    {
        if (count <= 0) return 0;
        if (index < 0 || index >= count) index = 0;
        int moved = (index + step) % count;
        return moved < 0 ? moved + count : moved;
    }
}

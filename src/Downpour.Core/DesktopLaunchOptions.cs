using System.Globalization;

namespace Downpour.Core;

/// <summary>
/// A bounded, allow-listed reading of the desktop's launch arguments. The desktop may be opened from a shortcut with
/// <c>--open-route &lt;id&gt;</c>, and the Visuals route may also ask for the borderless overlay and a display. Nothing
/// else is accepted: an unknown, duplicated, oversized or malformed argument discards the whole request so a shortcut
/// can never become a command surface.
/// </summary>
public sealed record DesktopLaunchOptions(string? RouteId, int? DisplayIndex, bool VisualsFullscreen)
{
    public const int MaximumRouteIdLength = 64;
    public const int MaximumDisplayIndex = 16;
    private const int MaximumArgumentCount = 8;

    /// <summary>No route was requested; start normally.</summary>
    public static DesktopLaunchOptions None { get; } = new(null, null, false);

    /// <summary>
    /// Reads <c>--open-route &lt;route&gt; [--display &lt;1-based index&gt;] [--visuals-fullscreen]</c> from a full
    /// process argument vector. The first element is the executable and is ignored.
    /// </summary>
    public static DesktopLaunchOptions Parse(IReadOnlyList<string>? arguments)
    {
        if (arguments is null || arguments.Count is < 3 or > MaximumArgumentCount) return None;

        string? routeId = null;
        int? displayIndex = null;
        var fullscreen = false;
        for (var index = 1; index < arguments.Count; index++)
        {
            switch (arguments[index])
            {
                case "--open-route" when routeId is null && index + 1 < arguments.Count:
                    var candidate = arguments[++index];
                    if (candidate.Length is < 1 or > MaximumRouteIdLength ||
                        !candidate.All(character => char.IsAsciiLetterOrDigit(character) || character is '-' or '_'))
                        return None;
                    routeId = candidate;
                    break;
                case "--display" when displayIndex is null && index + 1 < arguments.Count:
                    if (!int.TryParse(arguments[++index], NumberStyles.None, CultureInfo.InvariantCulture, out var display) ||
                        display is < 1 or > MaximumDisplayIndex)
                        return None;
                    displayIndex = display;
                    break;
                case "--visuals-fullscreen" when !fullscreen:
                    fullscreen = true;
                    break;
                default:
                    return None;
            }
        }

        if (routeId is null) return None;
        var visualRoute = routeId.Equals("visuals", StringComparison.OrdinalIgnoreCase);
        return new DesktopLaunchOptions(routeId, displayIndex, fullscreen && visualRoute);
    }
}

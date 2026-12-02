using Downpour.Core;
using Microsoft.UI.Xaml.Controls;

namespace Downpour_Desktop.Visuals;

/// <summary>
/// The one owner of the Visuals keyboard rules, shared by the tab and the fullscreen overlay: which keys move the
/// theme, how modifier state is read, and which focused controls keep the keys for themselves.
/// </summary>
internal static class VisualsShortcuts
{
    /// <summary>Maps N / the right arrow to the next theme and P / the left arrow to the previous one.</summary>
    public static int ThemeStep(Windows.System.VirtualKey key) => key switch
    {
        Windows.System.VirtualKey.N or Windows.System.VirtualKey.Right => ThemeCycle.Next,
        Windows.System.VirtualKey.P or Windows.System.VirtualKey.Left => ThemeCycle.Previous,
        _ => 0,
    };

    /// <summary>True while Ctrl or Alt is held; those combinations belong to other shortcuts.</summary>
    public static bool ModifierDown(Windows.System.VirtualKey key) =>
        (Microsoft.UI.Input.InputKeyboardSource.GetKeyStateForCurrentThread(key)
            & Windows.UI.Core.CoreVirtualKeyStates.Down) != 0;

    /// <summary>An open picker and text fields use letters and arrows themselves, so they keep those keys.</summary>
    public static bool BlocksThemeKeys(bool pickerOpen, object? focusedElement) =>
        pickerOpen || focusedElement is TextBox or PasswordBox or AutoSuggestBox or RichEditBox;
}

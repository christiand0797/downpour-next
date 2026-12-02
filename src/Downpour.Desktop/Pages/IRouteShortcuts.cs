namespace Downpour_Desktop.Pages;

/// <summary>
/// A page that handles its own keyboard shortcuts while it is the active route. The shell forwards keys here
/// because a page only receives key events while one of its own controls holds focus; a shortcut such as N/P
/// must also work when the navigation pane (or the title bar) owns focus.
/// </summary>
public interface IRouteShortcuts
{
    /// <summary>Handles one key and returns true when the page consumed it.</summary>
    bool HandleShortcutKey(Microsoft.UI.Xaml.Input.KeyRoutedEventArgs e);
}

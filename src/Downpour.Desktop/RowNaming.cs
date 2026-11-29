using Downpour.Core;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;

namespace Downpour_Desktop;

/// <summary>
/// Gives every list row a screen-reader name taken from the text it displays. Rows are template content,
/// so the container itself starts unnamed; naming it from its own visible text needs no per-page table
/// of fields and stays correct when a row's columns change.
/// </summary>
public static class RowNaming
{
    private const int MaxWalkDepth = 6;
    private const int MaxCollectedParts = 24;

    private static readonly DependencyProperty HookedProperty = DependencyProperty.RegisterAttached(
        "Hooked", typeof(bool), typeof(RowNaming), new PropertyMetadata(false));

    private static readonly DependencyProperty NamedHereProperty = DependencyProperty.RegisterAttached(
        "NamedHere", typeof(bool), typeof(RowNaming), new PropertyMetadata(false));

    /// <summary>Attaches row naming to every list in the page, including lists realized later.</summary>
    public static void AttachToPage(FrameworkElement page)
    {
        if (page is null) return;
        if (page.IsLoaded) Walk(page);
        else page.Loaded += Page_Loaded;
    }

    private static void Page_Loaded(object sender, RoutedEventArgs args)
    {
        if (sender is not FrameworkElement page) return;
        page.Loaded -= Page_Loaded;
        Walk(page);
    }

    private static void Walk(DependencyObject node)
    {
        if (node is ListViewBase list) Hook(list);
        int count;
        try { count = VisualTreeHelper.GetChildrenCount(node); }
        catch (Exception ex) when (ex is InvalidOperationException or ArgumentException) { return; }
        for (var i = 0; i < count; i++)
        {
            DependencyObject child;
            try { child = VisualTreeHelper.GetChild(node, i); }
            catch (Exception ex) when (ex is InvalidOperationException or ArgumentException) { continue; }
            Walk(child);
        }
    }

    private static void Hook(ListViewBase list)
    {
        if ((bool)list.GetValue(HookedProperty)) return;
        list.SetValue(HookedProperty, true);
        list.ContainerContentChanging += List_ContainerContentChanging;
        foreach (var item in list.Items)
            if (list.ContainerFromItem(item) is ListViewItem existing) Attach(existing);
    }

    private static void List_ContainerContentChanging(ListViewBase sender, ContainerContentChangingEventArgs args)
    {
        if (args.ItemContainer is not ListViewItem container) return;
        if (args.InRecycleQueue)
        {
            // Only clear a name this behavior wrote; a page's own wording is left alone.
            if ((bool)container.GetValue(NamedHereProperty)) AutomationProperties.SetName(container, string.Empty);
            return;
        }
        Attach(container);
    }

    private static void Attach(ListViewItem container)
    {
        if ((bool)container.GetValue(HookedProperty)) return;
        container.SetValue(HookedProperty, true);
        container.DataContextChanged += Container_Changed;
        container.Loaded += Container_Loaded;
        // Naming waits for Loaded: the page's own content-changing handler runs first and wins.
        if (container.IsLoaded) Name(container);
    }

    private static void Container_Changed(FrameworkElement sender, DataContextChangedEventArgs args) => Name((ListViewItem)sender);

    private static void Container_Loaded(object sender, RoutedEventArgs args) => Name((ListViewItem)sender);

    private static void Name(ListViewItem container)
    {
        // A page that named the row on purpose keeps its wording (the scheduled-task rows do).
        if (!(bool)container.GetValue(NamedHereProperty) && !string.IsNullOrEmpty(AutomationProperties.GetName(container))) return;
        var parts = new List<string?>(MaxCollectedParts);
        Collect(container, parts, 0);
        container.SetValue(NamedHereProperty, true);
        AutomationProperties.SetName(container, RowName.Compose(parts) ?? string.Empty);
    }

    private static void Collect(DependencyObject node, List<string?> parts, int depth)
    {
        if (depth > MaxWalkDepth || parts.Count >= MaxCollectedParts) return;
        int count;
        try { count = VisualTreeHelper.GetChildrenCount(node); }
        catch (Exception ex) when (ex is InvalidOperationException or ArgumentException) { return; }
        for (var i = 0; i < count && parts.Count < MaxCollectedParts; i++)
        {
            DependencyObject child;
            try { child = VisualTreeHelper.GetChild(node, i); }
            catch (Exception ex) when (ex is InvalidOperationException or ArgumentException) { continue; }
            if (child is TextBlock text)
            {
                if (text.Visibility == Visibility.Visible && !IsIconFont(text)) parts.Add(text.Text);
                continue;
            }
            Collect(child, parts, depth + 1);
        }
    }

    private static bool IsIconFont(TextBlock text)
    {
        var source = text.FontFamily?.Source ?? string.Empty;
        return source.Contains("Segoe MDL2", StringComparison.OrdinalIgnoreCase)
            || source.Contains("Segoe Fluent Icons", StringComparison.OrdinalIgnoreCase);
    }
}

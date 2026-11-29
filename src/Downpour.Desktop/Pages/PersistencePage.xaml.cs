using System.Collections.ObjectModel;
using System.IO;
using Downpour.Contracts;
using Downpour.Core;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Navigation;
using Windows.UI;

namespace Downpour_Desktop.Pages;

public sealed partial class PersistencePage : Page
{
    private const string AllCategories = "All categories";
    private static readonly LocalChangeArea[] DigestAreas = [LocalChangeArea.Autorun, LocalChangeArea.ScheduledTask, LocalChangeArea.Driver];
    private readonly PersistenceInventoryClient _client = new();
    private readonly ChangeLedgerStore _ledger = ChangeLedgerStore.Open(Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "DownpourNext", "state", "change-ledger.v1.json"));
    private IReadOnlyList<PersistenceEntry> _entries = [];
    private IReadOnlyList<PersistenceEntry>? _digestBaseline;
    private bool _requestInFlight;

    public LiveCollection<PersistenceFindingRow> Findings { get; } = [];
    public LiveCollection<PersistenceEntryRow> Entries { get; } = [];
    public LiveCollection<PersistenceDigestRow> DigestRows { get; } = [];

    private readonly BreakdownChart _categoryChart = new() { Title = "Autostart items by type", Subtitle = "Everything that starts automatically" };
    private readonly BreakdownChart _changeChart = new() { Title = "Changes this week", Subtitle = "Compared with the first baseline" };
    private readonly BreakdownChart _findingChart = new() { Title = "Findings by severity", Subtitle = "Signer-aware; signed vendor items rank low" };

    public PersistencePage()
    {
        InitializeComponent();
        Charts.Row(ChartRow, _categoryChart, _changeChart, _findingChart);
        EntityDetails.Attach(EntryList, item => item is PersistenceEntryRow p ? new DetailEntity(p.Name, $"{p.Category} · {p.Change}",
        [
            new("Name", p.Name), new("Type", p.Category), new("Location", p.Location), new("Command or path", p.Value), new("Change", p.Change), new("Indicators", p.Indicators),
        ], FilePath: p.Value, Kind: "autostart") : null);
        LiveRefresh.Attach(this, () => RefreshAsync(quiet: true));
        CategoryFilter.Items.Add(AllCategories);
        foreach (var category in new[]
        {
            PersistenceCategories.RegistryRun, PersistenceCategories.Winlogon, PersistenceCategories.StartupFolder,
            PersistenceCategories.ScheduledTask, PersistenceCategories.WmiSubscription, PersistenceCategories.DllShadow,
            PersistenceCategories.DriverFile, PersistenceCategories.LocalAccount
        })
            CategoryFilter.Items.Add(category);
        CategoryFilter.SelectedIndex = 0;
    }

    protected override void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        _ = RefreshAsync();
    }

    private async void Refresh_Click(object sender, RoutedEventArgs e) => await RefreshAsync();

    private void Filter_Changed(object sender, object e) => ApplyFilter();

    private async Task RefreshAsync(bool quiet = false)
    {
        if (_requestInFlight) return;
        _requestInFlight = true;
        if (!quiet) RefreshButton.IsEnabled = false;
        if (!quiet) StatusHeadline.Text = "Scanning autostart locations";
        try
        {
            var snapshot = await _client.TryGetSnapshotAsync();
            if (snapshot is null)
            {
                await App.EnsureSensorServiceAsync();
                snapshot = await _client.TryGetSnapshotAsync();
            }

            Findings.Clear();
            if (snapshot is null)
            {
                _entries = [];
                _digestBaseline = null;
                DigestRows.Clear();
                DigestCount.Text = "Change digest unavailable while the persistence sensor is offline.";
                ApplyFilter();
                StatusHeadline.Text = "Downpour is running · persistence sensor offline";
                StatusDetail.Text = $"{App.SensorServiceStatusHint} No cached or substituted inventory is shown.";
                NoFindings.Visibility = Visibility.Collapsed;
                return;
            }

            App.MarkSensorServiceConnected();
            foreach (var finding in snapshot.Findings.OrderBy(finding => finding.Severity switch { "CRITICAL" => 0, "HIGH" => 1, "MEDIUM" => 2, _ => 3 }))
                Findings.Add(new PersistenceFindingRow(finding));
            NoFindings.Text = snapshot.IsFirstBaseline
                ? "Baseline created on this scan. Items added or changed from now on will be reported."
                : "No persistence findings.";
            NoFindings.Visibility = Findings.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
            _entries = snapshot.Entries;
            UpdateDigest(snapshot.Entries);
            _categoryChart.SetData(snapshot.Entries.Where(e => e.Category != PersistenceCategories.DriverFile || e.Change != PersistenceChanges.Baseline)
                .GroupBy(e => e.Category).Select(g => (g.Key, (double)g.Count())));
            _changeChart.SetData(snapshot.Entries.GroupBy(e => e.Change).Select(g => (g.Key, (double)g.Count())),
                new Dictionary<string, Windows.UI.Color> { [PersistenceChanges.New] = HudPalette.Warning, [PersistenceChanges.Modified] = HudPalette.Serious, [PersistenceChanges.Baseline] = HudPalette.Other });
            _findingChart.SetData(snapshot.Findings.GroupBy(f => f.Severity, StringComparer.OrdinalIgnoreCase).Select(g => (g.Key, (double)g.Count())));
            ApplyFilter();

            var recent = snapshot.Entries.Count(entry => entry.Change != PersistenceChanges.Baseline);
            StatusHeadline.Text = $"{snapshot.Entries.Count:N0} autostart items · {recent} new or changed · {snapshot.Findings.Count} finding{(snapshot.Findings.Count == 1 ? "" : "s")}";
            var baseline = snapshot.BaselineCreatedAtUtc is { } created ? $"Baseline since {created.ToLocalTime():yyyy-MM-dd HH:mm}." : "";
            var warnings = snapshot.Warnings.Count == 0 ? "" : $" {string.Join(" ", snapshot.Warnings)}";
            StatusDetail.Text = $"{baseline} {string.Join(" · ", snapshot.SourceStatus)}.{warnings}";
        }
        finally
        {
            _requestInFlight = false;
            RefreshButton.IsEnabled = true;
        }
    }

    /// <summary>
    /// The service baseline already reports items that appeared or were modified. This digest adds what the baseline
    /// cannot say: which listed autostart, task, and driver items were present on the previous scan of this view and are
    /// gone now. Rows are ranked by area and direction through <see cref="LocalChangeDigest"/>; nothing is inferred about
    /// why an item disappeared.
    /// </summary>
    private void UpdateDigest(IReadOnlyList<PersistenceEntry> entries)
    {
        var baseline = _digestBaseline;
        _digestBaseline = entries;
        DigestRows.Clear();
        RenderLedger();
        if (baseline is null)
        {
            DigestCount.Text = "First scan of this view · the digest compares with the next scan.";
            NoDigest.Visibility = Visibility.Collapsed;
            return;
        }

        var before = Flatten(baseline).ToLookup(item => item.Area);
        var after = Flatten(entries).ToLookup(item => item.Area);
        var labels = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var item in before.SelectMany(item => item).Concat(after.SelectMany(item => item))) labels.TryAdd(item.Key, item.Label);
        var changes = LocalChangeDigest.Rank(DigestAreas.SelectMany(area => LocalChangeDigest.Compare(
            area, before[area].Select(item => item.Key), after[area].Select(item => item.Key))));
        foreach (var change in changes.Take(8))
            DigestRows.Add(new PersistenceDigestRow(change, labels.GetValueOrDefault(change.Key, change.Key)));
        DigestCount.Text = changes.Count == 0
            ? "No listed autostart, task, or driver item appeared or disappeared since the previous scan."
            : $"{changes.Count:N0} change{(changes.Count == 1 ? "" : "s")} since the previous scan · showing {(changes.Count > 8 ? "the top 8" : "all")}";
        NoDigest.Visibility = DigestRows.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        if (changes.Count > 0) _ = PersistChangesAsync(changes, DateTimeOffset.UtcNow);
    }

    /// <summary>
    /// The durable half of the digest: the session comparison above answers "since the previous scan", while the ledger
    /// answers "what appeared last Tuesday" after a restart. It keeps only the change keys already shown here, drops a
    /// repeat within an hour, and retains 90 days or 2,000 entries.
    /// </summary>
    private void RenderLedger()
    {
        if (_ledger.LoadProblem is { } problem)
        {
            LedgerText.Text = $"Change history unavailable: {problem} A new history is kept from this scan.";
            return;
        }
        LedgerText.Text = _ledger.Count == 0
            ? "Change history: nothing recorded yet; changes are kept for 90 days."
            : $"Change history: {_ledger.Count:N0} change(s) kept for 90 days · " +
              $"{_ledger.Since(DateTimeOffset.UtcNow - TimeSpan.FromDays(1)).Count:N0} in the last 24 hours";
    }

    private async Task PersistChangesAsync(IReadOnlyList<LocalChange> changes, DateTimeOffset at)
    {
        var result = await Task.Run(() => _ledger.AppendAsync(changes, at));
        if (!result.Persisted)
        {
            LedgerText.Text = "Change history could not be saved; the digest above is still correct for this scan.";
            return;
        }
        RenderLedger();
    }

    private static IEnumerable<(LocalChangeArea Area, string Key, string Label)> Flatten(IEnumerable<PersistenceEntry> entries) =>
        entries.Select(entry => (AreaFor(entry.Category),
            $"{entry.Category}|{entry.Location}|{entry.Name}",
            $"{entry.Name} · {entry.Category} · {entry.Location}"));

    private static LocalChangeArea AreaFor(string category) => category switch
    {
        PersistenceCategories.ScheduledTask => LocalChangeArea.ScheduledTask,
        PersistenceCategories.DriverFile => LocalChangeArea.Driver,
        _ => LocalChangeArea.Autorun,
    };

    private void ApplyFilter()
    {
        var query = SearchBox?.Text?.Trim() ?? "";
        var category = CategoryFilter?.SelectedItem as string;
        var recentOnly = RecentOnly?.IsChecked == true;
        var matches = _entries.Where(entry =>
                (category is null || category == AllCategories || entry.Category == category)
                && (!recentOnly || entry.Change != PersistenceChanges.Baseline)
                && (query.Length == 0 || new[] { entry.Name, entry.Location, entry.Value }.Any(value => value.Contains(query, StringComparison.OrdinalIgnoreCase))))
            .OrderBy(entry => entry.Change == PersistenceChanges.Baseline)
            .ThenBy(entry => entry.Category, StringComparer.Ordinal)
            .ThenBy(entry => entry.Name, StringComparer.OrdinalIgnoreCase)
            .ToArray();
        Entries.Clear();
        foreach (var entry in matches) Entries.Add(new PersistenceEntryRow(entry));
        if (EntryCount is not null) EntryCount.Text = $"{matches.Length:N0} of {_entries.Count:N0} items";
    }
}

public sealed class PersistenceDigestRow(LocalChange change, string label)
{
    public string Kind { get; } = change.Kind == LocalChangeKind.Added ? "Added" : "Removed";
    public string Area { get; } = change.Area.ToString();
    public string Label { get; } = label;
    public SolidColorBrush Brush { get; } = new(change.Kind == LocalChangeKind.Added
        ? Color.FromArgb(255, 255, 170, 90)
        : Color.FromArgb(255, 120, 200, 255));
}

public sealed class PersistenceFindingRow(PersistenceFinding finding)
{
    public string Severity => finding.Severity;
    public string Summary => finding.Summary;
    public string Indicator => finding.Indicator;
    public string Technique => finding.Technique;
    public SolidColorBrush SeverityBrush => new(finding.Severity switch
    {
        "CRITICAL" or "HIGH" => Color.FromArgb(255, 255, 120, 110),
        "MEDIUM" => Color.FromArgb(255, 255, 170, 90),
        _ => Color.FromArgb(255, 255, 214, 102)
    });
}

public sealed class PersistenceEntryRow(PersistenceEntry entry)
{
    public string Category => entry.Category;
    public string Name => entry.Name;
    public string Value => entry.Value;
    public string Location => entry.Location;
    public string Indicators => string.Join(" · ", entry.Indicators);
    public Visibility IndicatorsVisibility => entry.Indicators.Count == 0 ? Visibility.Collapsed : Visibility.Visible;
    public string Change => entry.Change switch
    {
        PersistenceChanges.New => $"New {entry.ChangedAtUtc?.ToLocalTime():MM-dd}",
        PersistenceChanges.Modified => $"Changed {entry.ChangedAtUtc?.ToLocalTime():MM-dd}",
        _ => ""
    };
    public SolidColorBrush ChangeBrush => new(entry.Change == PersistenceChanges.Modified
        ? Color.FromArgb(255, 255, 170, 90)
        : Color.FromArgb(255, 120, 200, 255));
}

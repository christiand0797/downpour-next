namespace Downpour.Core;

public sealed record ChangeLedgerWrite(int Added, bool Persisted);

/// <summary>
/// Gives <see cref="ChangeLedger"/> a durable home. A save writes a temporary file and replaces the previous one, so a
/// crash mid-write leaves the last complete history instead of a torn one. An unreadable or corrupted file starts an
/// empty history and says why rather than failing the page. Only the change keys the sensors already report are written,
/// and the ledger's own bounds (2,000 entries, 90 days, one repeat per hour) apply before every save.
/// </summary>
public sealed class ChangeLedgerStore
{
    private readonly ChangeLedger _ledger;
    private readonly SemaphoreSlim _writeGate = new(1, 1);

    private ChangeLedgerStore(string filePath, ChangeLedger ledger, string? loadProblem)
    {
        FilePath = filePath;
        _ledger = ledger;
        LoadProblem = loadProblem;
    }

    public string FilePath { get; }

    /// <summary>Why the existing history could not be read, or null. A new history is started in that case.</summary>
    public string? LoadProblem { get; }

    public int Count => _ledger.Count;

    public IReadOnlyList<LedgerEntry> Since(DateTimeOffset from) => _ledger.Since(from);

    public static ChangeLedgerStore Open(string filePath, TimeSpan? retention = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(filePath);
        string? problem = null;
        var ledger = new ChangeLedger(retention);
        if (File.Exists(filePath))
        {
            try
            {
                var json = File.ReadAllText(filePath);
                ledger = ChangeLedger.Deserialize(json, retention);
                if (ledger.Count == 0 && json.Trim().Length > 2)
                    problem = "the history file was corrupt and has been reset.";
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                problem = ex is UnauthorizedAccessException
                    ? "the history file is not readable by this account."
                    : "the history file could not be read.";
            }
        }
        return new ChangeLedgerStore(filePath, ledger, problem);
    }

    /// <summary>
    /// Appends the changes this scan found and saves the bounded history. Callers should run this off the UI thread.
    /// A failed save changes nothing on disk and is reported instead of thrown, so the scan itself is never lost.
    /// </summary>
    public async Task<ChangeLedgerWrite> AppendAsync(
        IEnumerable<LocalChange> changes, DateTimeOffset at, CancellationToken token = default)
    {
        ArgumentNullException.ThrowIfNull(changes);
        await _writeGate.WaitAsync(token).ConfigureAwait(false);
        try
        {
            var added = _ledger.Append(changes, at);
            _ledger.Prune(at);
            var directory = Path.GetDirectoryName(FilePath);
            if (!string.IsNullOrEmpty(directory)) Directory.CreateDirectory(directory);
            var temporary = FilePath + ".tmp";
            await File.WriteAllTextAsync(temporary, _ledger.Serialize(), token).ConfigureAwait(false);
            File.Move(temporary, FilePath, overwrite: true);
            return new ChangeLedgerWrite(added.Count, true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return new ChangeLedgerWrite(0, false);
        }
        finally
        {
            _writeGate.Release();
        }
    }
}

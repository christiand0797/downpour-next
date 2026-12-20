using Downpour.Contracts;
using Downpour.Core;
using Newtonsoft.Json;

namespace Downpour.Service;

internal sealed record IdentityWatchStateData(int SchemaVersion, IReadOnlyList<WatchedAccountResult>? Accounts);

/// <summary>
/// Encrypted per-user identity watch list and last exposure results. The JSON payload is protected with DPAPI for the
/// current Windows user (same protector as the key store) and written atomically into the restricted state folder.
/// Reads are bounded and validated; unreadable state surfaces as <see cref="InvalidDataException"/> so the caller can
/// report it instead of treating it as an empty list.
/// </summary>
public sealed class IdentityWatchStore(string path)
{
    // Aligned with the largest snapshot the desktop client accepts (10 accounts, bounded breaches/pastes), so a
    // successful check is never rejected by the store while persisting it.
    public const int MaximumPlaintextBytes = IdentityWatchClient.MaximumResponseBytes;
    public const int MaximumFileBytes = 2 * IdentityWatchClient.MaximumResponseBytes;

    public static IdentityWatchStore CreateForCurrentUser()
    {
        var root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "DownpourNext", "state");
        SecureJournalDirectory.Ensure(root);
        var file = Path.Combine(root, "identity-watch.v1.dat");
        SecureJournalDirectory.RestrictExistingFile(file);
        return new IdentityWatchStore(file);
    }

    public IReadOnlyList<WatchedAccountResult> Load()
    {
        var info = new FileInfo(path);
        if (!info.Exists) return [];
        if (info.Length is <= 0 or > MaximumFileBytes || (info.Attributes & FileAttributes.ReparsePoint) != 0)
            throw new InvalidDataException("The saved identity watch state has an unexpected size or is a link.");

        byte[] plain;
        try
        {
            plain = IntelKeyStore.Unprotect(File.ReadAllBytes(path));
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or FormatException or IntelKeyStore.CryptographicFailure)
        {
            throw new InvalidDataException("The saved identity watch state could not be decrypted for this Windows user.", exception);
        }
        if (plain.Length is 0 or > MaximumPlaintextBytes)
            throw new InvalidDataException("The saved identity watch state exceeds the configured size limit.");

        IdentityWatchStateData? data;
        try
        {
            data = BoundedJson.Deserialize<IdentityWatchStateData>(plain, MaximumPlaintextBytes);
        }
        catch (Exception exception) when (exception is JsonException or InvalidDataException or ArgumentException or OverflowException)
        {
            throw new InvalidDataException("The saved identity watch state is not in the expected shape.", exception);
        }
        if (data is not { SchemaVersion: 1, Accounts: { } accounts } || accounts.Count > IdentityWatchRules.MaximumAccounts)
            throw new InvalidDataException("The saved identity watch state is not in the expected shape.");
        if (!IdentityWatchClient.IsValid(new IdentityWatchSnapshot(1, DateTimeOffset.UtcNow, false, accounts)))
            throw new InvalidDataException("The saved identity watch state is not in the expected shape.");
        return accounts;
    }

    public void Save(IReadOnlyList<WatchedAccountResult> accounts)
    {
        if (accounts.Count > IdentityWatchRules.MaximumAccounts
            || !IdentityWatchClient.IsValid(new IdentityWatchSnapshot(1, DateTimeOffset.UtcNow, false, accounts)))
            throw new InvalidDataException("The identity watch state is not in the expected shape.");
        var plain = BoundedJson.Serialize(new IdentityWatchStateData(1, accounts));
        if (plain.Length > MaximumPlaintextBytes)
            throw new InvalidDataException("The identity watch state exceeds the configured size limit.");
        var encrypted = IntelKeyStore.Protect(plain);
        if (encrypted.Length > MaximumFileBytes)
            throw new InvalidDataException("The identity watch state exceeds the configured size limit.");
        var temporary = path + ".tmp";
        try
        {
            File.WriteAllBytes(temporary, encrypted);
            File.Move(temporary, path, overwrite: true);
            SecureJournalDirectory.RestrictExistingFile(path);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            try { File.Delete(temporary); } catch (IOException) { } catch (UnauthorizedAccessException) { }
            throw new InvalidDataException("The identity watch state could not be saved.", exception);
        }
    }
}

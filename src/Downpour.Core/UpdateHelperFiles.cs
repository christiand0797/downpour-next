namespace Downpour.Core;

/// <summary>
/// Copies the bundled update helper into its per-user cache folder before the app restarts. The portable package ships
/// one single-file helper; a source build ships the helper executable with its runtime files. Every top-level file is
/// copied so both layouts start from the cache, and files left by an older layout are removed.
/// </summary>
public static class UpdateHelperFiles
{
    public const string ExecutableName = "Downpour.UpdateHelper.exe";
    public const int MaximumFiles = 512;

    public static void Copy(string sourceDirectory, string destinationDirectory)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sourceDirectory);
        ArgumentException.ThrowIfNullOrWhiteSpace(destinationDirectory);
        var source = Path.GetFullPath(sourceDirectory);
        var destination = Path.GetFullPath(destinationDirectory);
        if (!File.Exists(Path.Combine(source, ExecutableName)))
            throw new InvalidDataException($"The update helper folder does not contain {ExecutableName}.");
        if (File.Exists(destination) || (Directory.Exists(destination) && (File.GetAttributes(destination) & FileAttributes.ReparsePoint) != 0))
            throw new InvalidDataException("The update helper cache path is not a plain folder.");

        Directory.CreateDirectory(destination);
        var expected = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var file in Directory.EnumerateFiles(source))
        {
            var name = Path.GetFileName(file);
            if (new FileInfo(file).Attributes.HasFlag(FileAttributes.ReparsePoint))
                throw new InvalidDataException("The update helper folder contains a reparse point.");
            if (expected.Count >= MaximumFiles) throw new InvalidDataException("The update helper folder contains too many files.");
            expected.Add(name);
            File.Copy(file, Path.Combine(destination, name), overwrite: true);
        }
        foreach (var file in Directory.EnumerateFiles(destination))
            if (!expected.Contains(Path.GetFileName(file))) File.Delete(file);
    }
}

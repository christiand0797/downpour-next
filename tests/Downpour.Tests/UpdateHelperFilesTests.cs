using Downpour.Core;

namespace Downpour.Tests;

public sealed class UpdateHelperFilesTests : IDisposable
{
    private readonly string _folder = Directory.CreateTempSubdirectory("dp-helper-").FullName;

    public void Dispose()
    {
        try { Directory.Delete(_folder, true); } catch (IOException) { }
    }

    [Fact]
    public void CopyCopiesEveryHelperFileAndRemovesFilesFromAnOlderLayout()
    {
        var source = Path.Combine(_folder, "source");
        var destination = Path.Combine(_folder, "destination");
        Directory.CreateDirectory(source);
        Directory.CreateDirectory(destination);
        File.WriteAllText(Path.Combine(source, "Downpour.UpdateHelper.exe"), "new exe");
        File.WriteAllText(Path.Combine(source, "Downpour.UpdateHelper.dll"), "helper runtime");
        File.WriteAllText(Path.Combine(source, "Downpour.UpdateHelper.runtimeconfig.json"), "{}");
        File.WriteAllText(Path.Combine(destination, "Downpour.UpdateHelper.exe"), "old single-file exe");
        File.WriteAllText(Path.Combine(destination, "Stale.Old.dll"), "stale");

        UpdateHelperFiles.Copy(source, destination);

        Assert.Equal("new exe", File.ReadAllText(Path.Combine(destination, "Downpour.UpdateHelper.exe")));
        Assert.Equal("helper runtime", File.ReadAllText(Path.Combine(destination, "Downpour.UpdateHelper.dll")));
        Assert.Equal("{}", File.ReadAllText(Path.Combine(destination, "Downpour.UpdateHelper.runtimeconfig.json")));
        Assert.False(File.Exists(Path.Combine(destination, "Stale.Old.dll")));
        Assert.Equal(3, Directory.GetFiles(destination).Length);
    }

    [Fact]
    public void CopyRejectsAFolderWithoutTheHelperExecutable()
    {
        var source = Path.Combine(_folder, "source");
        var destination = Path.Combine(_folder, "destination");
        Directory.CreateDirectory(source);
        File.WriteAllText(Path.Combine(source, "Downpour.UpdateHelper.dll"), "not enough");

        Assert.Throws<InvalidDataException>(() => UpdateHelperFiles.Copy(source, destination));
        Assert.False(Directory.Exists(destination));
    }
}

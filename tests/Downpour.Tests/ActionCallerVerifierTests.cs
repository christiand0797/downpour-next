using System.Diagnostics;
using System.IO.Pipes;
using Downpour.Service;

namespace Downpour.Tests;

public sealed class ActionCallerVerifierTests
{
    private const string Desktop = @"C:\Downpour\Downpour.Desktop.exe";

    private static ParentDesktopCallerVerifier Matching(int parentId, DateTime start, string image = Desktop) =>
        new(parentId, image, start, null, _ => (uint)parentId, _ => image);

    [Fact]
    public void AProcessThatIsNotTheDesktopIsRejected()
    {
        var verifier = new ParentDesktopCallerVerifier();
        using var pipe = NewPipe();

        var denial = verifier.Verify(pipe);

        Assert.False(string.IsNullOrWhiteSpace(denial));
        Assert.Contains("desktop", denial, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void TheParentDesktopWithMatchingIdentityIsAccepted()
    {
        using var self = Process.GetCurrentProcess();
        using var pipe = NewPipe();

        var denial = Matching(self.Id, self.StartTime).Verify(pipe);

        Assert.Null(denial);
    }

    [Fact]
    public void ADifferentProcessIdIsRejected()
    {
        using var self = Process.GetCurrentProcess();
        using var pipe = NewPipe();
        var verifier = new ParentDesktopCallerVerifier(self.Id + 1, Desktop, self.StartTime, null,
            _ => (uint)self.Id, _ => Desktop);

        Assert.Contains("started the service", verifier.Verify(pipe), StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void AChangedImageIsRejected()
    {
        using var self = Process.GetCurrentProcess();
        using var pipe = NewPipe();
        var verifier = new ParentDesktopCallerVerifier(self.Id, Desktop, self.StartTime, null,
            _ => (uint)self.Id, _ => @"C:\Temp\other.exe");

        Assert.Contains("image changed", verifier.Verify(pipe), StringComparison.OrdinalIgnoreCase);
    }

    private static NamedPipeServerStream NewPipe() => new(
        "dp-caller-verifier-" + Guid.NewGuid().ToString("N"), PipeDirection.InOut, 1,
        PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
}

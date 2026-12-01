using System.IO.Pipes;
using Downpour.Service;

namespace Downpour.Tests;

public sealed class ActionCallerVerifierTests
{
    [Fact]
    public void AProcessThatIsNotTheDesktopIsRejected()
    {
        var verifier = new ParentDesktopCallerVerifier();
        using var pipe = new NamedPipeServerStream(
            "dp-caller-verifier-" + Guid.NewGuid().ToString("N"), PipeDirection.InOut, 1,
            PipeTransmissionMode.Byte, PipeOptions.Asynchronous);

        var denial = verifier.Verify(pipe);

        Assert.False(string.IsNullOrWhiteSpace(denial));
        Assert.Contains("desktop", denial, StringComparison.OrdinalIgnoreCase);
    }
}

using System.IO.Pipes;
using Newtonsoft.Json;
using Downpour.Contracts;

namespace Downpour.Core;

public sealed class SystemSnapshotClient
{
    public const string PipeName = "Downpour.SystemSnapshot.v1";
    private readonly string _pipeName;

    public SystemSnapshotClient(string pipeName = PipeName) => _pipeName = pipeName;

    public async Task<SystemHealthSnapshot?> TryGetSnapshotAsync(CancellationToken cancellationToken = default)
    {
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(TimeSpan.FromSeconds(2));
            await using var pipe = new NamedPipeClientStream(".", _pipeName, PipeDirection.In, PipeOptions.Asynchronous);
            await pipe.ConnectAsync(timeout.Token);
            var snapshot = await BoundedJson.DeserializeAsync<SystemHealthSnapshot>(pipe, timeout.Token);
            return snapshot is not null && IsValidSnapshot(snapshot) ? snapshot : null;
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return null;
        }
        catch (IOException)
        {
            return null;
        }
        catch (UnauthorizedAccessException)
        {
            return null;
        }
        catch (JsonReaderException)
        {
            return null;
        }
        catch (JsonSerializationException)
        {
            return null;
        }
        catch (InvalidDataException)
        {
            return null;
        }
    }

    public static bool IsValidSnapshot(SystemHealthSnapshot snapshot) =>
        snapshot.SchemaVersion == 1 && snapshot.CapturedAtUtc >= DateTimeOffset.UtcNow.AddMinutes(-10) &&
        snapshot.CapturedAtUtc <= DateTimeOffset.UtcNow.AddMinutes(1) && snapshot.ProcessCount >= 0 &&
        (snapshot.CpuPercent is null || (snapshot.CpuPercent >= 0 && snapshot.CpuPercent <= 100)) &&
        snapshot.MemoryAvailableBytes <= snapshot.MemoryTotalBytes &&
        ((snapshot.MemoryCommitLimitBytes is null && snapshot.MemoryCommittedBytes is null) ||
         (snapshot.MemoryCommitLimitBytes is { } commitLimit && snapshot.MemoryCommittedBytes is { } committed && committed <= commitLimit)) &&
        (snapshot.DiskReadBytesPerSecond is null || snapshot.DiskReadBytesPerSecond >= 0) &&
        (snapshot.DiskWriteBytesPerSecond is null || snapshot.DiskWriteBytesPerSecond >= 0) &&
        (snapshot.ActiveTcpConnections is null || snapshot.ActiveTcpConnections >= 0) &&
        (snapshot.TopProcesses is { Count: <= 512 } && snapshot.ProcessCount >= snapshot.TopProcesses.Count && snapshot.Warnings is { Count: <= 64 }) &&
        snapshot.TopProcesses.All(process => process is not null && process.ProcessId > 0 && process.Name is { Length: > 0 and <= 128 } && !process.Name.Any(char.IsControl) &&
            process.WorkingSetBytes >= 0 && process.ThreadCount >= 0 && (process.CpuPercent is null || (process.CpuPercent >= 0 && process.CpuPercent <= 100))) &&
        (snapshot.PerCoreCpuPercent is null || snapshot.PerCoreCpuPercent.All(c => c is null || (c >= 0 && c <= 100))) &&
        (snapshot.GpuPercent is null || (snapshot.GpuPercent >= 0 && snapshot.GpuPercent <= 100)) &&
        (snapshot.ThermalZoneCelsius is null || (snapshot.ThermalZoneCelsius > 0 && snapshot.ThermalZoneCelsius < 125)) &&
        (snapshot.GpuDedicatedLimitBytes is null || snapshot.GpuDedicatedLimitBytes > 0) &&
        (snapshot.GpuProcesses is null || (snapshot.GpuProcesses.Count <= 64 &&
            snapshot.GpuProcesses.All(row => row is not null && row.ProcessId > 0 && row.Name is { Length: > 0 and <= 128 } &&
                !row.Name.Any(char.IsControl) && (row.GpuPercent is null || (row.GpuPercent >= 0 && row.GpuPercent <= 100)) &&
                (row.DedicatedMemoryBytes is null || row.DedicatedMemoryBytes >= 0) &&
                (row.SharedMemoryBytes is null || row.SharedMemoryBytes >= 0) &&
                (row.Engines is null || (row.Engines.Count <= 8 && row.Engines.All(engine => engine is { Length: > 0 and <= 32 })))))) &&
        snapshot.Warnings.All(warning => warning is not null && warning.Length <= 512);
}

using System.Buffers.Binary;
using System.IO.Pipes;
using System.Text.Json;
using Downpour.Contracts;
using Downpour.Core;

namespace Downpour.Service;

/// <summary>
/// Named-pipe entry for the Identity Theft page: allow-listed operations only, 1 KiB framed requests with strict
/// parsing, 4 MiB bounded replies, current-user ACL, and explicit timeouts. API keys never cross this pipe and the
/// account identifier is never logged. One request is handled per connection.
/// </summary>
public sealed class IdentityWatchPipeWorker(
    IdentityWatchManager manager,
    ILogger<IdentityWatchPipeWorker> logger,
    string pipeName = IdentityWatchClient.PipeName) : BackgroundService
{
    private const int MaximumRequestBytes = IdentityWatchClient.MaximumRequestBytes;
    private const int MaximumResponseBytes = IdentityWatchClient.MaximumResponseBytes;
    private static readonly TimeSpan RequestTimeout = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan CheckTimeout = TimeSpan.FromSeconds(45);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await using var pipe = NamedPipeServerStreamAcl.Create(pipeName, PipeDirection.InOut, 1, PipeTransmissionMode.Byte,
                    PipeOptions.Asynchronous | PipeOptions.WriteThrough, 1024, 64 * 1024, PipeSecurityFactory.CreateCurrentUserReadSecurity());
                using (var connectTimeout = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken))
                {
                    connectTimeout.CancelAfter(RequestTimeout);
                    await pipe.WaitForConnectionAsync(connectTimeout.Token);
                }

                var request = await ReadRequestAsync(pipe, stoppingToken);
                IdentityWatchResponse response;
                if (request is null)
                {
                    response = new IdentityWatchResponse(1, Guid.Empty, false, IdentityWatchResultCodes.InvalidRequest, null);
                }
                else
                {
                    using var operationTimeout = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
                    operationTimeout.CancelAfter(CheckTimeout);
                    try
                    {
                        response = await manager.HandleAsync(request, operationTimeout.Token);
                    }
                    catch (OperationCanceledException) when (!stoppingToken.IsCancellationRequested)
                    {
                        response = new IdentityWatchResponse(1, request.RequestId, false, IdentityWatchResultCodes.Timeout, null);
                    }
                    // Never log the account identifier or any key; only the fixed operation and outcome code.
                    logger.LogInformation("Identity watch {Operation} finished with {ResultCode}.", request.Operation, response.ResultCode);
                }

                var payload = BoundedJson.Serialize(response);
                if (payload.Length is <= 0 or > MaximumResponseBytes)
                    payload = BoundedJson.Serialize(new IdentityWatchResponse(1, response.RequestId, false, IdentityWatchResultCodes.InvalidResponse, null));
                var header = new byte[4];
                BinaryPrimitives.WriteInt32LittleEndian(header, payload.Length);
                using var writeTimeout = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
                writeTimeout.CancelAfter(RequestTimeout);
                await pipe.WriteAsync(header, writeTimeout.Token);
                await pipe.WriteAsync(payload, writeTimeout.Token);
                await pipe.FlushAsync(writeTimeout.Token);
            }
            catch (OperationCanceledException) when (!stoppingToken.IsCancellationRequested) { }
            catch (IOException exception) when (!stoppingToken.IsCancellationRequested)
            {
                logger.LogDebug(exception, "An identity watch client disconnected before completion.");
            }
            catch (UnauthorizedAccessException exception) when (!stoppingToken.IsCancellationRequested)
            {
                logger.LogWarning(exception, "An identity watch pipe connection was denied.");
            }
        }
    }

    private static async Task<IdentityWatchRequest?> ReadRequestAsync(Stream pipe, CancellationToken stoppingToken)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
        timeout.CancelAfter(RequestTimeout);
        var header = new byte[4];
        await pipe.ReadExactlyAsync(header, timeout.Token);
        var length = BinaryPrimitives.ReadInt32LittleEndian(header);
        if (length is <= 0 or > MaximumRequestBytes) return null;
        var payload = new byte[length];
        await pipe.ReadExactlyAsync(payload, timeout.Token);
        return ParseStrictRequest(payload);
    }

    /// <summary>
    /// Accepts exactly schemaVersion (1), requestId (GUID "D"), operation (allow-listed), and account (only for add,
    /// remove and check; 1..254 characters). Extra, duplicate, missing or mistyped members are rejected.
    /// </summary>
    internal static IdentityWatchRequest? ParseStrictRequest(byte[] bytes)
    {
        if (bytes.Length is 0 or > MaximumRequestBytes) return null;
        try
        {
            using var document = JsonDocument.Parse(bytes, new JsonDocumentOptions
            {
                MaxDepth = 4,
                AllowTrailingCommas = false,
                CommentHandling = JsonCommentHandling.Disallow,
            });
            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object) return null;
            var values = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
            foreach (var property in root.EnumerateObject())
                if (!values.TryAdd(property.Name, property.Value)) return null;
            if (!values.TryGetValue("schemaVersion", out var schema) || schema.ValueKind != JsonValueKind.Number
                || !schema.TryGetInt32(out var version) || version != 1) return null;
            if (!values.TryGetValue("requestId", out var id) || id.ValueKind != JsonValueKind.String
                || !Guid.TryParseExact(id.GetString(), "D", out var requestId) || requestId == Guid.Empty) return null;
            if (!values.TryGetValue("operation", out var operationElement) || operationElement.ValueKind != JsonValueKind.String) return null;
            var operation = operationElement.GetString() ?? "";
            if (!IdentityWatchOperations.All.Contains(operation)) return null;
            var needsAccount = operation is IdentityWatchOperations.Add or IdentityWatchOperations.Remove or IdentityWatchOperations.Check;
            var hasAccount = values.TryGetValue("account", out var accountElement);
            string? account = null;
            if (needsAccount)
            {
                if (!hasAccount || accountElement.ValueKind != JsonValueKind.String) return null;
                account = accountElement.GetString();
                if (account is null || account.Length is 0 or > IdentityWatchRules.MaximumAccountLength) return null;
            }
            else if (hasAccount)
            {
                return null;
            }
            if (values.Count != (needsAccount ? 4 : 3)) return null;
            return new IdentityWatchRequest(version, requestId, operation, account);
        }
        catch (JsonException)
        {
            return null;
        }
    }
}

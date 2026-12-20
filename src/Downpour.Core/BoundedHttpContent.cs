namespace Downpour.Core;

/// <summary>Reads a fixed-size HTTP response body with content-type and length bounds.</summary>
internal static class BoundedHttpContent
{
    public static async Task<byte[]> ReadAsync(HttpResponseMessage response, string expectedMediaType, int maximumBytes, CancellationToken cancellationToken)
    {
        if (response.Content.Headers.ContentType?.MediaType is not { } mediaType || !mediaType.Equals(expectedMediaType, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("The server returned an unexpected content type.");
        if (response.Content.Headers.ContentLength is { } contentLength && contentLength > maximumBytes)
            throw new InvalidDataException("The server response exceeds the configured size limit.");
        await using var source = await response.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
        using var bounded = new MemoryStream();
        var buffer = new byte[16 * 1024];
        while (true)
        {
            var read = await source.ReadAsync(buffer.AsMemory(0, buffer.Length), cancellationToken).ConfigureAwait(false);
            if (read == 0) break;
            if (bounded.Length + read > maximumBytes)
                throw new InvalidDataException("The server response exceeds the configured size limit.");
            await bounded.WriteAsync(buffer.AsMemory(0, read), cancellationToken).ConfigureAwait(false);
        }
        return bounded.ToArray();
    }
}

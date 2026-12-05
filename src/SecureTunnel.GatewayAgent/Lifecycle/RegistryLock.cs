namespace SecureTunnel.GatewayAgent.Lifecycle;

/// <summary>
/// Cross-process lock held around every load-modify-save of a JSON registry, so concurrent CLI invocations cannot
/// silently overwrite each other (a lost "revoke" would leave access in place). Backed by an exclusively-opened
/// "&lt;store&gt;.lock" file: the OS releases it when the holder exits or crashes, so there is no stale-lock
/// heuristic. The lock file is intentionally never deleted - deleting it would let two processes lock two
/// different inodes.
/// </summary>
public static class RegistryLock
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(60);

    public static async Task<IDisposable> AcquireAsync(string storePath, CancellationToken cancellationToken = default)
    {
        var lockPath = storePath + ".lock";
        var directory = Path.GetDirectoryName(lockPath);
        if (!string.IsNullOrEmpty(directory))
        {
            Directory.CreateDirectory(directory);
        }

        var options = new FileStreamOptions { Mode = FileMode.OpenOrCreate, Access = FileAccess.ReadWrite, Share = FileShare.None };
        if (!OperatingSystem.IsWindows())
        {
            options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        }

        var started = System.Diagnostics.Stopwatch.StartNew();
        var delayMs = 5;
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            try
            {
                return new FileStream(lockPath, options);
            }
            catch (IOException) when (started.Elapsed < Timeout)
            {
                await Task.Delay(delayMs + Random.Shared.Next(delayMs), cancellationToken);
                delayMs = Math.Min(delayMs * 2, 50);
            }
        }
    }
}

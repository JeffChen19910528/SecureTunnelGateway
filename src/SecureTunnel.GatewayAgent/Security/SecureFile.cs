namespace SecureTunnel.GatewayAgent.Security;

/// <summary>
/// Atomic writes for files that hold key material or authorization data. The file is CREATED owner-only (0600) -
/// there is no window in which it exists with the process umask's wider permissions - and then renamed over the
/// destination so a reader never observes a partial file.
/// </summary>
public static class SecureFile
{
    public static FileStreamOptions CreateNewOptions()
    {
        var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write, Share = FileShare.None };
        if (!OperatingSystem.IsWindows())
        {
            options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        }

        return options;
    }

    public static async Task WriteAllBytesAsync(string path, ReadOnlyMemory<byte> content, CancellationToken cancellationToken = default)
    {
        var directory = Path.GetDirectoryName(path);
        if (!string.IsNullOrEmpty(directory))
        {
            Directory.CreateDirectory(directory);
        }

        var tempPath = path + $".tmp-{Guid.NewGuid():N}";
        try
        {
            await using (var stream = new FileStream(tempPath, CreateNewOptions()))
            {
                await stream.WriteAsync(content, cancellationToken);
            }

            File.Move(tempPath, path, overwrite: true);
        }
        finally
        {
            if (File.Exists(tempPath))
            {
                try { File.Delete(tempPath); } catch { /* best-effort cleanup */ }
            }
        }
    }

    public static Task WriteAllTextAsync(string path, string content, CancellationToken cancellationToken = default) =>
        WriteAllBytesAsync(path, System.Text.Encoding.UTF8.GetBytes(content), cancellationToken);
}

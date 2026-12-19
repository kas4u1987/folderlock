namespace FolderLock.Core;

/// <summary>
/// Path normalization helpers. All user-facing paths are stored and displayed in
/// "user form" (plain absolute Windows paths). Win32 calls go through
/// <see cref="ToApiPath"/> which uses the extended-length prefix (\\?\) so that
/// very long paths and trailing dots/spaces behave correctly.
/// </summary>
public static class Paths
{
    public enum ItemState
    {
        Missing,
        File,
        Directory,
        /// <summary>Path exists but the current user is denied read access to it
        /// (exactly what a locked item looks like).</summary>
        ExistsButDenied,
    }

    /// <summary>
    /// Normalize a user-supplied path: make it absolute, strip trailing separators
    /// (except for a drive/UNC root), and reject invalid input.
    /// </summary>
    public static string Normalize(string input)
    {
        if (string.IsNullOrWhiteSpace(input))
            throw new UsageException("path is empty.");

        string full;
        try
        {
            full = Path.GetFullPath(input);
        }
        catch (Exception ex)
        {
            throw new UsageException($"invalid path '{input}': {ex.Message}");
        }

        if (full.Length > 3 && full.EndsWith(Path.DirectorySeparatorChar))
            full = full.TrimEnd(Path.DirectorySeparatorChar);

        return full;
    }

    /// <summary>
    /// Convert an absolute user-form path to the extended-length Win32 form.
    /// </summary>
    public static string ToApiPath(string normalized)
    {
        if (normalized.StartsWith(@"\\?\", StringComparison.Ordinal))
            return normalized;

        if (normalized.StartsWith(@"\\", StringComparison.Ordinal))
            return @"\\?\UNC\" + normalized[2..];

        return @"\\?\" + normalized;
    }

    /// <summary>
    /// Determine what lives at a path. A denied-but-existing path (typical for a
    /// locked folder) is reported as <see cref="ItemState.ExistsButDenied"/>.
    /// </summary>
    public static ItemState Probe(string apiPath)
    {
        try
        {
            var attrs = File.GetAttributes(apiPath);
            return (attrs & FileAttributes.Directory) != 0 ? ItemState.Directory : ItemState.File;
        }
        catch (FileNotFoundException)
        {
            return ItemState.Missing;
        }
        catch (DirectoryNotFoundException)
        {
            return ItemState.Missing;
        }
        catch (UnauthorizedAccessException)
        {
            return ItemState.ExistsButDenied;
        }
        catch (Exception)
        {
            // NotSupportedException (bad characters) etc. — treat as missing,
            // the subsequent operation will produce the real error if any.
            return ItemState.Missing;
        }
    }
}

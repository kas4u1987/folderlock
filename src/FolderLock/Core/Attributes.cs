namespace FolderLock.Core;

/// <summary>
/// Hidden/System attribute handling. The "better than Windows hidden" part:
/// Hidden + System together stay invisible in Explorer even when "Show hidden
/// files" is enabled — they only reappear if the user also turns on "Show
/// protected operating system files" (off by default).
/// </summary>
public static class Attributes
{
    public const FileAttributes LockFlags = FileAttributes.Hidden | FileAttributes.System;

    public static FileAttributes Get(string apiPath) => File.GetAttributes(apiPath);

    public static void AddLockFlags(string apiPath)
    {
        var current = Get(apiPath);
        if ((current & LockFlags) == LockFlags)
            return;
        File.SetAttributes(apiPath, current | LockFlags);
    }

    public static void RemoveLockFlags(string apiPath)
    {
        var current = Get(apiPath);
        if ((current & LockFlags) == 0)
            return;
        File.SetAttributes(apiPath, current & ~LockFlags);
    }

    public static bool HasLockFlags(string apiPath)
        => (Get(apiPath) & LockFlags) != 0;

    /// <summary>Parse a stored attribute mask (decimal string). Invalid input → 0.</summary>
    public static FileAttributes ParseMask(string? value)
    {
        if (string.IsNullOrEmpty(value))
            return 0;
        return int.TryParse(value, out int parsed) ? (FileAttributes)parsed : 0;
    }

    public static string FormatMask(FileAttributes attributes)
        => ((int)attributes).ToString(System.Globalization.CultureInfo.InvariantCulture);

    /// <summary>Restore an exact attribute mask. A zero mask is applied as Normal.</summary>
    public static void RestoreMask(string apiPath, string storedMask)
    {
        var mask = ParseMask(storedMask);
        if (mask == 0)
            File.SetAttributes(apiPath, FileAttributes.Normal);
        else
            File.SetAttributes(apiPath, mask);
    }

    /// <summary>
    /// Apply (or clear) the lock attribute flags on an item and, optionally,
    /// recursively on all descendants (reparse points are not followed).
    /// Returns the number of items touched (excluding the root when add==false? —
    /// no: always includes every item processed, root included).
    /// </summary>
    public static int ApplyRecursive(string apiPath, bool add, bool recursive)
    {
        int touched = 0;

        if (add) AddLockFlags(apiPath); else RemoveLockFlags(apiPath);
        touched++;

        if (!recursive)
            return touched;

        var stack = new Stack<string>();
        stack.Push(apiPath);
        while (stack.Count > 0)
        {
            var current = stack.Pop();
            string[] entries;
            try
            {
                entries = Directory.GetFileSystemEntries(current);
            }
            catch (Exception)
            {
                continue; // denied or vanished — best effort
            }

            foreach (var entry in entries)
            {
                FileAttributes attrs;
                try
                {
                    attrs = File.GetAttributes(entry);
                }
                catch (Exception)
                {
                    continue;
                }

                try
                {
                    if (add) AddLockFlags(entry); else RemoveLockFlags(entry);
                    touched++;
                }
                catch (Exception)
                {
                    // Best effort: keep going.
                }

                if ((attrs & FileAttributes.Directory) != 0 && (attrs & FileAttributes.ReparsePoint) == 0)
                    stack.Push(entry);
            }
        }

        return touched;
    }

    /// <summary>Human-readable flag names for status output.</summary>
    public static string Describe(FileAttributes attributes)
    {
        var names = new List<string>();
        void Check(FileAttributes flag, string name)
        {
            if ((attributes & flag) == flag)
                names.Add(name);
        }

        if ((attributes & FileAttributes.Directory) != 0) names.Add("Directory");
        Check(FileAttributes.ReadOnly, "ReadOnly");
        Check(FileAttributes.Hidden, "Hidden");
        Check(FileAttributes.System, "System");
        Check(FileAttributes.Archive, "Archive");
        Check(FileAttributes.ReparsePoint, "ReparsePoint");
        Check(FileAttributes.Compressed, "Compressed");
        Check(FileAttributes.Offline, "Offline");
        Check(FileAttributes.NotContentIndexed, "NotContentIndexed");
        Check(FileAttributes.Encrypted, "Encrypted");

        return names.Count == 0 ? "Normal" : string.Join(", ", names);
    }
}

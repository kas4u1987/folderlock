using System.Text.Json;
using System.Text.Json.Serialization;

namespace FolderLock.Core;

/// <summary>
/// The on-disk index of protected items (%APPDATA%\FolderLock\index.json by
/// default, overridable with FOLDERLOCK_INDEX). Writes are atomic
/// (temp file + replace). A corrupt index is moved aside and a fresh one starts,
/// with a warning surfaced to the caller.
/// </summary>
public sealed class VaultIndex
{
    public const int FormatVersion = 1;

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    public string FilePath { get; }

    public List<VaultEntry> Entries { get; } = new();

    /// <summary>
    /// Optional master password verifier (set via 'folderlock master set').
    /// In 'serve' it opens every item, in addition to each item's own password.
    /// </summary>
    public PasswordSpec? MasterPassword { get; set; }

    /// <summary>Non-fatal problems encountered while loading (shown to the user).</summary>
    public List<string> Warnings { get; } = new();

    public VaultIndex(string filePath)
    {
        FilePath = filePath;
        Load();
    }

    public static string DefaultPath
    {
        get
        {
            var env = Environment.GetEnvironmentVariable("FOLDERLOCK_INDEX");
            if (!string.IsNullOrEmpty(env))
                return env;
            var appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
            return Path.Combine(appData, "FolderLock", "index.json");
        }
    }

    private void Load()
    {
        if (!File.Exists(FilePath))
            return;

        IndexDocument? doc;
        try
        {
            doc = JsonSerializer.Deserialize<IndexDocument>(File.ReadAllText(FilePath), JsonOptions);
        }
        catch (Exception ex)
        {
            Warnings.Add($"index file could not be read ({ex.Message}); starting fresh. " +
                         "A copy was kept alongside the index.");
            TryMoveCorruptAside();
            return;
        }

        if (doc is null)
        {
            Warnings.Add("index file was empty; starting fresh.");
            return;
        }

        if (doc.Version != FormatVersion)
            Warnings.Add($"index format version {doc.Version} differs from expected {FormatVersion}; continuing anyway.");

        MasterPassword = doc.MasterPassword;

        foreach (var entry in doc.Entries)
        {
            if (string.IsNullOrWhiteSpace(entry.Path))
            {
                Warnings.Add("skipped an index entry with no path.");
                continue;
            }

            try
            {
                entry.Path = Paths.Normalize(entry.Path);
            }
            catch (UsageException)
            {
                Warnings.Add($"skipped an index entry with an invalid path ('{entry.Path}').");
                continue;
            }

            // Deduplicate by path (case-insensitive), last one wins.
            var existing = Find(entry.Path);
            if (existing != null)
                Entries.Remove(existing);
            Entries.Add(entry);
        }
    }

    private void TryMoveCorruptAside()
    {
        try
        {
            var backup = FilePath + ".corrupt-" + DateTime.UtcNow.ToString("yyyyMMddHHmmssfff");
            File.Move(FilePath, backup);
        }
        catch
        {
            // Best effort; the corrupt file simply stays in place.
        }
    }

    public void Save()
    {
        var dir = Path.GetDirectoryName(FilePath);
        if (!string.IsNullOrEmpty(dir))
            Directory.CreateDirectory(dir);

        var doc = new IndexDocument
        {
            Version = FormatVersion,
            Entries = Entries,
            MasterPassword = MasterPassword,
        };
        var json = JsonSerializer.Serialize(doc, JsonOptions);

        var tmp = FilePath + ".tmp";
        File.WriteAllText(tmp, json);
        File.Move(tmp, FilePath, overwrite: true);
    }

    public VaultEntry? Find(string normalizedPath)
        => Entries.FirstOrDefault(e => string.Equals(e.Path, normalizedPath, StringComparison.OrdinalIgnoreCase));

    /// <summary>Insert or replace the entry for a path (stable Id, refreshes UpdatedAt).</summary>
    public VaultEntry Upsert(VaultEntry entry)
    {
        var existing = Find(entry.Path);
        if (existing != null)
        {
            entry.Id = existing.Id;
            Entries.Remove(existing);
        }
        entry.UpdatedAt = DateTime.UtcNow;
        Entries.Add(entry);
        return entry;
    }

    public bool Remove(string normalizedPath)
    {
        var existing = Find(normalizedPath);
        if (existing == null)
            return false;
        Entries.Remove(existing);
        return true;
    }

    private sealed class IndexDocument
    {
        public int Version { get; set; } = FormatVersion;
        public List<VaultEntry> Entries { get; set; } = new();
        public PasswordSpec? MasterPassword { get; set; }
    }
}

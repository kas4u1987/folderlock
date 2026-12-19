using FolderLock.Core;

namespace FolderLock.Tests;

public class VaultIndexTests : IDisposable
{
    private readonly string _dir;
    private readonly string _file;

    public VaultIndexTests()
    {
        _dir = Path.Combine(Path.GetTempPath(), "fl-index-tests-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_dir);
        _file = Path.Combine(_dir, "index.json");
    }

    public void Dispose()
    {
        try { Directory.Delete(_dir, true); } catch { /* best effort */ }
    }

    [Fact]
    public void Upsert_Find_Remove_Works()
    {
        var index = new VaultIndex(_file);
        var entry = new VaultEntry { Path = @"C:\some\folder" };
        index.Upsert(entry);
        index.Save();

        var reloaded = new VaultIndex(_file);
        var found = reloaded.Find(@"C:\some\folder");
        Assert.NotNull(found);
        Assert.Equal(entry.Id, found.Id);

        Assert.True(reloaded.Remove(@"C:\some\folder"));
        Assert.Null(reloaded.Find(@"C:\some\folder"));
        Assert.False(reloaded.Remove(@"C:\some\folder")); // second remove: gone
    }

    [Fact]
    public void Find_IsCaseInsensitive()
    {
        var index = new VaultIndex(_file);
        index.Upsert(new VaultEntry { Path = @"C:\Some\Folder" });
        index.Save();

        var reloaded = new VaultIndex(_file);
        Assert.NotNull(reloaded.Find(@"c:\some\folder"));
    }

    [Fact]
    public void Upsert_SamePath_ReplacesInsteadOfDuplicating()
    {
        var index = new VaultIndex(_file);
        index.Upsert(new VaultEntry { Path = @"C:\dup", Locked = true });
        index.Upsert(new VaultEntry { Path = @"C:\dup", Locked = false });
        Assert.Single(index.Entries);
        Assert.False(index.Entries[0].Locked);
    }

    [Fact]
    public void Save_LoadsBackAllFields()
    {
        var index = new VaultIndex(_file);
        var entry = new VaultEntry
        {
            Path = @"C:\fields",
            ItemType = "File",
            Locked = true,
            LockedAt = new DateTime(2026, 1, 2, 3, 4, 5, DateTimeKind.Utc),
            DeniedSid = "S-1-5-21-0-0-0-1000",
            DeniedSidName = "TEST\\user",
            OriginalAttributes = "34",
            Password = PasswordHasher.Create("pw", iterations: 1000),
        };
        index.Upsert(entry);
        index.Save();

        var reloaded = new VaultIndex(_file);
        var found = reloaded.Find(@"C:\fields");
        Assert.NotNull(found);
        Assert.Equal(entry.Id, found.Id);
        Assert.True(found.Locked);
        Assert.Equal("File", found.ItemType);
        Assert.Equal(entry.DeniedSid, found.DeniedSid);
        Assert.Equal("34", found.OriginalAttributes);
        Assert.NotNull(found.Password);
        Assert.Equal(entry.Password!.Salt, found.Password.Salt);
        Assert.True(PasswordHasher.Verify("pw", found.Password));
    }

    [Fact]
    public void CorruptIndex_IsMovedAsideAndStartsFresh()
    {
        File.WriteAllText(_file, "{ this is not json !!!");
        var index = new VaultIndex(_file);
        Assert.Empty(index.Entries);
        Assert.NotEmpty(index.Warnings);
        Assert.True(Directory.GetFiles(_dir, "index.json.corrupt-*").Length == 1);
    }

    [Fact]
    public void EmptyIndexFile_LoadsWithoutEntries()
    {
        File.WriteAllText(_file, "");
        var index = new VaultIndex(_file);
        Assert.Empty(index.Entries);
    }

    [Fact]
    public void MissingIndexFile_LoadsEmpty()
    {
        var index = new VaultIndex(Path.Combine(_dir, "no-such-index.json"));
        Assert.Empty(index.Entries);
        Assert.Empty(index.Warnings);
    }

    [Fact]
    public void EntryWithInvalidPath_IsSkippedWithWarning()
    {
        File.WriteAllText(_file, """
        {"Version":1,"Entries":[{"Id":"x","Path":"\u0000invalid\u0001"},{"Id":"y","Path":""}]}
        """);
        var index = new VaultIndex(_file);
        Assert.Empty(index.Entries);
        Assert.True(index.Warnings.Count >= 1);
    }
}

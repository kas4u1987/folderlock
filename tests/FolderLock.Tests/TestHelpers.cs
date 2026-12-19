using FolderLock.Core;

namespace FolderLock.Tests;

/// <summary>
/// In-memory host: captures output, serves queued passwords/confirmations.
/// </summary>
public sealed class FakeHost : IHost
{
    public bool Verbose { get; set; } = true;

    public List<string> Infos { get; } = new();
    public List<string> Warns { get; } = new();

    public Queue<string> Passwords { get; } = new();
    public Queue<bool> Confirmations { get; } = new();

    public void Info(string message) => Infos.Add(message);

    public void Warn(string message) => Warns.Add(message);

    public void Debug(string message) { }

    public bool Confirm(string prompt)
        => Confirmations.Count > 0 ? Confirmations.Dequeue() : false;

    public bool CanPrompt => true;

    public string ReadPassword(string prompt, bool confirm)
        => Passwords.Count > 0
            ? Passwords.Dequeue()
            : throw new InvalidOperationException($"FakeHost: no password queued for prompt '{prompt}'.");

    public string AllInfo => string.Join(Environment.NewLine, Infos);
}

/// <summary>
/// A disposable temporary workspace (directory + index file) for engine tests.
/// </summary>
public sealed class TempWorkspace : IDisposable
{
    public string Root { get; }
    public string IndexFile { get; }

    public TempWorkspace()
    {
        Root = Path.Combine(Path.GetTempPath(), "folderlock-tests-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(Root);
        IndexFile = Path.Combine(Root, "index.json");
    }

    public string PathIn(string relative) => System.IO.Path.Combine(Root, relative);

    public string MakeTree(string relative, params string[] files)
    {
        string dir = PathIn(relative);
        Directory.CreateDirectory(dir);
        foreach (var file in files)
        {
            string fullPath = Path.Combine(dir, file);
            Directory.CreateDirectory(System.IO.Path.GetDirectoryName(fullPath)!);
            File.WriteAllText(fullPath, relative + "/" + file);
        }
        return dir;
    }

    public VaultIndex NewIndex() => new(IndexFile);

    public FolderLockEngine NewEngine(FakeHost host) =>
        new(NewIndex(), host, passwordIterations: 4000);

    public void Dispose()
    {
        try
        {
            // Locked items resist recursive delete (their enumeration is denied).
            // Strip leftover FolderLock deny ACEs first, then clear R/H/S
            // attributes so the tree can always be removed.
            var api = Paths.ToApiPath(Root);
            AclGuard.RemoveFolderLockLikeDenies(api);
            AclGuard.SweepDescendants(api, AclGuard.MakeFolderLockLikeMatcher());

            const FileAttributes strip =
                FileAttributes.ReadOnly | FileAttributes.Hidden | FileAttributes.System;
            foreach (var path in Directory.EnumerateFiles(Root, "*", SearchOption.AllDirectories))
            {
                var a = File.GetAttributes(path);
                if ((a & strip) != 0) File.SetAttributes(path, a & ~strip);
            }
            foreach (var path in Directory.EnumerateDirectories(Root, "*", SearchOption.AllDirectories))
            {
                var a = File.GetAttributes(path);
                if ((a & strip) != 0) File.SetAttributes(path, a & ~strip);
            }

            Directory.Delete(Root, recursive: true);
        }
        catch
        {
            // Best effort.
        }
    }
}

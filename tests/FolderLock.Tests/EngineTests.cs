using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using FolderLock.Core;

namespace FolderLock.Tests;

public class EngineTests
{
    private static PasswordRequest Pw(string value, string tag = "") => new()
    {
        FlagValue = value,
        EnvVarName = "FL_TEST_UNUSED_" + tag + Guid.NewGuid().ToString("N"),
        PromptText = "Password: ",
    };

    private static PasswordRequest Interactive(string tag = "") => new()
    {
        EnvVarName = "FL_TEST_UNSET_" + tag + Guid.NewGuid().ToString("N"),
        PromptText = "Password: ",
    };

    private static int CountLockDenies(string path)
    {
        var sec = new DirectoryInfo(path).GetAccessControl();
        return sec.GetAccessRules(true, true, typeof(SecurityIdentifier))
            .Cast<FileSystemAccessRule>()
            .Count(r => r.AccessControlType == AccessControlType.Deny
                        && (uint)r.FileSystemRights == AclGuard.DenyMask);
    }

    // ------------------------------------------------------------------ lock

    [Fact]
    public void Lock_DeniesAccess_SetsAttributes_RecordsIndex()
    {
        using var ws = new TempWorkspace();
        var vault = ws.MakeTree("vault", "a.txt", "b.txt");
        var file = Path.Combine(vault, "a.txt");

        var host = new FakeHost();
        var engine = ws.NewEngine(host);
        engine.Lock(vault, Pw("pw"), everyone: false, force: false);

        // Reads through the vault are denied.
        Assert.Throws<UnauthorizedAccessException>(() => File.ReadAllText(file));
        Assert.Throws<UnauthorizedAccessException>(() => Directory.GetFileSystemEntries(vault));

        // Attributes now include Hidden+System.
        var attrs = File.GetAttributes(vault);
        Assert.True((attrs & FileAttributes.Hidden) != 0);
        Assert.True((attrs & FileAttributes.System) != 0);

        // Index entry recorded.
        var entry = engine.Index.Find(ws.PathIn("vault"));
        Assert.NotNull(entry);
        Assert.True(entry!.Locked);
        Assert.Equal("Directory", entry.ItemType);
        Assert.NotNull(entry.Password);

        Assert.Contains("Locked", host.AllInfo);
    }

    [Fact]
    public void Lock_RootItemRemainsOperableWhileLocked()
    {
        using var ws = new TempWorkspace();
        var vault = ws.MakeTree("vault", "a.txt");

        var engine = ws.NewEngine(new FakeHost());
        engine.Lock(vault, Pw("pw"), everyone: false, force: false);

        // Operations on the item ITSELF still work while locked (its own path is
        // the endpoint; no traversal through the denied directory is needed):
        // attributes and the security descriptor.
        File.SetAttributes(vault, File.GetAttributes(vault) | FileAttributes.ReadOnly);
        Assert.True((File.GetAttributes(vault) & FileAttributes.ReadOnly) != 0);

        var sec = new DirectoryInfo(vault).GetAccessControl();
        Assert.NotNull(sec);

        // Reading/listing through it is still denied.
        Assert.Throws<UnauthorizedAccessException>(
            () => File.ReadAllText(Path.Combine(vault, "a.txt")));

        // Leave the folder writable again so teardown can delete it cleanly.
        File.SetAttributes(vault, File.GetAttributes(vault) & ~FileAttributes.ReadOnly);
    }

    [Fact]
    public void Unlock_RestoresAccess_AndAttributes()
    {
        using var ws = new TempWorkspace();
        var vault = ws.MakeTree("vault", "a.txt");
        var file = Path.Combine(vault, "a.txt");
        var originalAttrs = File.GetAttributes(vault);

        var host = new FakeHost();
        var engine = ws.NewEngine(host);
        engine.Lock(vault, Pw("pw"), everyone: false, force: false);
        engine.Unlock(vault, Pw("pw"), force: false, fast: false);

        Assert.Equal("vault/a.txt", File.ReadAllText(file));
        Assert.Single(Directory.GetFileSystemEntries(vault));
        Assert.Equal(originalAttrs, File.GetAttributes(vault)); // exact restore

        var entry = engine.Index.Find(ws.PathIn("vault"));
        Assert.NotNull(entry);
        Assert.False(entry!.Locked);
        Assert.Null(entry.LockedAt);
        Assert.Contains("Unlocked", host.AllInfo);
    }

    [Fact]
    public void Unlock_WrongPassword_Throws()
    {
        using var ws = new TempWorkspace();
        var vault = ws.MakeTree("vault");

        var engine = ws.NewEngine(new FakeHost());
        engine.Lock(vault, Pw("right"), everyone: false, force: false);

        var ex = Assert.Throws<FolderLockException>(
            () => engine.Unlock(vault, Pw("wrong"), force: false, fast: false));
        Assert.Contains("incorrect password", ex.Message);
    }

    [Fact]
    public void Lock_AlreadyLocked_Throws_ForceReplacesPassword()
    {
        using var ws = new TempWorkspace();
        var vault = ws.MakeTree("vault");

        var engine = ws.NewEngine(new FakeHost());
        engine.Lock(vault, Pw("pwA"), everyone: false, force: false);

        Assert.Throws<FolderLockException>(() => engine.Lock(vault, Pw("pwB"), everyone: false, force: false));

        engine.Lock(vault, Pw("pwB"), everyone: false, force: true); // force re-lock
        engine.Unlock(vault, Pw("pwB"), force: false, fast: false);  // new password works

        // Re-lock so the wrong-password path is actually exercised (unlocking an
        // already-unlocked item throws "not locked" before checking the password).
        engine.Lock(vault, Pw("pwB"), everyone: false, force: false);
        var ex = Assert.Throws<FolderLockException>(
            () => engine.Unlock(vault, Pw("pwA"), force: false, fast: false));
        Assert.Contains("incorrect password", ex.Message);
    }

    [Fact]
    public void ForceReLock_KeepsOriginalAttributeCapture()
    {
        using var ws = new TempWorkspace();
        var vault = ws.MakeTree("vault");
        var originalAttrs = File.GetAttributes(vault);

        var engine = ws.NewEngine(new FakeHost());
        engine.Lock(vault, Pw("pw"), everyone: false, force: false);
        engine.Lock(vault, Pw("pw2"), everyone: false, force: true); // re-lock: must NOT re-capture Hidden|System
        engine.Unlock(vault, Pw("pw2"), force: false, fast: false);

        Assert.Equal(originalAttrs, File.GetAttributes(vault));
        Assert.False((File.GetAttributes(vault) & FileAttributes.Hidden) != 0);
    }

    [Fact]
    public void Lock_MissingPath_Throws()
    {
        using var ws = new TempWorkspace();
        var engine = ws.NewEngine(new FakeHost());
        var ex = Assert.Throws<FolderLockException>(
            () => engine.Lock(ws.PathIn("nope"), Pw("pw"), everyone: false, force: false));
        Assert.Contains("does not exist", ex.Message);
    }

    [Fact]
    public void Lock_OnFile_Works()
    {
        using var ws = new TempWorkspace();
        var vault = ws.MakeTree("vault", "a.txt");
        var file = Path.Combine(vault, "a.txt");

        var engine = ws.NewEngine(new FakeHost());
        engine.Lock(file, Pw("pw"), everyone: false, force: false);

        Assert.Throws<UnauthorizedAccessException>(() => File.ReadAllText(file));
        var attrs = File.GetAttributes(file);
        Assert.True((attrs & FileAttributes.Hidden) != 0);

        var entry = engine.Index.Find(Path.Combine(vault, "a.txt"));
        Assert.NotNull(entry);
        Assert.Equal("File", entry!.ItemType);

        engine.Unlock(file, Pw("pw"), force: false, fast: false);
        Assert.Equal("vault/a.txt", File.ReadAllText(file));
        Assert.False((File.GetAttributes(file) & FileAttributes.Hidden) != 0);
    }

    [Fact]
    public void Lock_Everything_DeniesEveryoneSid()
    {
        using var ws = new TempWorkspace();
        var vault = ws.MakeTree("vault", "a.txt");
        var file = Path.Combine(vault, "a.txt");

        var engine = ws.NewEngine(new FakeHost());
        engine.Lock(vault, Pw("pw"), everyone: true, force: false);

        Assert.Throws<UnauthorizedAccessException>(() => File.ReadAllText(file));
        var entry = engine.Index.Find(ws.PathIn("vault"));
        Assert.Equal("S-1-1-0", entry!.DeniedSid);

        engine.Unlock(vault, Pw("pw"), force: false, fast: false);
        Assert.Equal("vault/a.txt", File.ReadAllText(file));
        Assert.Equal(0, CountLockDenies(vault));
    }

    [Fact]
    public void ReLockWithDifferentIdentity_CleansStaleAce()
    {
        using var ws = new TempWorkspace();
        var vault = ws.MakeTree("vault");

        var engine = ws.NewEngine(new FakeHost());
        engine.Lock(vault, Pw("pwA"), everyone: true, force: false);
        engine.Lock(vault, Pw("pwB"), everyone: false, force: true); // identity switch

        // Exactly one lock-shaped deny ACE remains (the user one), not two.
        Assert.Equal(1, CountLockDenies(vault));

        engine.Unlock(vault, Pw("pwB"), force: false, fast: false);
        Assert.Equal(0, CountLockDenies(vault));
    }

    [Fact]
    public void Unlock_UnmanagedPath_Throws()
    {
        using var ws = new TempWorkspace();
        var vault = ws.MakeTree("vault");
        var engine = ws.NewEngine(new FakeHost());
        var ex = Assert.Throws<FolderLockException>(
            () => engine.Unlock(vault, Pw("pw"), force: false, fast: false));
        Assert.Contains("not managed", ex.Message);
    }

    [Fact]
    public void Unlock_NotLocked_Throws()
    {
        using var ws = new TempWorkspace();
        var vault = ws.MakeTree("vault");
        var engine = ws.NewEngine(new FakeHost());
        engine.Lock(vault, Pw("pw"), everyone: false, force: false);
        engine.Unlock(vault, Pw("pw"), force: false, fast: false);

        var ex = Assert.Throws<FolderLockException>(
            () => engine.Unlock(vault, Pw("pw"), force: false, fast: false));
        Assert.Contains("not locked", ex.Message);
    }

    [Fact]
    public void Unlock_MovedItem_UpdatesIndexWithoutFs()
    {
        using var ws = new TempWorkspace();
        var vault = ws.MakeTree("vault", "a.txt");

        var host = new FakeHost();
        var engine = ws.NewEngine(host);
        engine.Lock(vault, Pw("pw"), everyone: false, force: false);

        // Move the folder away (rename needs DELETE, which was not denied).
        var moved = ws.PathIn("moved");
        Directory.Move(vault, moved);

        engine.Unlock(vault, Pw("pw"), force: false, fast: false); // old path: missing on disk

        var entry = engine.Index.Find(ws.PathIn("vault"));
        Assert.NotNull(entry);
        Assert.False(entry!.Locked);
        Assert.Contains(host.Warns, w => w.Contains("does not exist"));

        // The deny ACE traveled with the folder: unlocking via the old path could
        // only update the index. The moved folder stays locked until it is
        // recovered at its new path.
        Assert.Throws<UnauthorizedAccessException>(
            () => File.ReadAllText(Path.Combine(moved, "a.txt")));

        var freshEngine = new FolderLockEngine(ws.NewIndex(), host, passwordIterations: 4000);
        freshEngine.Recover(moved, force: true, fast: false);
        Assert.Equal("vault/a.txt", File.ReadAllText(Path.Combine(moved, "a.txt")));
    }

    [Fact]
    public void ProtectedChild_SweptOnUnlock()
    {
        using var ws = new TempWorkspace();
        var vault = ws.MakeTree("vault", "top.txt");
        var sub = Path.Combine(vault, "sub");
        Directory.CreateDirectory(sub);
        var subFile = Path.Combine(sub, "inner.txt");
        File.WriteAllText(subFile, "inner");

        var engine = ws.NewEngine(new FakeHost());
        engine.Lock(vault, Pw("pw"), everyone: false, force: false);

        // Protect 'sub' but preserve inheritance: it keeps a copy of the deny ACE
        // and will no longer receive propagation updates from the root.
        var subSec = new DirectoryInfo(sub).GetAccessControl();
        subSec.SetAccessRuleProtection(isProtected: true, preserveInheritance: true);
        new DirectoryInfo(sub).SetAccessControl((DirectorySecurity)subSec);

        engine.Unlock(vault, Pw("pw"), force: false, fast: false); // full sweep

        Assert.Equal("inner", File.ReadAllText(subFile));
        Assert.Equal("vault/top.txt", File.ReadAllText(Path.Combine(vault, "top.txt")));
    }

    [Fact]
    public void ProtectedChild_FastUnlock_LeavesItDenied_ThenRecoverCleans()
    {
        using var ws = new TempWorkspace();
        var vault = ws.MakeTree("vault", "sub/inner.txt");
        var sub = Path.Combine(vault, "sub");

        var engine = ws.NewEngine(new FakeHost());
        engine.Lock(vault, Pw("pw"), everyone: false, force: false);

        // Protect 'sub' (preserving inheritance) so it keeps a copy of the deny.
        var subSec = new DirectoryInfo(sub).GetAccessControl();
        subSec.SetAccessRuleProtection(isProtected: true, preserveInheritance: true);
        new DirectoryInfo(sub).SetAccessControl((DirectorySecurity)subSec);

        engine.Unlock(vault, Pw("pw"), force: false, fast: true); // skip sweep

        // 'sub' kept its inherited deny...
        Assert.Throws<UnauthorizedAccessException>(() => Directory.GetFileSystemEntries(sub));

        // ...and a follow-up recover (entry-based) sweeps it.
        engine.Lock(vault, Pw("pw"), everyone: false, force: false);
        engine.Recover(vault, force: true, fast: false);
        Assert.Single(Directory.GetFileSystemEntries(sub));
        Assert.Equal("vault/sub/inner.txt", File.ReadAllText(Path.Combine(sub, "inner.txt")));
    }

    // ------------------------------------------------------------ interactive

    [Fact]
    public void Lock_InteractivePrompt_QueuedPasswords()
    {
        using var ws = new TempWorkspace();
        var vault = ws.MakeTree("vault");

        var host = new FakeHost();
        // Lock sets the password (one read); Unlock verifies it (a second read).
        host.Passwords.Enqueue("typed-pw");
        host.Passwords.Enqueue("typed-pw");
        var engine = ws.NewEngine(host);
        engine.Lock(vault, Interactive(), everyone: false, force: false);

        engine.Unlock(vault, Interactive(), force: false, fast: false);
        // Both prompt reads consumed the two queued passwords.
        Assert.Empty(host.Passwords);
    }

    [Fact]
    public void Lock_Interactive_EmptyQueue_Throws()
    {
        using var ws = new TempWorkspace();
        var vault = ws.MakeTree("vault");
        var engine = ws.NewEngine(new FakeHost()); // no passwords queued
        Assert.Throws<InvalidOperationException>(
            () => engine.Lock(vault, Interactive(), everyone: false, force: false));
    }

    // ----------------------------------------------------------- hide/unhide

    [Fact]
    public void Hide_Unhide_TogglesAttributes()
    {
        using var ws = new TempWorkspace();
        var vault = ws.MakeTree("vault");
        var host = new FakeHost();
        var engine = ws.NewEngine(host);

        Assert.True(engine.Hide(new[] { vault }, recursive: false));
        var attrs = File.GetAttributes(vault);
        Assert.True((attrs & FileAttributes.Hidden) != 0);
        Assert.True((attrs & FileAttributes.System) != 0);

        Assert.True(engine.Unhide(new[] { vault }, recursive: false));
        attrs = File.GetAttributes(vault);
        Assert.False((attrs & FileAttributes.Hidden) != 0);
        Assert.False((attrs & FileAttributes.System) != 0);
    }

    [Fact]
    public void Hide_Recursive_TouchesDescendants()
    {
        using var ws = new TempWorkspace();
        var vault = ws.MakeTree("vault", "a.txt", "sub/b.txt", "sub/deep/c.txt");
        var host = new FakeHost();
        var engine = ws.NewEngine(host);

        Assert.True(engine.Hide(new[] { vault }, recursive: true));

        void AssertHidden(string path)
        {
            var a = File.GetAttributes(path);
            Assert.True((a & FileAttributes.Hidden) != 0, path + " not hidden");
            Assert.True((a & FileAttributes.System) != 0, path + " not system");
        }

        AssertHidden(vault);
        AssertHidden(Path.Combine(vault, "a.txt"));
        AssertHidden(Path.Combine(vault, "sub"));
        AssertHidden(Path.Combine(vault, "sub", "b.txt"));
        AssertHidden(Path.Combine(vault, "sub", "deep"));
        AssertHidden(Path.Combine(vault, "sub", "deep", "c.txt"));

        Assert.True(engine.Unhide(new[] { vault }, recursive: true));

        var deepest = File.GetAttributes(Path.Combine(vault, "sub", "deep", "c.txt"));
        Assert.False((deepest & FileAttributes.Hidden) != 0);
        Assert.False((deepest & FileAttributes.System) != 0);
    }

    [Fact]
    public void Hide_MissingPath_ReportedAndFails()
    {
        using var ws = new TempWorkspace();
        var host = new FakeHost();
        var engine = ws.NewEngine(host);
        Assert.False(engine.Hide(new[] { ws.PathIn("ghost") }, recursive: false));
        Assert.Contains(host.Warns, w => w.Contains("does not exist"));
    }

    [Fact]
    public void LockOnHiddenFolder_UnlockRestoresHidden()
    {
        using var ws = new TempWorkspace();
        var vault = ws.MakeTree("vault");
        var engine = ws.NewEngine(new FakeHost());

        engine.Hide(new[] { vault }, recursive: false); // user hid it first
        engine.Lock(vault, Pw("pw"), everyone: false, force: false);
        engine.Unlock(vault, Pw("pw"), force: false, fast: false);

        // Unlock restores the PRE-LOCK attributes, which included Hidden.
        var attrs = File.GetAttributes(vault);
        Assert.True((attrs & FileAttributes.Hidden) != 0);
    }

    [Fact]
    public void Hide_RecordsEntry_ListShowsHidden()
    {
        using var ws = new TempWorkspace();
        var vault = ws.MakeTree("vault", "a.txt");
        var host = new FakeHost();
        var engine = ws.NewEngine(host);

        Assert.True(engine.Hide(new[] { vault }, recursive: false));

        var entry = engine.Index.Find(ws.PathIn("vault"));
        Assert.NotNull(entry);
        Assert.True(entry!.Hidden);
        Assert.False(entry.Locked);
        Assert.Null(entry.Password);

        // list (text) shows the HIDDEN status.
        host.Infos.Clear();
        engine.List(json: false);
        Assert.Contains("HIDDEN", host.AllInfo);

        // list --json reports hidden=true, locked=false.
        host.Infos.Clear();
        engine.List(json: true);
        using var doc = JsonDocument.Parse(host.Infos[^1]);
        var arr = doc.RootElement.GetProperty("entries").EnumerateArray().ToList();
        Assert.Single(arr);
        Assert.True(arr[0].GetProperty("hidden").GetBoolean());
        Assert.False(arr[0].GetProperty("locked").GetBoolean());
    }

    [Fact]
    public void Unhide_HiddenOnly_DropsEntry()
    {
        using var ws = new TempWorkspace();
        var vault = ws.MakeTree("vault");
        var engine = ws.NewEngine(new FakeHost());

        engine.Hide(new[] { vault }, recursive: false);
        Assert.NotNull(engine.Index.Find(ws.PathIn("vault")));

        engine.Unhide(new[] { vault }, recursive: false);
        Assert.Null(engine.Index.Find(ws.PathIn("vault")));
    }

    [Fact]
    public void Unhide_KeepsEntryThatStillHasAPassword()
    {
        using var ws = new TempWorkspace();
        var vault = ws.MakeTree("vault");
        var engine = ws.NewEngine(new FakeHost());

        engine.Lock(vault, Pw("pw"), everyone: false, force: false);
        engine.Unlock(vault, Pw("pw"), force: false, fast: false); // unlocked, password kept
        engine.Hide(new[] { vault }, recursive: false);
        engine.Unhide(new[] { vault }, recursive: false);

        var entry = engine.Index.Find(ws.PathIn("vault"));
        Assert.NotNull(entry);           // kept: it still has a password
        Assert.NotNull(entry!.Password);
        Assert.False(entry.Hidden);
        Assert.False(entry.Locked);
    }

    [Fact]
    public void HideOnLockedItem_UnlockReDerivesHiddenFromRestoredAttributes()
    {
        using var ws = new TempWorkspace();
        var vault = ws.MakeTree("vault");
        var engine = ws.NewEngine(new FakeHost());

        // Visible item: lock, then hide (redundant while locked), then unlock.
        engine.Lock(vault, Pw("pw"), everyone: false, force: false);
        engine.Hide(new[] { vault }, recursive: false);   // sets Hidden=true while locked
        engine.Unlock(vault, Pw("pw"), force: false, fast: false);

        var entry = engine.Index.Find(ws.PathIn("vault"));
        Assert.NotNull(entry);
        Assert.False(entry!.Locked);
        // unlock restored the pre-lock (visible) mask, so Hidden must be false again.
        Assert.False(entry.Hidden);
        Assert.False((File.GetAttributes(vault) & FileAttributes.Hidden) != 0);
    }

    [Fact]
    public void Status_ReportsHidden()
    {
        using var ws = new TempWorkspace();
        var vault = ws.MakeTree("vault");
        var host = new FakeHost();
        var engine = ws.NewEngine(host);

        engine.Hide(new[] { vault }, recursive: false);

        engine.Status(vault, json: true);
        using var doc = JsonDocument.Parse(host.Infos[^1]);
        var root = doc.RootElement;
        Assert.True(root.GetProperty("managed").GetBoolean());
        Assert.True(root.GetProperty("hidden").GetBoolean());
        Assert.False(root.GetProperty("locked").GetBoolean());

        host.Infos.Clear();
        engine.Status(vault, json: false);
        Assert.Contains(host.Infos, l => l.Contains("Hidden:") && l.Contains("yes"));
    }

    // ---------------------------------------------------------------- passwd

    [Fact]
    public void Passwd_SetChangeVerify()
    {
        using var ws = new TempWorkspace();
        var vault = ws.MakeTree("vault");
        var host = new FakeHost();
        var engine = ws.NewEngine(host);

        // Set (no password yet).
        engine.SetPassword(vault, Pw("first"), Pw("unused"), force: false);
        engine.Lock(vault, Pw("first"), everyone: false, force: false);

        // Change (old required).
        engine.SetPassword(vault, Pw("second"), Pw("first"), force: false);
        engine.Unlock(vault, Pw("second"), force: false, fast: false);

        // Wrong old password throws.
        engine.Lock(vault, Pw("second"), everyone: false, force: false);
        var ex = Assert.Throws<FolderLockException>(
            () => engine.SetPassword(vault, Pw("third"), Pw("nope"), force: false));
        Assert.Contains("incorrect current password", ex.Message);

        // Force replaces without the old password.
        engine.SetPassword(vault, Pw("third"), Pw("whatever"), force: true);
        engine.Unlock(vault, Pw("third"), force: false, fast: false);
    }

    [Fact]
    public void Passwd_MissingPath_Throws()
    {
        using var ws = new TempWorkspace();
        var engine = ws.NewEngine(new FakeHost());
        Assert.Throws<FolderLockException>(
            () => engine.SetPassword(ws.PathIn("ghost"), Pw("x"), Pw("y"), force: false));
    }

    // --------------------------------------------------------------- recover

    [Fact]
    public void Recover_WithEntry_RestoresAndKeepsPassword()
    {
        using var ws = new TempWorkspace();
        var vault = ws.MakeTree("vault", "a.txt");
        var file = Path.Combine(vault, "a.txt");

        var host = new FakeHost();
        var engine = ws.NewEngine(host);
        engine.Lock(vault, Pw("pw"), everyone: false, force: false);
        engine.Recover(vault, force: true, fast: false);

        Assert.Equal("vault/a.txt", File.ReadAllText(file));
        var entry = engine.Index.Find(ws.PathIn("vault"));
        Assert.NotNull(entry);
        Assert.False(entry!.Locked);
        Assert.NotNull(entry.Password); // kept
        Assert.Contains("index entry used", host.AllInfo);
    }

    [Fact]
    public void Recover_WithoutEntry_BestEffort_AfterConfirm()
    {
        using var ws = new TempWorkspace();
        var vault = ws.MakeTree("vault", "a.txt");
        var file = Path.Combine(vault, "a.txt");

        var host = new FakeHost();
        var engine = ws.NewEngine(host);
        engine.Lock(vault, Pw("pw"), everyone: false, force: false);

        // Simulate index loss: a fresh engine pointed at an index file that does
        // not exist yet (NewIndex() would load the entry the lock just saved).
        var freshEngine = new FolderLockEngine(
            new VaultIndex(ws.PathIn("lost-index.json")), host, passwordIterations: 4000);

        // Declined confirmation: nothing changes.
        host.Confirmations.Enqueue(false);
        freshEngine.Recover(vault, force: false, fast: false);
        Assert.Throws<UnauthorizedAccessException>(() => File.ReadAllText(file));

        // Accepted: deny removed, attributes left as-is.
        host.Confirmations.Enqueue(true);
        freshEngine.Recover(vault, force: false, fast: false);
        Assert.Equal("vault/a.txt", File.ReadAllText(file));
        var attrs = File.GetAttributes(vault);
        Assert.True((attrs & FileAttributes.Hidden) != 0); // still hidden — user can 'unhide'
    }

    [Fact]
    public void Recover_NothingToDo_Reports()
    {
        using var ws = new TempWorkspace();
        var vault = ws.MakeTree("vault");
        var host = new FakeHost();
        var engine = ws.NewEngine(host);
        engine.Recover(vault, force: true, fast: false);
        Assert.Contains("Nothing to recover", host.AllInfo);
    }

    // ---------------------------------------------------------------- remove

    [Fact]
    public void Remove_DropsEntry_ItemStaysLocked_UntilRecover()
    {
        using var ws = new TempWorkspace();
        var vault = ws.MakeTree("vault", "a.txt");
        var file = Path.Combine(vault, "a.txt");

        var host = new FakeHost();
        var engine = ws.NewEngine(host);
        engine.Lock(vault, Pw("pw"), everyone: false, force: false);

        engine.Remove(vault, force: true);
        Assert.Null(engine.Index.Find(ws.PathIn("vault")));
        Assert.Throws<UnauthorizedAccessException>(() => File.ReadAllText(file));

        // Without an entry, recover is best-effort.
        var freshEngine = new FolderLockEngine(ws.NewIndex(), host, passwordIterations: 4000);
        freshEngine.Recover(vault, force: true, fast: false);
        Assert.Equal("vault/a.txt", File.ReadAllText(file));
    }

    [Fact]
    public void Remove_LockedWithoutForce_AskedForConfirmation()
    {
        using var ws = new TempWorkspace();
        var vault = ws.MakeTree("vault");
        var host = new FakeHost();
        var engine = ws.NewEngine(host);
        engine.Lock(vault, Pw("pw"), everyone: false, force: false);

        host.Confirmations.Enqueue(false);
        engine.Remove(vault, force: false);
        Assert.NotNull(engine.Index.Find(ws.PathIn("vault"))); // still there

        host.Confirmations.Enqueue(true);
        engine.Remove(vault, force: false);
        Assert.Null(engine.Index.Find(ws.PathIn("vault")));
    }

    [Fact]
    public void Remove_Unmanaged_ReportsNoop()
    {
        using var ws = new TempWorkspace();
        var host = new FakeHost();
        var engine = ws.NewEngine(host);
        engine.Remove(ws.PathIn("vault"), force: true);
        Assert.Contains("not managed", host.AllInfo);
    }

    // ------------------------------------------------------- list/status/json

    [Fact]
    public void List_JsonOutput_Parses()
    {
        using var ws = new TempWorkspace();
        var vault = ws.MakeTree("vault");
        var host = new FakeHost();
        var engine = ws.NewEngine(host);
        engine.Lock(vault, Pw("pw"), everyone: false, force: false);

        engine.List(json: true);
        using var doc = JsonDocument.Parse(host.Infos[^1]);
        var root = doc.RootElement;
        Assert.Equal(1, root.GetProperty("entries").GetArrayLength());
        Assert.True(root.GetProperty("entries")[0].GetProperty("locked").GetBoolean());
        Assert.True(root.GetProperty("entries")[0].GetProperty("passwordSet").GetBoolean());
    }

    [Fact]
    public void Status_JsonOutput_Parses()
    {
        using var ws = new TempWorkspace();
        var vault = ws.MakeTree("vault");
        var host = new FakeHost();
        var engine = ws.NewEngine(host);
        engine.Lock(vault, Pw("pw"), everyone: false, force: false);

        engine.Status(vault, json: true);
        using var doc = JsonDocument.Parse(host.Infos[^1]);
        var root = doc.RootElement;
        Assert.True(root.GetProperty("managed").GetBoolean());
        Assert.True(root.GetProperty("locked").GetBoolean());
        Assert.True(root.GetProperty("denyAcePresent").GetBoolean());
        Assert.True(root.GetProperty("passwordSet").GetBoolean());
    }

    [Fact]
    public void Status_Unmanaged_StillReportsLiveState()
    {
        using var ws = new TempWorkspace();
        var vault = ws.MakeTree("vault");
        var host = new FakeHost();
        var engine = ws.NewEngine(host);

        engine.Status(vault, json: true);
        using var doc = JsonDocument.Parse(host.Infos[^1]);
        var root = doc.RootElement;
        Assert.False(root.GetProperty("managed").GetBoolean());
        Assert.True(root.GetProperty("exists").GetBoolean());

        var notes = root.GetProperty("notes").EnumerateArray().Select(n => n.GetString()).ToList();
        Assert.Contains(notes, n => n!.Contains("not managed"));
    }

    [Fact]
    public void List_Empty_ReportsHint()
    {
        using var ws = new TempWorkspace();
        var host = new FakeHost();
        var engine = ws.NewEngine(host);
        engine.List(json: false);
        Assert.Contains("No items tracked", host.AllInfo);
    }
}

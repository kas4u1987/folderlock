using System.Security.AccessControl;
using System.Security.Principal;
using FolderLock.Core;

namespace FolderLock.Tests;

public class AclGuardTests : IDisposable
{
    private readonly string _root;
    private readonly string _apiRoot;
    private readonly SecurityIdentifier _user = AclGuard.CurrentUserId();
    private readonly FileSystemAccessRule _rule;

    public AclGuardTests()
    {
        _root = Path.Combine(Path.GetTempPath(), "fl-acl-tests-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_root);
        _apiRoot = Paths.ToApiPath(_root);
        _rule = AclGuard.BuildRule(_user);
    }

    public void Dispose()
    {
        try { Directory.Delete(_root, true); } catch { /* best effort */ }
    }

    private string MakeNestedTree()
    {
        var sub = Path.Combine(_root, "sub");
        var deep = Path.Combine(sub, "deep");
        Directory.CreateDirectory(deep);
        File.WriteAllText(Path.Combine(deep, "f.txt"), "content");
        return deep;
    }

    private static int CountLockDenies(string path)
    {
        var sec = new DirectoryInfo(path).GetAccessControl();
        return sec.GetAccessRules(true, true, typeof(SecurityIdentifier))
            .Cast<FileSystemAccessRule>()
            .Count(r => r.AccessControlType == AccessControlType.Deny
                        && (uint)r.FileSystemRights == AclGuard.DenyMask);
    }

    [Fact]
    public void ApplyDeny_BlocksEnumerationAndReads_RemoveDeny_Restores()
    {
        var deep = MakeNestedTree();
        var file = Path.Combine(deep, "f.txt");

        // Baseline: everything works.
        Assert.Equal("content", File.ReadAllText(file));
        Assert.Single(Directory.GetFileSystemEntries(_root));

        AclGuard.ApplyDeny(_apiRoot, _rule);

        // Enumeration of the root and reads through it are denied.
        Assert.Throws<UnauthorizedAccessException>(() => Directory.GetFileSystemEntries(_root));
        Assert.Throws<UnauthorizedAccessException>(() => File.ReadAllText(file));

        // The security descriptor itself is still readable (READ_CONTROL not denied).
        Assert.True(AclGuard.HasDeny(_apiRoot, _rule));

        // Attributes can still be written (WRITE_ATTRIBUTES not denied).
        File.SetAttributes(_root, File.GetAttributes(_root) | FileAttributes.Hidden);

        Assert.True(AclGuard.RemoveDeny(_apiRoot, _rule));
        Assert.Equal("content", File.ReadAllText(file));
        Assert.Single(Directory.GetFileSystemEntries(_root));
        Assert.False(AclGuard.HasDeny(_apiRoot, _rule));
    }

    [Fact]
    public void ApplyDeny_PropagatesToChildren_RemoveDeny_PropagatesRemoval()
    {
        MakeNestedTree();
        AclGuard.ApplyDeny(_apiRoot, _rule);

        var sub = Path.Combine(_root, "sub");
        Assert.Equal(1, CountLockDenies(sub)); // inherited copy present

        Assert.True(AclGuard.RemoveDeny(_apiRoot, _rule));

        // Propagation removed the inherited copies automatically.
        Assert.Equal(0, CountLockDenies(sub));
        Assert.Equal(0, CountLockDenies(Path.Combine(sub, "deep")));
    }

    [Fact]
    public void ApplyDeny_IsIdempotent_OnlyOneAce()
    {
        AclGuard.ApplyDeny(_apiRoot, _rule);
        AclGuard.ApplyDeny(_apiRoot, _rule);
        Assert.Equal(1, CountLockDenies(_root));
    }

    [Fact]
    public void RemoveMatching_KeepsUnrelatedDenies()
    {
        var sec = new DirectoryInfo(_apiRoot).GetAccessControl();
        sec.AddAccessRule(_rule);
        sec.AddAccessRule(new FileSystemAccessRule(_user, FileSystemRights.WriteData, AccessControlType.Deny));
        new DirectoryInfo(_apiRoot).SetAccessControl((DirectorySecurity)sec);

        Assert.True(AclGuard.RemoveDeny(_apiRoot, _rule));

        var after = new DirectoryInfo(_apiRoot).GetAccessControl()
            .GetAccessRules(true, false, typeof(SecurityIdentifier))
            .Cast<FileSystemAccessRule>()
            .Where(r => r.AccessControlType == AccessControlType.Deny)
            .ToList();
        Assert.Single(after);
        Assert.Equal((uint)FileSystemRights.WriteData, (uint)after[0].FileSystemRights);
    }

    [Fact]
    public void ProtectedChild_KeepsDenyAfterRootUnlock_SweepCleansIt()
    {
        var deep = MakeNestedTree();
        var file = Path.Combine(deep, "f.txt");
        var sub = Path.Combine(_root, "sub");

        AclGuard.ApplyDeny(_apiRoot, _rule);

        // Protect 'sub' but preserve inheritance: it keeps a copy of the deny ACE
        // and will no longer receive propagation updates from the root.
        var subSec = new DirectoryInfo(sub).GetAccessControl();
        subSec.SetAccessRuleProtection(isProtected: true, preserveInheritance: true);
        new DirectoryInfo(sub).SetAccessControl((DirectorySecurity)subSec);

        // Unlock the root.
        Assert.True(AclGuard.RemoveDeny(_apiRoot, _rule));

        // Propagation could not reach 'sub' (protected) — it is still denied.
        Assert.Equal(1, CountLockDenies(sub));
        Assert.Throws<UnauthorizedAccessException>(() => Directory.GetFileSystemEntries(sub));

        // A fast unlock would leave it like this...
        var matcher = (Func<FileSystemAccessRule, bool>)(r => AclGuard.IsLockRule(r, _rule));
        var stats = AclGuard.SweepDescendants(_apiRoot, matcher);

        // ...the sweep finds and cleans it; cleaning 'sub' re-propagates to 'deep'.
        Assert.True(stats.ItemsScanned >= 3);
        Assert.True(stats.ItemsCleaned >= 1);
        Assert.Equal(0, CountLockDenies(sub));
        Assert.Equal("content", File.ReadAllText(file));
        Assert.Single(Directory.GetFileSystemEntries(sub));
    }

    [Fact]
    public void SweepDescendants_DoesNotFollowReparsePoints()
    {
        // Create a junction pointing back at an ancestor to prove no infinite loop.
        var link = Path.Combine(_root, "link");
        Directory.CreateDirectory(Path.Combine(_root, "target"));
        var psi = new System.Diagnostics.ProcessStartInfo("cmd.exe",
            $"/c mklink /J \"{link}\" \"{_root}\"")
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
        };
        using var proc = System.Diagnostics.Process.Start(psi);
        proc!.WaitForExit();
        Assert.True(Directory.Exists(link), "mklink /J failed");

        try
        {
            var matcher = (Func<FileSystemAccessRule, bool>)(r => AclGuard.IsLockRule(r, _rule));
            // Completes (no hang) even though 'link' points at the root itself.
            var stats = AclGuard.SweepDescendants(_apiRoot, matcher);
            Assert.True(stats.ItemsScanned >= 0);
        }
        finally
        {
            Directory.Delete(link); // junction only
        }
    }

    [Fact]
    public void RemoveFolderLockLikeDenies_MatchesShapeAndIdentity()
    {
        AclGuard.ApplyDeny(_apiRoot, _rule);

        // An unrelated deny (Everyone, write-only mask) must NOT match.
        var sec = new DirectoryInfo(_apiRoot).GetAccessControl();
        sec.AddAccessRule(new FileSystemAccessRule(AclGuard.EveryoneIdentity,
            FileSystemRights.WriteData, AccessControlType.Deny));
        new DirectoryInfo(_apiRoot).SetAccessControl((DirectorySecurity)sec);

        int removed = AclGuard.RemoveFolderLockLikeDenies(_apiRoot);
        Assert.Equal(1, removed);

        var remaining = new DirectoryInfo(_apiRoot).GetAccessControl()
            .GetAccessRules(true, false, typeof(SecurityIdentifier))
            .Cast<FileSystemAccessRule>()
            .Where(r => r.AccessControlType == AccessControlType.Deny)
            .ToList();
        Assert.Single(remaining);
        Assert.Equal((uint)FileSystemRights.WriteData, (uint)remaining[0].FileSystemRights);
    }

    [Fact]
    public void BuildRule_HasExpectedShape()
    {
        Assert.Equal(AccessControlType.Deny, _rule.AccessControlType);
        Assert.Equal(AclGuard.DenyMask, (uint)_rule.FileSystemRights);
        Assert.Equal(
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
            _rule.InheritanceFlags);
        Assert.Equal(PropagationFlags.None, _rule.PropagationFlags);
        Assert.Equal(_user.Value, _rule.IdentityReference.Value);
    }

    [Fact]
    public void BuildRule_ForFile_HasNoInheritanceFlags()
    {
        // .NET refuses inheritable ACEs on a file's security descriptor
        // ("No flags can be set"), so file rules must carry InheritanceFlags.None.
        var fileRule = AclGuard.BuildRule(_user, isDirectory: false);
        Assert.Equal(InheritanceFlags.None, fileRule.InheritanceFlags);
        Assert.Equal(AclGuard.DenyMask, (uint)fileRule.FileSystemRights);
        Assert.Equal(AccessControlType.Deny, fileRule.AccessControlType);

        var file = Path.Combine(_root, "f.txt");
        File.WriteAllText(file, "content");
        var apiFile = Paths.ToApiPath(file);

        AclGuard.ApplyDeny(apiFile, fileRule);
        Assert.Throws<UnauthorizedAccessException>(() => File.ReadAllText(file));
        Assert.True(AclGuard.HasDeny(apiFile, fileRule));
        Assert.True(AclGuard.RemoveDeny(apiFile, fileRule));
        Assert.Equal("content", File.ReadAllText(file));
    }

    [Fact]
    public void DescribeSid_KnownSids()
    {
        Assert.Equal("Everyone", AclGuard.DescribeSid("S-1-1-0"));
        Assert.Contains("\\", AclGuard.DescribeSid(_user.Value)); // DOMAIN\name or MACHINE\name
        Assert.Equal("S-1-5-21-BOGUS", AclGuard.DescribeSid("S-1-5-21-BOGUS")); // untranslatable → raw
    }
}

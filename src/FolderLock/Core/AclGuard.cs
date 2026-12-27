using System.Security.AccessControl;
using System.Security.Principal;

namespace FolderLock.Core;

/// <summary>
/// The deny-ACE engine.
///
/// A lock adds one Deny ACE to the item:
///   mask 0xA9 = FILE_READ_DATA|FILE_LIST_DIRECTORY (0x01)
///             | FILE_READ_EA                        (0x08)
///             | FILE_EXECUTE|FILE_TRAVERSE          (0x20)
///             | FILE_READ_ATTRIBUTES                (0x80)
///   flags  = ContainerInherit | ObjectInherit, propagated to the whole tree.
///
/// Deliberately NOT denied: WriteData, AppendData, WriteEA, WriteAttributes,
/// DELETE, DELETE_CHILD, WRITE_DAC, WRITE_OWNER and READ_CONTROL (implicit).
/// That keeps the item restorable while locked: FolderLock can always read the
/// security descriptor (READ_CONTROL) and rewrite it (WRITE_DAC), so unlock and
/// recover never deadlock — and removing the ACE from the root propagates the
/// removal to every descendant automatically.
///
/// Note (.NET 10): security descriptors are accessed through DirectoryInfo /
/// FileInfo extension methods; DirectoryInfo works for file paths as well, so
/// this class always uses DirectoryInfo.
/// </summary>
public static class AclGuard
{
    /// <summary>Raw access mask denied by a lock ACE (see class remarks).</summary>
    public const uint DenyMask = 0x000000A9;

    public static readonly SecurityIdentifier EveryoneIdentity = new(WellKnownSidType.WorldSid, null);

    public static SecurityIdentifier CurrentUserId()
    {
        var sid = WindowsIdentity.GetCurrent().User;
        if (sid is null)
            throw new FolderLockException("could not determine the current user's SID.");
        return sid;
    }

    public static SecurityIdentifier ResolveIdentity(string? sidString)
        => string.IsNullOrEmpty(sidString) ? CurrentUserId() : new SecurityIdentifier(sidString);

    /// <summary>Build the lock deny rule for an identity (directory semantics).</summary>
    public static FileSystemAccessRule BuildRule(SecurityIdentifier identity)
        => BuildRule(identity, isDirectory: true);

    /// <summary>
    /// Build the lock deny rule for an identity.
    /// </summary>
    /// <param name="identity">The principal to deny.</param>
    /// <param name="isDirectory">
    /// Directories get inheritable ACEs so the deny propagates to the whole tree.
    /// Files must use <see cref="InheritanceFlags.None"/>: .NET refuses to add
    /// inheritable ACEs to a file's security descriptor ("No flags can be set"),
    /// and files have no children to propagate to anyway.
    /// </param>
    public static FileSystemAccessRule BuildRule(SecurityIdentifier identity, bool isDirectory)
        => new(identity, (FileSystemRights)DenyMask,
            isDirectory
                ? InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit
                : InheritanceFlags.None,
            PropagationFlags.None,
            AccessControlType.Deny);

    public static FileSystemAccessRule BuildRuleForEntry(VaultEntry entry)
        => BuildRule(ResolveIdentity(entry.DeniedSid), entry.ItemType != "File");

    /// <summary>True when <paramref name="rule"/> matches the FolderLock lock shape.</summary>
    public static bool IsLockRule(FileSystemAccessRule rule, FileSystemAccessRule expected)
        => rule.AccessControlType == AccessControlType.Deny
        && (uint)rule.FileSystemRights == (uint)expected.FileSystemRights
        && string.Equals(rule.IdentityReference.Value, expected.IdentityReference.Value, StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// Predicate for "looks like a FolderLock deny": Deny, granted to the current
    /// user or Everyone, and every denied right is within our read-deny mask.
    /// Used by `recover` when the index entry is gone.
    /// </summary>
    public static Func<FileSystemAccessRule, bool> MakeFolderLockLikeMatcher()
    {
        var current = CurrentUserId().Value;
        var everyone = EveryoneIdentity.Value;
        return rule =>
        {
            if (rule.AccessControlType != AccessControlType.Deny)
                return false;
            uint mask = (uint)rule.FileSystemRights;
            if (mask == 0 || (mask & ~DenyMask) != 0)
                return false;
            string sid = rule.IdentityReference.Value;
            return string.Equals(sid, current, StringComparison.OrdinalIgnoreCase)
                || string.Equals(sid, everyone, StringComparison.OrdinalIgnoreCase);
        };
    }

    private static bool IsDirectory(string apiPath)
    {
        try
        {
            return (File.GetAttributes(apiPath) & FileAttributes.Directory) != 0;
        }
        catch (Exception)
        {
            return true; // default to directory semantics; the real error surfaces later
        }
    }

    private static FileSystemSecurity GetSecurity(string apiPath)
    {
        try
        {
            return IsDirectory(apiPath)
                ? new DirectoryInfo(apiPath).GetAccessControl()
                : new FileInfo(apiPath).GetAccessControl();
        }
        catch (DirectoryNotFoundException)
        {
            throw new FolderLockException("path does not exist.");
        }
        catch (FileNotFoundException)
        {
            throw new FolderLockException("path does not exist.");
        }
    }

    private static void SetSecurity(string apiPath, FileSystemSecurity security)
    {
        try
        {
            if (IsDirectory(apiPath))
                new DirectoryInfo(apiPath).SetAccessControl((DirectorySecurity)security);
            else
                new FileInfo(apiPath).SetAccessControl((FileSecurity)security);
        }
        catch (UnauthorizedAccessException)
        {
            throw new FolderLockException(
                "access denied while writing permissions — the item may require an elevated prompt " +
                "(items under e.g. C:\\Program Files usually do).");
        }
    }

    /// <summary>
    /// Add the lock deny ACE to the item (idempotent: any pre-existing matching
    /// rule is removed first). For directories, Windows propagates the ACE to
    /// every descendant as part of the write.
    /// </summary>
    /// <param name="extraCleanup">
    /// Optional additional rules to remove before adding ours — used when
    /// re-locking with a different identity so stale FolderLock denies do not
    /// accumulate.
    /// </param>
    public static void ApplyDeny(string apiPath, FileSystemAccessRule rule,
        Func<FileSystemAccessRule, bool>? extraCleanup = null)
    {
        var security = GetSecurity(apiPath);
        RemoveMatching(security, rule);
        if (extraCleanup != null)
        {
            var extra = security
                .GetAccessRules(true, true, typeof(SecurityIdentifier))
                .Cast<FileSystemAccessRule>()
                .Where(extraCleanup)
                .ToList();
            foreach (var match in extra)
                security.RemoveAccessRule(match);
        }
        security.AddAccessRule(rule);
        SetSecurity(apiPath, security);
    }

    /// <summary>
    /// Remove the lock deny ACE from the item. Returns false when no matching
    /// rule was present. Removal propagates to descendants (except those with a
    /// protected DACL — see <see cref="SweepDescendants"/>).
    /// </summary>
    public static bool RemoveDeny(string apiPath, FileSystemAccessRule rule)
    {
        var security = GetSecurity(apiPath);
        int removed = RemoveMatching(security, rule);
        if (removed == 0)
            return false;
        SetSecurity(apiPath, security);
        return true;
    }

    /// <summary>Check whether the item's own security descriptor contains the rule.</summary>
    public static bool HasDeny(string apiPath, FileSystemAccessRule rule)
    {
        var security = GetSecurity(apiPath);
        return security
            .GetAccessRules(true, true, typeof(SecurityIdentifier))
            .Cast<FileSystemAccessRule>()
            .Any(r => IsLockRule(r, rule));
    }

    /// <summary>
    /// Remove every rule matching <paramref name="rule"/> from a security
    /// descriptor (explicit and inherited copies). Returns how many were removed.
    /// </summary>
    public static int RemoveMatching(FileSystemSecurity security, FileSystemAccessRule rule)
    {
        var matches = security
            .GetAccessRules(true, true, typeof(SecurityIdentifier))
            .Cast<FileSystemAccessRule>()
            .Where(r => IsLockRule(r, rule))
            .ToList();

        foreach (var match in matches)
            security.RemoveAccessRule(match);

        return matches.Count;
    }

    public sealed class SweepStats
    {
        public int ItemsScanned;
        public int ItemsCleaned;
        public int RulesRemoved;
        public int Unreachable;
    }

    /// <summary>
    /// Walk the whole tree below <paramref name="rootApiPath"/> and remove any
    /// leftover matching deny rules. Needed because descendants with a protected
    /// DACL (inheritance disabled) do not receive propagation updates when the
    /// root ACE is removed; they keep their inherited copy until cleaned here.
    /// Each item's own descriptor is cleaned before its children are enumerated,
    /// because a still-denied directory cannot be listed. Reparse points
    /// (junctions/symlinks) are not followed.
    /// </summary>
    public static SweepStats SweepDescendants(
        string rootApiPath,
        Func<FileSystemAccessRule, bool> isMatch,
        Action<int>? progress = null)
    {
        var stats = new SweepStats();
        var stack = new Stack<string>();
        stack.Push(rootApiPath);

        while (stack.Count > 0)
        {
            var current = stack.Pop();

            string[] entries;
            try
            {
                entries = Directory.GetFileSystemEntries(current);
            }
            catch (UnauthorizedAccessException)
            {
                stats.Unreachable++;
                continue;
            }
            catch (DirectoryNotFoundException)
            {
                continue;
            }
            catch (Exception)
            {
                continue;
            }

            foreach (var entry in entries)
            {
                stats.ItemsScanned++;

                FileAttributes attrs;
                try
                {
                    attrs = File.GetAttributes(entry);
                }
                catch (Exception)
                {
                    stats.Unreachable++;
                    continue;
                }

                bool isDirectory = (attrs & FileAttributes.Directory) != 0;

                // Clean this item's own descriptor first — it may still carry the
                // inherited deny (protected ancestor), and while it does, neither
                // it nor its children can be listed or read.
                try
                {
                    FileSystemSecurity security = isDirectory
                        ? new DirectoryInfo(entry).GetAccessControl()
                        : new FileInfo(entry).GetAccessControl();
                    var matches = security
                        .GetAccessRules(true, true, typeof(SecurityIdentifier))
                        .Cast<FileSystemAccessRule>()
                        .Where(isMatch)
                        .ToList();
                    if (matches.Count > 0)
                    {
                        foreach (var match in matches)
                            security.RemoveAccessRule(match);
                        if (isDirectory)
                            new DirectoryInfo(entry).SetAccessControl((DirectorySecurity)security);
                        else
                            new FileInfo(entry).SetAccessControl((FileSecurity)security);
                        stats.ItemsCleaned++;
                        stats.RulesRemoved += matches.Count;
                    }
                }
                catch (Exception)
                {
                    // Cannot touch this item's descriptor; enumeration below will
                    // fail for it too and be counted as unreachable.
                }

                if (isDirectory && (attrs & FileAttributes.ReparsePoint) == 0)
                    stack.Push(entry);

                if (progress != null && stats.ItemsScanned % 5000 == 0)
                    progress(stats.ItemsScanned);
            }
        }

        return stats;
    }

    /// <summary>
    /// Walk the tree below <paramref name="rootApiPath"/> and re-add
    /// <paramref name="rule"/> to descendants whose DACL is protected (they did
    /// not receive the ACE when it was re-applied to the root). Unprotected
    /// descendants already got the ACE through propagation and are skipped.
    /// Idempotent: items that already carry a matching rule are left alone.
    /// Reparse points are not followed.
    /// </summary>
    public static SweepStats ReapplyDenyToProtected(string rootApiPath, FileSystemAccessRule rule)
    {
        var stats = new SweepStats();
        var stack = new Stack<string>();
        stack.Push(rootApiPath);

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
                continue;
            }

            foreach (var entry in entries)
            {
                stats.ItemsScanned++;

                FileAttributes attrs;
                try
                {
                    attrs = File.GetAttributes(entry);
                }
                catch (Exception)
                {
                    stats.Unreachable++;
                    continue;
                }

                bool isDirectory = (attrs & FileAttributes.Directory) != 0;

                try
                {
                    FileSystemSecurity security = isDirectory
                        ? new DirectoryInfo(entry).GetAccessControl()
                        : new FileInfo(entry).GetAccessControl();

                    bool protectedDacl = isDirectory
                        ? ((DirectorySecurity)security).AreAccessRulesProtected
                        : ((FileSecurity)security).AreAccessRulesProtected;

                    if (!protectedDacl)
                        continue; // propagation already covered it

                    bool alreadyHasRule = security
                        .GetAccessRules(true, true, typeof(SecurityIdentifier))
                        .Cast<FileSystemAccessRule>()
                        .Any(r => IsLockRule(r, rule));

                    if (!alreadyHasRule)
                    {
                        security.AddAccessRule(isDirectory
                            ? rule
                            : BuildRule(ResolveIdentity(rule.IdentityReference.Value), isDirectory: false));
                        if (isDirectory)
                            new DirectoryInfo(entry).SetAccessControl((DirectorySecurity)security);
                        else
                            new FileInfo(entry).SetAccessControl((FileSecurity)security);
                        stats.ItemsCleaned++;
                        stats.RulesRemoved++;
                    }
                }
                catch (Exception)
                {
                    // Cannot touch this item's descriptor; best effort.
                }

                if (isDirectory && (attrs & FileAttributes.ReparsePoint) == 0)
                    stack.Push(entry);
            }
        }

        return stats;
    }

    /// <summary>
    /// Best-effort recovery without an index entry: remove FolderLock-like deny
    /// ACEs from the item's own descriptor. Returns how many were removed.
    /// </summary>
    public static int RemoveFolderLockLikeDenies(string apiPath)
    {
        var matcher = MakeFolderLockLikeMatcher();
        var security = GetSecurity(apiPath);
        int removed = 0;
        var matches = security
            .GetAccessRules(true, true, typeof(SecurityIdentifier))
            .Cast<FileSystemAccessRule>()
            .Where(matcher)
            .ToList();
        foreach (var match in matches)
        {
            security.RemoveAccessRule(match);
            removed++;
        }
        if (removed > 0)
            SetSecurity(apiPath, security);
        return removed;
    }

    /// <summary>Human-readable name for a SID string (falls back to the raw SID).</summary>
    public static string DescribeSid(string? sidString)
    {
        if (string.IsNullOrEmpty(sidString))
            return CurrentUserId().ToString();

        if (string.Equals(sidString, EveryoneIdentity.Value, StringComparison.OrdinalIgnoreCase))
            return "Everyone";

        try
        {
            var sid = new SecurityIdentifier(sidString);
            var account = (NTAccount)sid.Translate(typeof(NTAccount));
            return account.Value;
        }
        catch (Exception)
        {
            return sidString;
        }
    }
}

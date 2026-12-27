using System.Security.AccessControl;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace FolderLock.Core;

/// <summary>
/// All FolderLock operations, independent of the CLI layer. Console output goes
/// through <see cref="IHost"/> so the engine is fully testable.
/// </summary>
public sealed class FolderLockEngine
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    private readonly VaultIndex _index;
    private readonly IHost _host;
    private readonly int? _passwordIterations;

    public FolderLockEngine(VaultIndex index, IHost host, int? passwordIterations = null)
    {
        _index = index;
        _host = host;
        _passwordIterations = passwordIterations;
    }

    public VaultIndex Index => _index;

    private readonly record struct ResolvedPath(string Normalized, string Api, Paths.ItemState State);

    private ResolvedPath ResolvePath(string input)
    {
        var normalized = Paths.Normalize(input);
        var api = Paths.ToApiPath(normalized);
        var state = Paths.Probe(api);
        return new ResolvedPath(normalized, api, state);
    }

    // ------------------------------------------------------------------ lock

    public void Lock(string pathInput, PasswordRequest password, bool everyone, bool force)
    {
        var rp = ResolvePath(pathInput);
        if (rp.State == Paths.ItemState.Missing)
            throw new FolderLockException($"'{rp.Normalized}' does not exist.");

        var entry = _index.Find(rp.Normalized);
        bool wasLocked = entry?.Locked == true;

        if (entry is { Locked: true } && !force)
            throw new FolderLockException(
                $"'{rp.Normalized}' is already locked. Use --force to re-lock with a new password, or unlock it first.");

        string? newPassword = null;
        if (entry?.Password is not null && !force)
        {
            var candidate = PasswordResolver.Resolve(password, _host, confirm: false);
            if (!PasswordHasher.Verify(candidate, entry.Password))
                throw new FolderLockException($"incorrect password for '{rp.Normalized}'.");
            _host.Debug("password verified against the stored verifier");
        }
        else
        {
            // Setting (or replacing) the password.
            newPassword = PasswordResolver.Resolve(password, _host);
        }

        var identity = everyone ? AclGuard.EveryoneIdentity : AclGuard.CurrentUserId();
        var rule = AclGuard.BuildRule(identity, rp.State != Paths.ItemState.File);

        // Remove any previous FolderLock deny ACEs first: the identity may have
        // changed since the last lock (e.g. --everyone added or removed), and a
        // stale deny would survive an unlock that only removes the current rule.
        var cleanupSids = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            identity.Value,
            AclGuard.CurrentUserId().Value,
            AclGuard.EveryoneIdentity.Value,
        };
        if (!string.IsNullOrEmpty(entry?.DeniedSid))
            cleanupSids.Add(entry.DeniedSid!);

        // Capture the attributes to restore on unlock — but keep the original
        // capture when force-re-locking an already locked item.
        string originalAttributes = entry is { Locked: true }
            ? entry.OriginalAttributes
            : Attributes.FormatMask(Attributes.Get(rp.Api));

        AclGuard.ApplyDeny(rp.Api, rule, r =>
            r.AccessControlType == AccessControlType.Deny &&
            (uint)r.FileSystemRights == AclGuard.DenyMask &&
            cleanupSids.Contains(r.IdentityReference.Value));

        Attributes.AddLockFlags(rp.Api);

        entry ??= new VaultEntry();
        entry.Path = rp.Normalized;
        entry.ItemType = rp.State == Paths.ItemState.Directory ? "Directory" : "File";
        entry.Locked = true;
        entry.LockedAt = DateTime.UtcNow;
        entry.DeniedSid = identity.Value;
        entry.DeniedSidName = AclGuard.DescribeSid(identity.Value);
        entry.OriginalAttributes = originalAttributes;
        if (newPassword is not null)
            entry.Password = PasswordHasher.Create(newPassword, _passwordIterations);

        _index.Upsert(entry);
        _index.Save();

        _host.Info($"Locked {rp.Normalized}");
        string passwordNote = newPassword is not null
            ? (wasLocked ? "Password changed" : "Password set")
            : "Password verified";
        _host.Info($"{passwordNote} for '{rp.Normalized}' (denied for {entry.DeniedSidName}).");
    }

    // ---------------------------------------------------------------- unlock

    public void Unlock(string pathInput, PasswordRequest password, bool force, bool fast)
    {
        var rp = ResolvePath(pathInput);
        var entry = _index.Find(rp.Normalized);

        if (entry is null)
            throw new FolderLockException(
                $"'{rp.Normalized}' is not managed by FolderLock (no index entry). " +
                $"If the index was lost, use: folderlock recover \"{pathInput}\"");

        if (!entry.Locked && !force)
            throw new FolderLockException($"'{rp.Normalized}' is not locked.");
        if (!entry.Locked)
            _host.Warn($"'{rp.Normalized}' is not marked as locked in the index; removing deny permissions anyway.");

        if (rp.State == Paths.ItemState.Missing)
            _host.Warn($"'{rp.Normalized}' does not exist on disk — updating the index only.");

        if (!force)
        {
            if (entry.Password is null)
            {
                _host.Warn("no password is stored for this item — unlocking without verification.");
            }
            else
            {
                var candidate = PasswordResolver.Resolve(password, _host, confirm: false);
                if (!PasswordHasher.Verify(candidate, entry.Password))
                    throw new FolderLockException($"incorrect password for '{rp.Normalized}'.");
            }
        }

        if (rp.State != Paths.ItemState.Missing)
        {
            var rule = AclGuard.BuildRuleForEntry(entry);
            bool removedRoot = false;
            try
            {
                removedRoot = AclGuard.RemoveDeny(rp.Api, rule);
            }
            catch (FolderLockException ex)
            {
                _host.Warn(ex.Message);
            }

            if (!removedRoot)
                _host.Warn("no FolderLock deny ACE was found on the item — it may have been removed already.");

            if (!fast)
                SweepWithProgress(rp.Api, r => AclGuard.IsLockRule(r, rule), "unlock");

            try
            {
                Attributes.RestoreMask(rp.Api, entry.OriginalAttributes);
            }
            catch (Exception ex)
            {
                _host.Warn($"could not restore attributes: {ex.Message}");
            }

            // Re-derive the hidden flag from the restored (pre-lock) attribute mask so
            // a 'hide' issued while locked does not leave the item reported as hidden.
            entry.Hidden = (Attributes.ParseMask(entry.OriginalAttributes) & FileAttributes.Hidden) != 0;
        }

        entry.Locked = false;
        entry.LockedAt = null;
        _index.Upsert(entry);
        _index.Save();

        _host.Info($"Unlocked {rp.Normalized}");
    }

    // ---------------------------------------------------------- hide / unhide

    public bool Hide(string[] pathInputs, bool recursive) => SetFlags(pathInputs, add: true, recursive);

    public bool Unhide(string[] pathInputs, bool recursive) => SetFlags(pathInputs, add: false, recursive);

    private bool SetFlags(string[] pathInputs, bool add, bool recursive)
    {
        bool allOk = true;
        bool indexChanged = false;

        foreach (var input in pathInputs)
        {
            string normalized;
            string api;
            try
            {
                normalized = Paths.Normalize(input);
                api = Paths.ToApiPath(normalized);
            }
            catch (FolderLockException ex)
            {
                _host.Warn($"skipped '{input}': {ex.Message}");
                allOk = false;
                continue;
            }

            var state = Paths.Probe(api);
            if (state == Paths.ItemState.Missing)
            {
                _host.Warn($"skipped '{normalized}': path does not exist.");
                allOk = false;
                continue;
            }

            try
            {
                int touched = Attributes.ApplyRecursive(api, add, recursive);
                string descendants = recursive && touched > 1 ? $" (+{touched - 1} descendant item(s))" : "";
                _host.Info($"{(add ? "Hid" : "Unhid")} {normalized}{descendants}");
            }
            catch (Exception ex)
            {
                _host.Warn($"skipped '{normalized}': {ex.Message}");
                allOk = false;
                continue;
            }

            // Record the item so 'list' can show it and 'unhide' can find it again.
            // Only the top-level path is tracked (even with --recursive): the entry
            // represents the user's intent, and descendants are covered by it.
            var entry = _index.Find(normalized);
            if (add)
            {
                entry ??= new VaultEntry { Path = normalized };
                entry.ItemType = state == Paths.ItemState.Directory ? "Directory" : "File";
                entry.Hidden = true;
                _index.Upsert(entry);
                indexChanged = true;
            }
            else if (entry is not null)
            {
                entry.Hidden = false;
                if (!entry.Locked && entry.Password is null)
                {
                    // Purely hidden and visible again — nothing left worth tracking.
                    _index.Remove(normalized);
                }
                else
                {
                    _index.Upsert(entry);
                }
                indexChanged = true;
            }

            var tracked = _index.Find(normalized);
            if (tracked is { Locked: true })
                _host.Info($"note: '{normalized}' is locked — 'unlock' will restore its original attributes.");
        }

        if (indexChanged)
            _index.Save();

        return allOk;
    }

    // ------------------------------------------------------------- list/status

    public List<VaultEntry> ListEntries() =>
        _index.Entries.OrderBy(e => e.Path, StringComparer.OrdinalIgnoreCase).ToList();

    public void List(bool json)
    {
        var entries = ListEntries();

        if (json)
        {
            var payload = new Dictionary<string, object?>
            {
                ["index"] = _index.FilePath,
                ["entries"] = entries.Select(EntryToJson).ToList(),
            };
            _host.Info(JsonSerializer.Serialize(payload, JsonOptions));
            return;
        }

        if (entries.Count == 0)
        {
            _host.Info("No items tracked. Use 'folderlock lock <path>' or 'folderlock hide <path>'.");
            return;
        }

        foreach (var entry in entries)
        {
            string status = entry.Locked ? "LOCKED" : entry.Hidden ? "HIDDEN" : "unlocked";
            var details = new List<string>();
            if (entry.Password is not null)
                details.Add("password set");
            else if (entry.Locked)
                details.Add("no password");
            if (!string.IsNullOrEmpty(entry.DeniedSid))
                details.Add("denied for " + AclGuard.DescribeSid(entry.DeniedSid));
            if (entry.Locked && entry.LockedAt.HasValue)
                details.Add("locked " + entry.LockedAt.Value.ToString("yyyy-MM-dd HH:mm"));

            var line = $"[{status,-8}] {entry.Path}";
            if (details.Count > 0)
                line += "  (" + string.Join(", ", details) + ")";

            var state = Paths.Probe(Paths.ToApiPath(entry.Path));
            if (state == Paths.ItemState.Missing)
                line += "  [path missing on disk]";

            _host.Info(line);
        }

        _host.Info($"{entries.Count} item(s) in the index ({_index.FilePath}).");
    }

    public void Status(string pathInput, bool json)
    {
        var rp = ResolvePath(pathInput);
        var entry = _index.Find(rp.Normalized);
        var notes = new List<string>();

        bool? denyPresent = null;
        if (rp.State != Paths.ItemState.Missing)
        {
            try
            {
                var rules = entry is not null
                    ? new[] { AclGuard.BuildRuleForEntry(entry) }
                    : new[] { AclGuard.BuildRule(AclGuard.CurrentUserId()), AclGuard.BuildRule(AclGuard.EveryoneIdentity) };
                denyPresent = rules.Any(r => AclGuard.HasDeny(rp.Api, r));
            }
            catch (Exception)
            {
                notes.Add("could not read the item's permissions.");
            }
        }

        string? attributes = null;
        if (rp.State is Paths.ItemState.File or Paths.ItemState.Directory)
        {
            try
            {
                attributes = Attributes.Describe(Attributes.Get(rp.Api));
            }
            catch (Exception)
            {
                notes.Add("could not read the item's attributes.");
            }
        }

        if (entry is null)
            notes.Add("not managed by FolderLock (no index entry).");
        else if (entry.Locked && denyPresent == false)
            notes.Add("the index says locked, but no FolderLock deny ACE is present (removed externally?).");
        else if (!entry.Locked && denyPresent == true)
            notes.Add("the index says unlocked, but a FolderLock deny ACE is present (locked externally?).");

        if (json)
        {
            var payload = new Dictionary<string, object?>
            {
                ["path"] = rp.Normalized,
                ["managed"] = entry is not null,
                ["exists"] = rp.State != Paths.ItemState.Missing,
                ["itemType"] = rp.State is Paths.ItemState.File or Paths.ItemState.Directory
                    ? (rp.State == Paths.ItemState.Directory ? "Directory" : "File")
                    : null,
                ["locked"] = entry?.Locked,
                ["hidden"] = entry?.Hidden,
                ["denyAcePresent"] = denyPresent,
                ["attributes"] = attributes,
                ["passwordSet"] = entry?.Password is not null,
                ["deniedFor"] = entry is not null && !string.IsNullOrEmpty(entry.DeniedSid)
                    ? AclGuard.DescribeSid(entry.DeniedSid)
                    : null,
                ["lockedAt"] = entry?.LockedAt,
                ["notes"] = notes,
            };
            _host.Info(JsonSerializer.Serialize(payload, JsonOptions));
            return;
        }

        _host.Info($"Path:        {rp.Normalized}");
        _host.Info($"Exists:      {(rp.State != Paths.ItemState.Missing ? "yes" : "no")}");
        if (rp.State is Paths.ItemState.File or Paths.ItemState.Directory)
            _host.Info($"Type:        {(rp.State == Paths.ItemState.Directory ? "Directory" : "File")}");
        _host.Info($"Managed:     {(entry is not null ? "yes (index entry)" : "no")}");
        if (entry is not null)
        {
            _host.Info($"Locked:      {(entry.Locked ? "yes" : "no")}");
            _host.Info($"Hidden:      {(entry.Hidden ? "yes" : "no")}");
            _host.Info($"Password:    {(entry.Password is not null ? "set (" + entry.Password.Algorithm + ", " + entry.Password.Iterations.ToString("N0") + " iterations)" : "not set")}");
            if (!string.IsNullOrEmpty(entry.DeniedSid))
                _host.Info($"Denied for:  {AclGuard.DescribeSid(entry.DeniedSid)}");
            if (entry.LockedAt.HasValue)
                _host.Info($"Locked at:   {entry.LockedAt:yyyy-MM-dd HH:mm:ss} UTC");
        }
        if (denyPresent.HasValue)
            _host.Info($"Deny ACE:    {(denyPresent.Value ? "present" : "not present")}");
        if (attributes is not null)
            _host.Info($"Attributes:  {attributes}");
        foreach (var note in notes)
            _host.Info($"Note:        {note}");
    }

    private static Dictionary<string, object?> EntryToJson(VaultEntry entry) => new()
    {
        ["id"] = entry.Id,
        ["path"] = entry.Path,
        ["itemType"] = entry.ItemType,
        ["locked"] = entry.Locked,
        ["hidden"] = entry.Hidden,
        ["passwordSet"] = entry.Password is not null,
        ["deniedSid"] = entry.DeniedSid,
        ["deniedFor"] = string.IsNullOrEmpty(entry.DeniedSid) ? null : AclGuard.DescribeSid(entry.DeniedSid),
        ["lockedAt"] = entry.LockedAt,
        ["updatedAt"] = entry.UpdatedAt,
        ["originalAttributes"] = entry.OriginalAttributes,
    };

    // ----------------------------------------------------------------- passwd

    public void SetPassword(string pathInput, PasswordRequest newPassword, PasswordRequest oldPassword, bool force)
    {
        var rp = ResolvePath(pathInput);
        if (rp.State == Paths.ItemState.Missing)
            throw new FolderLockException($"'{rp.Normalized}' does not exist.");

        var entry = _index.Find(rp.Normalized);

        if (entry?.Password is not null && !force)
        {
            var current = PasswordResolver.Resolve(oldPassword, _host, confirm: false);
            if (!PasswordHasher.Verify(current, entry.Password))
                throw new FolderLockException("incorrect current password.");
        }

        var fresh = PasswordResolver.Resolve(newPassword, _host);

        bool hadPassword = entry?.Password is not null;
        entry ??= new VaultEntry();
        entry.Path = rp.Normalized;
        entry.ItemType = rp.State == Paths.ItemState.Directory ? "Directory" : "File";
        entry.Password = PasswordHasher.Create(fresh, _passwordIterations);
        if (entry.OriginalAttributes == "0")
            entry.OriginalAttributes = Attributes.FormatMask(Attributes.Get(rp.Api));

        _index.Upsert(entry);
        _index.Save();

        _host.Info(hadPassword
            ? $"Password changed for '{rp.Normalized}'."
            : $"Password set for '{rp.Normalized}'.");
    }

    // ------------------------------------------------------ master password

    /// <summary>True when a master password is set (the serve-wide key).</summary>
    public bool HasMasterPassword => _index.MasterPassword is not null;

    /// <summary>
    /// Set or change the master password — the one password that opens every
    /// item in 'serve', in addition to each item's own password.
    /// </summary>
    public void SetMasterPassword(PasswordRequest newPassword, PasswordRequest oldPassword, bool force)
    {
        if (_index.MasterPassword is not null && !force)
        {
            var current = PasswordResolver.Resolve(oldPassword, _host, confirm: false);
            if (!PasswordHasher.Verify(current, _index.MasterPassword))
                throw new FolderLockException("incorrect current master password.");
        }

        var fresh = PasswordResolver.Resolve(newPassword, _host);
        bool hadOne = _index.MasterPassword is not null;
        _index.MasterPassword = PasswordHasher.Create(fresh, _passwordIterations);
        _index.Save();

        _host.Info(hadOne
            ? "Master password changed. It opens every item in 'serve'."
            : "Master password set. It opens every item in 'serve' (besides each item's own password).");
    }

    public void ClearMasterPassword()
    {
        if (_index.MasterPassword is null)
        {
            _host.Info("No master password is set.");
            return;
        }

        _index.MasterPassword = null;
        _index.Save();
        _host.Info("Master password cleared. 'serve' falls back to each item's own password.");
    }

    public void MasterPasswordStatus()
    {
        if (_index.MasterPassword is null)
            _host.Info("Master password: not set. Use 'folderlock master set' to create one " +
                       "(it opens every item in 'serve').");
        else
            _host.Info($"Master password: set ({_index.MasterPassword.Algorithm}, " +
                       $"{_index.MasterPassword.Iterations:N0} iterations). " +
                       "It opens every item in 'serve'.");
    }

    // ---------------------------------------------------------------- recover

    public void Recover(string pathInput, bool force, bool fast)
    {
        var rp = ResolvePath(pathInput);
        if (rp.State == Paths.ItemState.Missing)
            throw new FolderLockException($"'{rp.Normalized}' does not exist.");

        var entry = _index.Find(rp.Normalized);

        if (entry is not null)
        {
            var rule = AclGuard.BuildRuleForEntry(entry);
            bool removedRoot = false;
            try
            {
                removedRoot = AclGuard.RemoveDeny(rp.Api, rule);
            }
            catch (FolderLockException ex)
            {
                _host.Warn(ex.Message);
            }

            AclGuard.SweepStats? swept = fast
                ? null
                : SweepWithProgress(rp.Api, AclGuard.MakeFolderLockLikeMatcher(), "recover");

            try
            {
                Attributes.RestoreMask(rp.Api, entry.OriginalAttributes);
            }
            catch (Exception ex)
            {
                _host.Warn($"could not restore attributes: {ex.Message}");
            }

            bool wasLocked = entry.Locked;
            entry.Locked = false;
            entry.LockedAt = null;
            _index.Upsert(entry);
            _index.Save();

            _host.Info($"Recovered '{rp.Normalized}' (index entry used; password kept).");
            if (!removedRoot && (swept?.ItemsCleaned ?? 0) == 0)
                _host.Warn("no FolderLock deny ACE was present — the item may already have been accessible.");
            if (!wasLocked)
                _host.Debug("the index entry was not marked as locked.");
            return;
        }

        // No index entry — best-effort cleanup, confirm unless forced.
        if (!force && !_host.Confirm(
                $"'{rp.Normalized}' is not in the FolderLock index. " +
                "Remove FolderLock-style deny permissions from it and its descendants?"))
        {
            _host.Info("Aborted.");
            return;
        }

        int removedRootBestEffort;
        try
        {
            removedRootBestEffort = AclGuard.RemoveFolderLockLikeDenies(rp.Api);
        }
        catch (FolderLockException ex)
        {
            _host.Warn(ex.Message);
            removedRootBestEffort = 0;
        }

        var sweptStats = fast ? null : SweepWithProgress(rp.Api, AclGuard.MakeFolderLockLikeMatcher(), "recover");
        int cleaned = sweptStats?.ItemsCleaned ?? 0;

        if (removedRootBestEffort == 0 && cleaned == 0)
        {
            _host.Info($"Nothing to recover on '{rp.Normalized}': no FolderLock-style deny permissions were found.");
            if (Attributes.HasLockFlags(rp.Api))
                _host.Info("The item still has Hidden/System attributes — use 'folderlock unhide' to show it again.");
            return;
        }

        _host.Info($"Recovered '{rp.Normalized}': removed {removedRootBestEffort} deny ACE(s) from the item " +
                   $"and leftover denies from {cleaned} descendant item(s).");
        _host.Info("Attributes were left as-is — use 'folderlock unhide' if the item should be visible again.");
    }

    // ----------------------------------------------------------------- remove

    public void Remove(string pathInput, bool force)
    {
        var normalized = Paths.Normalize(pathInput);
        var entry = _index.Find(normalized);

        if (entry is null)
        {
            _host.Info($"'{normalized}' is not managed by FolderLock — nothing to remove.");
            return;
        }

        if (entry.Locked && !force && !_host.Confirm(
                $"'{normalized}' is still locked on disk. Remove its index entry anyway? " +
                "(Access can be restored later with 'folderlock recover'.)"))
        {
            _host.Info("Aborted.");
            return;
        }

        _index.Remove(normalized);
        _index.Save();

        _host.Info($"Removed the index entry for '{normalized}'.");
        if (entry.Locked)
            _host.Warn("The item is still locked on disk — run 'folderlock recover' to restore access " +
                       "without an index entry.");
    }

    // --------------------------------------------------------------- helpers

    private AclGuard.SweepStats SweepWithProgress(
        string api, Func<FileSystemAccessRule, bool> matcher, string opName)
    {
        long lastReported = 0;
        var stats = AclGuard.SweepDescendants(api, matcher, scanned =>
        {
            if (scanned / 10_000 != lastReported / 10_000)
            {
                lastReported = scanned;
                _host.Info($"  sweeping... {scanned:N0} items checked");
            }
        });

        _host.Debug($"{opName} sweep: scanned={stats.ItemsScanned} cleaned={stats.ItemsCleaned} " +
                    $"rules={stats.RulesRemoved} unreachable={stats.Unreachable}");

        if (stats.ItemsCleaned > 0)
            _host.Info($"Removed leftover deny permissions from {stats.ItemsCleaned} item(s) " +
                       "(protected ACLs do not receive automatic updates).");
        if (stats.Unreachable > 0)
            _host.Warn($"{stats.Unreachable} item(s) could not be reached during the sweep " +
                       "(other deny rules may apply to them).");

        return stats;
    }
}

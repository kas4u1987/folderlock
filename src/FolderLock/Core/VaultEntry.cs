namespace FolderLock.Core;

/// <summary>
/// One protected item (file or folder) in the index.
/// </summary>
public sealed class VaultEntry
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N");

    /// <summary>Absolute, normalized user-form path.</summary>
    public string Path { get; set; } = "";

    /// <summary>"Directory" or "File" — captured when the item was locked.</summary>
    public string ItemType { get; set; } = "Directory";

    public bool Locked { get; set; }

    /// <summary>
    /// True when FolderLock's <c>hide</c> has marked this item hidden (Hidden+System
    /// attributes) while it is not locked. Set by <c>hide</c>, cleared by <c>unhide</c>;
    /// <c>unlock</c> re-derives it from the restored attribute mask so it never goes
    /// stale. Locking itself does not set this — a locked item is reported as LOCKED.
    /// </summary>
    public bool Hidden { get; set; }

    /// <summary>Null until a password has been set for this item.</summary>
    public PasswordSpec? Password { get; set; }

    public DateTime? LockedAt { get; set; }
    public DateTime? UpdatedAt { get; set; }

    /// <summary>SID string of the principal denied by the lock ACE (user or S-1-1-0).</summary>
    public string? DeniedSid { get; set; }

    /// <summary>Display name of the denied principal, for human output.</summary>
    public string? DeniedSidName { get; set; }

    /// <summary>
    /// FileAttributes mask (decimal string of the raw int) to restore on unlock.
    /// Captured when the item was locked.
    /// </summary>
    public string OriginalAttributes { get; set; } = "0";
}

/// <summary>
/// Password verifier parameters. The password itself is never stored.
/// </summary>
public sealed class PasswordSpec
{
    public const string AlgorithmName = "PBKDF2-HMAC-SHA256";

    public string Algorithm { get; set; } = AlgorithmName;
    public int Iterations { get; set; } = PasswordHasher.DefaultIterations;

    /// <summary>Base64-encoded random salt.</summary>
    public string Salt { get; set; } = "";

    /// <summary>Base64-encoded derived key.</summary>
    public string Hash { get; set; } = "";
}

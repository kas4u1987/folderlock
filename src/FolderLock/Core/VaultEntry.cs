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

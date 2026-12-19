using System.Security.Cryptography;

namespace FolderLock.Core;

/// <summary>
/// PBKDF2-HMAC-SHA256 password verifier. 600k iterations (OWASP 2023 guidance),
/// 16-byte random salt, 32-byte derived key.
/// </summary>
public static class PasswordHasher
{
    public const int DefaultIterations = 600_000;
    private const int SaltBytes = 16;
    private const int KeyBytes = 32;

    /// <summary>Create a fresh verifier for a password.</summary>
    /// <param name="iterations">
    /// Override the iteration count (tests use a small value to stay fast;
    /// production callers should leave it at the default).
    /// </param>
    public static PasswordSpec Create(string password, int? iterations = null)
    {
        if (string.IsNullOrEmpty(password))
            throw new FolderLockException("password cannot be empty.");

        int count = iterations ?? DefaultIterations;
        if (count <= 0)
            throw new FolderLockException("iteration count must be positive.");

        var salt = RandomNumberGenerator.GetBytes(SaltBytes);
        var hash = Derive(password, salt, count);
        return new PasswordSpec
        {
            Algorithm = PasswordSpec.AlgorithmName,
            Iterations = count,
            Salt = Convert.ToBase64String(salt),
            Hash = Convert.ToBase64String(hash),
        };
    }

    /// <summary>Verify a password against a stored verifier (constant-time compare).</summary>
    public static bool Verify(string? password, PasswordSpec? spec)
    {
        if (password is null || spec is null)
            return false;
        if (password.Length == 0)
            return false;
        if (spec.Algorithm != PasswordSpec.AlgorithmName)
            return false;
        if (spec.Iterations <= 0)
            return false;

        byte[] salt, hash;
        try
        {
            salt = Convert.FromBase64String(spec.Salt);
            hash = Convert.FromBase64String(spec.Hash);
        }
        catch (FormatException)
        {
            return false;
        }

        if (salt.Length == 0 || hash.Length == 0)
            return false;

        var candidate = Derive(password, salt, spec.Iterations);
        return CryptographicOperations.FixedTimeEquals(candidate, hash);
    }

    private static byte[] Derive(string password, byte[] salt, int iterations)
        => Rfc2898DeriveBytes.Pbkdf2(password, salt, iterations, HashAlgorithmName.SHA256, KeyBytes);
}

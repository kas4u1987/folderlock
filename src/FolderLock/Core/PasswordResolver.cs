namespace FolderLock.Core;

/// <summary>
/// Where a password may come from, in priority order:
///   1. --password &lt;value&gt;
///   2. --password-stdin (first line of stdin)
///   3. environment variable (FOLDERLOCK_PASSWORD / FOLDERLOCK_OLD_PASSWORD)
///   4. interactive masked prompt
/// </summary>
public sealed class PasswordRequest
{
    public string? FlagValue { get; init; }
    public bool UseStdin { get; init; }
    public string EnvVarName { get; init; } = "FOLDERLOCK_PASSWORD";
    public string PromptText { get; init; } = "Password: ";

    /// <summary>True when the password comes from an interactive prompt (typos matter → confirm).</summary>
    public bool IsInteractive =>
        FlagValue is null && !UseStdin &&
        string.IsNullOrEmpty(Environment.GetEnvironmentVariable(EnvVarName));
}

public static class PasswordResolver
{
    /// <summary>
    /// Resolve the password for a request. <paramref name="host"/> is used for the
    /// interactive prompt. Throws <see cref="FolderLockException"/> when no source
    /// is available or the value is invalid.
    /// </summary>
    /// <param name="confirm">
    /// When true (and the password comes from an interactive prompt), ask for a
    /// re-type to catch typos. Defaults to the request's <see cref="PasswordRequest.IsInteractive"/>.
    /// </param>
    public static string Resolve(PasswordRequest request, IHost host, bool? confirm = null)
    {
        if (request.FlagValue is not null)
            return Validate(request.FlagValue);

        if (request.UseStdin)
        {
            string? line;
            try
            {
                line = Console.In.ReadLine();
            }
            catch (Exception ex)
            {
                throw new FolderLockException($"could not read password from stdin: {ex.Message}");
            }
            if (line is null)
                throw new FolderLockException("--password-stdin was given but stdin is empty.");
            host.Debug("password read from stdin");
            return Validate(line);
        }

        var env = Environment.GetEnvironmentVariable(request.EnvVarName);
        if (!string.IsNullOrEmpty(env))
        {
            host.Debug($"password read from {request.EnvVarName}");
            return Validate(env);
        }

        if (!host.CanPrompt)
            throw new FolderLockException(
                "no password provided — use --password, --password-stdin, or set " +
                request.EnvVarName + " (interactive input is not available).");

        bool useConfirm = confirm ?? request.IsInteractive;
        return Validate(host.ReadPassword(request.PromptText, useConfirm));
    }

    private static string Validate(string password)
    {
        if (password.Length == 0)
            throw new FolderLockException("password cannot be empty.");
        return password;
    }
}

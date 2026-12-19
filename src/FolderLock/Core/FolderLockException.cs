namespace FolderLock.Core;

/// <summary>
/// Exception carrying a user-friendly message and a process exit code.
/// </summary>
public class FolderLockException : Exception
{
    public int ExitCode { get; }

    public FolderLockException(string message, int exitCode = 1) : base(message)
    {
        ExitCode = exitCode;
    }
}

/// <summary>
/// Exception for bad command lines (exit code 2).
/// </summary>
public sealed class UsageException : FolderLockException
{
    public UsageException(string message) : base(message, 2)
    {
    }
}

namespace FolderLock.Core;

/// <summary>
/// Output/input abstraction so the engine is testable without a real console.
/// </summary>
public interface IHost
{
    bool Verbose { get; }

    /// <summary>Normal informational output (stdout).</summary>
    void Info(string message);

    /// <summary>Warnings (stderr).</summary>
    void Warn(string message);

    /// <summary>Detailed diagnostics, only printed when Verbose.</summary>
    void Debug(string message);

    /// <summary>Ask a yes/no question. Returns false when input is unavailable.</summary>
    bool Confirm(string prompt);

    /// <summary>
    /// Obtain a password (possibly masked/confirmed). Implementations decide how
    /// to present the prompt; <paramref name="confirm"/> asks for a re-type.
    /// </summary>
    string ReadPassword(string prompt, bool confirm);

    /// <summary>
    /// True when an interactive keyboard prompt is possible (real console input).
    /// The password resolver uses this to decide between prompting and failing.
    /// </summary>
    bool CanPrompt { get; }
}

/// <summary>Console-backed host for real CLI use.</summary>
public sealed class ConsoleHost : IHost
{
    public bool Verbose { get; set; }

    public void Info(string message) => Console.Out.WriteLine(message);

    public void Warn(string message) => Console.Error.WriteLine("warning: " + message);

    public void Debug(string message)
    {
        if (Verbose)
            Console.Error.WriteLine("[debug] " + message);
    }

    public bool Confirm(string prompt) => Prompt.ConfirmYesNo(prompt);

    public string ReadPassword(string prompt, bool confirm) => Prompt.ReadSecretFlow(prompt, confirm);

    public bool CanPrompt => !Console.IsInputRedirected;
}

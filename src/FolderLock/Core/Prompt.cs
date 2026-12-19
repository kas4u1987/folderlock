using System.Text;

namespace FolderLock.Core;

/// <summary>
/// Interactive console input: masked password entry and yes/no confirmation.
/// </summary>
public static class Prompt
{
    /// <summary>
    /// Read a password showing '*' per character. Enter finishes, Backspace
    /// deletes, Escape cancels.
    /// </summary>
    public static string ReadSecret(string prompt)
    {
        Console.Write(prompt);
        var buffer = new StringBuilder();

        while (true)
        {
            ConsoleKeyInfo key;
            try
            {
                key = Console.ReadKey(intercept: true);
            }
            catch (Exception)
            {
                // No interactive console available — fall back to a line read.
                Console.WriteLine();
                string? line = Console.ReadLine();
                return line ?? throw new FolderLockException("could not read password (input is not available).");
            }

            if (key.Key == ConsoleKey.Enter)
            {
                Console.WriteLine();
                break;
            }

            if (key.Key == ConsoleKey.Backspace)
            {
                if (buffer.Length > 0)
                {
                    buffer.Remove(buffer.Length - 1, 1);
                    Console.Write("\b \b");
                }
                continue;
            }

            if (key.Key == ConsoleKey.Escape)
                throw new FolderLockException("cancelled.");

            if (key.Modifiers == 0 && !char.IsControl(key.KeyChar))
            {
                buffer.Append(key.KeyChar);
                Console.Write('*');
            }
        }

        return buffer.ToString();
    }

    /// <summary>
    /// Read a password, optionally asking for confirmation (re-type). Used when a
    /// NEW password is being set, to catch typos.
    /// </summary>
    public static string ReadSecretFlow(string prompt, bool confirm)
    {
        while (true)
        {
            var first = ReadSecret(prompt);
            if (!confirm)
                return first;

            var second = ReadSecret("Repeat for confirmation: ");
            if (string.Equals(first, second, StringComparison.Ordinal))
                return first;

            Console.WriteLine("passwords did not match — try again.");
        }
    }

    public static bool ConfirmYesNo(string prompt)
    {
        Console.Write(prompt + " [y/N]: ");
        string? line;
        try
        {
            line = Console.ReadLine();
        }
        catch (Exception)
        {
            return false;
        }

        if (line is null)
            return false;

        line = line.Trim();
        return line.Equals("y", StringComparison.OrdinalIgnoreCase)
            || line.Equals("yes", StringComparison.OrdinalIgnoreCase);
    }
}

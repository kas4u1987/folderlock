using System.Text;

namespace FolderLock.Core;

/// <summary>
/// Interactive console input: masked password entry and yes/no confirmation.
/// </summary>
public static class Prompt
{
    /// <summary>
    /// Read a password showing '*' per character. Enter finishes, Backspace
    /// deletes, Escape cancels. Shift/CapsLock/AltGr characters (uppercase,
    /// symbols) are captured like any other printable character.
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

            switch (ProcessKey(key, buffer))
            {
                case KeyResult.Finished:
                    Console.WriteLine();
                    return buffer.ToString();
                case KeyResult.Deleted:
                    Console.Write("\b \b");
                    break;
                case KeyResult.Appended:
                    Console.Write('*');
                    break;
                case KeyResult.Cancelled:
                    throw new FolderLockException("cancelled.");
                // Ignored: control combinations — no echo, no capture.
            }
        }
    }

    internal enum KeyResult
    {
        Appended,
        Deleted,
        Finished,
        Cancelled,
        Ignored,
    }

    /// <summary>
    /// One keypress of <see cref="ReadSecret"/>: mutates <paramref name="buffer"/>
    /// and says what to echo. Pure logic so it can be unit-tested without a console.
    /// </summary>
    internal static KeyResult ProcessKey(ConsoleKeyInfo key, StringBuilder buffer)
    {
        if (key.Key == ConsoleKey.Enter)
            return KeyResult.Finished;

        if (key.Key == ConsoleKey.Backspace)
        {
            if (buffer.Length == 0)
                return KeyResult.Ignored;
            buffer.Remove(buffer.Length - 1, 1);
            return KeyResult.Deleted;
        }

        if (key.Key == ConsoleKey.Escape)
            return KeyResult.Cancelled;

        // Any printable character counts — including Shift/CapsLock/AltGr variants
        // (their KeyChar is the produced character). Control combos (Ctrl+C, Tab,
        // arrows…) have control KeyChars and are ignored.
        if (!char.IsControl(key.KeyChar))
        {
            buffer.Append(key.KeyChar);
            return KeyResult.Appended;
        }

        return KeyResult.Ignored;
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

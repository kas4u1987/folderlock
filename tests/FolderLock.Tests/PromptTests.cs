using System.Text;
using FolderLock.Core;

namespace FolderLock.Tests;

public class PromptTests
{
    private static ConsoleKeyInfo Key(char ch, ConsoleModifiers modifiers = 0, ConsoleKey key = default)
        => new(ch, key == default ? (ConsoleKey)ch : key,
            alt: modifiers.HasFlag(ConsoleModifiers.Alt),
            control: modifiers.HasFlag(ConsoleModifiers.Control),
            shift: modifiers.HasFlag(ConsoleModifiers.Shift));

    [Fact]
    public void ProcessKey_PlainLetter_Appends()
    {
        var buffer = new StringBuilder();
        Assert.Equal(Prompt.KeyResult.Appended, Prompt.ProcessKey(Key('a'), buffer));
        Assert.Equal("a", buffer.ToString());
    }

    [Fact]
    public void ProcessKey_ShiftLetter_AppendsAndEchoes()
    {
        // The regression: Shift+letter used to be dropped entirely
        // (Modifiers != 0), so "Pass@123" was captured as "ass123".
        var buffer = new StringBuilder();
        Assert.Equal(Prompt.KeyResult.Appended, Prompt.ProcessKey(Key('P', ConsoleModifiers.Shift, ConsoleKey.P), buffer));
        Assert.Equal(Prompt.KeyResult.Appended, Prompt.ProcessKey(Key('a'), buffer));
        Assert.Equal(Prompt.KeyResult.Appended, Prompt.ProcessKey(Key('s', ConsoleModifiers.Shift, ConsoleKey.S), buffer));
        Assert.Equal(Prompt.KeyResult.Appended, Prompt.ProcessKey(Key('s'), buffer));
        Assert.Equal("Pass", buffer.ToString());
    }

    [Fact]
    public void ProcessKey_ShiftSymbol_Appends()
    {
        var buffer = new StringBuilder();
        Assert.Equal(Prompt.KeyResult.Appended, Prompt.ProcessKey(Key('@', ConsoleModifiers.Shift, ConsoleKey.D2), buffer));
        Assert.Equal(Prompt.KeyResult.Appended, Prompt.ProcessKey(Key('#', ConsoleModifiers.Shift, ConsoleKey.D3), buffer));
        Assert.Equal(Prompt.KeyResult.Appended, Prompt.ProcessKey(Key('!', ConsoleModifiers.Shift, ConsoleKey.D1), buffer));
        Assert.Equal("@#!", buffer.ToString());
    }

    [Fact]
    public void ProcessKey_CapsLockUppercase_Appends()
    {
        // CapsLock produces an uppercase KeyChar without any modifier flag.
        var buffer = new StringBuilder();
        Assert.Equal(Prompt.KeyResult.Appended, Prompt.ProcessKey(Key('X'), buffer));
        Assert.Equal("X", buffer.ToString());
    }

    [Fact]
    public void ProcessKey_ControlCombo_Ignored()
    {
        var buffer = new StringBuilder();
        Assert.Equal(Prompt.KeyResult.Ignored,
            Prompt.ProcessKey(Key('\x03', ConsoleModifiers.Control, ConsoleKey.C), buffer));
        Assert.Equal(Prompt.KeyResult.Ignored,
            Prompt.ProcessKey(Key('\t', ConsoleModifiers.None, ConsoleKey.Tab), buffer));
        Assert.Equal(0, buffer.Length);
    }

    [Fact]
    public void ProcessKey_Backspace_DeletesLastChar()
    {
        var buffer = new StringBuilder("ab");
        Assert.Equal(Prompt.KeyResult.Deleted,
            Prompt.ProcessKey(Key('\b', ConsoleModifiers.None, ConsoleKey.Backspace), buffer));
        Assert.Equal("a", buffer.ToString());

        // Backspace on an empty buffer is ignored (no echo).
        var empty = new StringBuilder();
        Assert.Equal(Prompt.KeyResult.Ignored,
            Prompt.ProcessKey(Key('\b', ConsoleModifiers.None, ConsoleKey.Backspace), empty));
    }

    [Fact]
    public void ProcessKey_Enter_Finishes_Escape_Cancels()
    {
        var buffer = new StringBuilder("x");
        Assert.Equal(Prompt.KeyResult.Finished,
            Prompt.ProcessKey(Key('\r', ConsoleModifiers.None, ConsoleKey.Enter), buffer));
        Assert.Equal(Prompt.KeyResult.Cancelled,
            Prompt.ProcessKey(Key('\x1b', ConsoleModifiers.None, ConsoleKey.Escape), buffer));
    }

    [Fact]
    public void ProcessKey_MixedCasePassword_RoundTrips()
    {
        // "Tr0ub@dor#X9" — every character must survive the masked prompt.
        const string password = "Tr0ub@dor#X9";
        var buffer = new StringBuilder();
        foreach (char ch in password)
        {
            ConsoleModifiers modifiers = char.IsUpper(ch) || char.IsSymbol(ch) || char.IsPunctuation(ch)
                ? ConsoleModifiers.Shift
                : ConsoleModifiers.None;
            Assert.Equal(Prompt.KeyResult.Appended, Prompt.ProcessKey(Key(ch, modifiers), buffer));
        }
        Assert.Equal(password, buffer.ToString());
    }
}

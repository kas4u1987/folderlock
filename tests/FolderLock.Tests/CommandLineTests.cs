using FolderLock.Cli;
using FolderLock.Core;

namespace FolderLock.Tests;

public class CommandLineTests
{
    [Fact]
    public void Parse_CommandPathAndOptions()
    {
        var parsed = ParsedCommand.Parse(new[]
        {
            "lock", @"C:\some\folder", "--password", "hunter2", "--everyone",
        });

        Assert.Equal("lock", parsed.Command);
        Assert.Single(parsed.Paths);
        Assert.Equal(@"C:\some\folder", parsed.Paths[0]);
        Assert.Equal("hunter2", parsed.GetOption("password"));
        Assert.True(parsed.HasFlag("everyone"));
        Assert.False(parsed.HasFlag("force"));
    }

    [Fact]
    public void Parse_GluedOptionValue()
    {
        var parsed = ParsedCommand.Parse(new[] { "unlock", "x", "--password=abc123" });
        Assert.Equal("abc123", parsed.GetOption("password"));
    }

    [Fact]
    public void Parse_MultiplePaths()
    {
        var parsed = ParsedCommand.Parse(new[] { "hide", "a", "b", "c", "--recursive" });
        Assert.Equal(3, parsed.Paths.Count);
        Assert.True(parsed.HasFlag("recursive"));
    }

    [Fact]
    public void Parse_ValueOptionFollowedByFlag_IsRecordedAsFlag()
    {
        // "--password" directly followed by another option: parser cannot know it
        // needs a value, so it becomes a flag; command validation catches it.
        var parsed = ParsedCommand.Parse(new[] { "lock", "x", "--password", "--force" });
        Assert.True(parsed.HasFlag("password"));
        Assert.True(parsed.HasFlag("force"));
        Assert.Null(parsed.PeekOption("password"));
    }

    [Fact]
    public void Parse_EmptyOptionName_Throws()
    {
        Assert.Throws<UsageException>(() => ParsedCommand.Parse(new[] { "lock", "x", "--" }));
    }

    [Fact]
    public void RequireNoUnknown_RejectsStrayOptions()
    {
        var parsed = ParsedCommand.Parse(new[] { "lock", "x", "--bogus" });
        var ex = Assert.Throws<UsageException>(() => parsed.RequireNoUnknown("password", "force"));
        Assert.Contains("--bogus", ex.Message);
    }

    [Fact]
    public void RequirePathCount_EnforcesExactly()
    {
        var parsed = ParsedCommand.Parse(new[] { "lock", "a", "b" });
        Assert.Throws<UsageException>(() => parsed.RequirePathCount(1));

        var ok = ParsedCommand.Parse(new[] { "lock", "a" });
        ok.RequirePathCount(1);
    }

    [Fact]
    public void RequireAtLeastOnePath_Enforces()
    {
        var parsed = ParsedCommand.Parse(new[] { "hide" });
        Assert.Throws<UsageException>(() => parsed.RequireAtLeastOnePath());
    }

    [Fact]
    public void GetOption_Missing_Throws()
    {
        var parsed = ParsedCommand.Parse(new[] { "lock", "x" });
        Assert.Throws<UsageException>(() => parsed.GetOption("password"));
    }
}

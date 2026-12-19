namespace FolderLock.Cli;

using FolderLock.Core;

/// <summary>
/// Minimal, predictable command-line parser.
///
///   folderlock &lt;command&gt; [paths...] [options]
///
/// Options come in two shapes:
///   --flag                 (boolean, e.g. --recursive)
///   --option value         (e.g. --password hunter2)
///   --option=value         (same, glued)
///
/// The parser is intentionally dumb: it records what it saw and each command
/// validates its own schema, producing precise usage errors.
/// </summary>
public sealed class ParsedCommand
{
    public string Command { get; private set; } = "";
    public List<string> Paths { get; } = new();
    public Dictionary<string, string> Options { get; } = new(StringComparer.Ordinal);
    public HashSet<string> Flags { get; } = new(StringComparer.Ordinal);

    public bool HasFlag(string name) => Flags.Contains(name);

    public bool HasOption(string name) => Options.ContainsKey(name);

    public string GetOption(string name)
    {
        if (!Options.TryGetValue(name, out var value))
            throw new UsageException($"missing value for --{name}.");
        return value;
    }

    public string? PeekOption(string name) => Options.TryGetValue(name, out var value) ? value : null;

    public static ParsedCommand Parse(string[] args)
    {
        var parsed = new ParsedCommand();

        int i = 0;
        // First non-option token is the command.
        if (args.Length > 0 && !args[0].StartsWith("--", StringComparison.Ordinal))
        {
            parsed.Command = args[0];
            i = 1;
        }
        // If args[0] is an option (e.g. `folderlock --help`), Command stays empty
        // and the caller decides what to do.

        // Everything after the command: options and positional paths.
        for (; i < args.Length; i++)
        {
            string arg = args[i];

            if (arg.StartsWith("--", StringComparison.Ordinal))
            {
                string body = arg[2..];
                int eq = body.IndexOf('=');
                if (eq >= 0)
                {
                    string name = body[..eq];
                    string value = body[(eq + 1)..];
                    RequireName(name);
                    parsed.Options[name] = value;
                    continue;
                }

                RequireName(body);
                // Value option if the next token exists and is not another option.
                if (i + 1 < args.Length && !args[i + 1].StartsWith("--", StringComparison.Ordinal))
                {
                    parsed.Options[body] = args[i + 1];
                    i++;
                }
                else
                {
                    parsed.Flags.Add(body);
                }
                continue;
            }

            if (arg.Length == 0)
                throw new UsageException("empty argument.");

            parsed.Paths.Add(arg);
        }

        return parsed;

        static void RequireName(string name)
        {
            if (name.Length == 0)
                throw new UsageException("empty option name ('--').");
        }
    }

    public void RequireNoUnknown(params string[] allowed)
    {
        var allowedSet = new HashSet<string>(allowed, StringComparer.Ordinal);
        foreach (var flag in Flags)
            if (!allowedSet.Contains(flag))
                throw new UsageException($"unknown option '--{flag}' for command '{Command}'.");
        foreach (var option in Options.Keys)
            if (!allowedSet.Contains(option))
                throw new UsageException($"unknown option '--{option}' for command '{Command}'.");
    }

    public void RequirePathCount(int exact)
    {
        if (Paths.Count != exact)
            throw new UsageException(exact == 1
                ? $"command '{Command}' expects exactly one path."
                : $"command '{Command}' expects {exact} paths.");
    }

    public void RequireAtLeastOnePath()
    {
        if (Paths.Count == 0)
            throw new UsageException($"command '{Command}' expects at least one path.");
    }
}

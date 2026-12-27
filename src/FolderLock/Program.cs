using System.Reflection;
using FolderLock.Cli;
using FolderLock.Core;

bool verbose = args.Contains("--verbose", StringComparer.Ordinal);
string[] filtered = args.Where(a => !string.Equals(a, "--verbose", StringComparison.Ordinal)).ToArray();

int exitCode;
var host = new ConsoleHost { Verbose = verbose };
try
{
    exitCode = Run(filtered, host);
}
catch (FolderLockException ex)
{
    Console.Error.WriteLine("folderlock: error: " + ex.Message);
    exitCode = ex.ExitCode;
}
catch (Exception ex)
{
    Console.Error.WriteLine("folderlock: unexpected error: " + ex.Message);
    if (verbose)
        Console.Error.WriteLine(ex);
    exitCode = 1;
}
return exitCode;

static int Run(string[] args, ConsoleHost host)
{
    if (args.Length == 0)
    {
        PrintUsage(host);
        return 2;
    }

    if (args[0] is "--help" or "-h" or "help")
    {
        PrintUsage(host);
        return 0;
    }

    if (args[0] is "--version")
    {
        PrintVersion();
        return 0;
    }

    var parsed = ParsedCommand.Parse(args);
    if (parsed.Command.Length == 0)
    {
        PrintUsage(host);
        return 2;
    }

    var index = new VaultIndex(VaultIndex.DefaultPath);
    foreach (var warning in index.Warnings)
        host.Warn(warning);
    var engine = new FolderLockEngine(index, host);

    switch (parsed.Command)
    {
        case "lock": return CommandLock(parsed, engine);
        case "unlock": return CommandUnlock(parsed, engine);
        case "hide": return CommandHide(parsed, engine, add: true);
        case "unhide": return CommandHide(parsed, engine, add: false);
        case "list": return CommandList(parsed, engine);
        case "status": return CommandStatus(parsed, engine);
        case "passwd": return CommandPasswd(parsed, engine);
        case "master": return CommandMaster(parsed, engine);
        case "recover": return CommandRecover(parsed, engine);
        case "remove": return CommandRemove(parsed, engine);
        case "serve": return CommandServe(parsed, engine, host);
        default:
            throw new UsageException($"unknown command '{parsed.Command}'. Run 'folderlock help' for usage.");
    }
}

static int CommandLock(ParsedCommand parsed, FolderLockEngine engine)
{
    parsed.RequireNoUnknown("password", "password-stdin", "everyone", "force");
    parsed.RequirePathCount(1);

    if (parsed.HasFlag("password"))
        throw new UsageException("--password requires a value (or use --password=value).");
    bool useStdin = parsed.HasFlag("password-stdin");
    if (parsed.HasOption("password") && useStdin)
        throw new UsageException("use either --password or --password-stdin, not both.");

    var request = new PasswordRequest
    {
        FlagValue = parsed.PeekOption("password"),
        UseStdin = useStdin,
        EnvVarName = "FOLDERLOCK_PASSWORD",
        PromptText = "Password: ",
    };

    engine.Lock(parsed.Paths[0], request, everyone: parsed.HasFlag("everyone"), force: parsed.HasFlag("force"));
    return 0;
}

static int CommandUnlock(ParsedCommand parsed, FolderLockEngine engine)
{
    parsed.RequireNoUnknown("password", "password-stdin", "force", "fast");
    parsed.RequirePathCount(1);

    if (parsed.HasFlag("password"))
        throw new UsageException("--password requires a value (or use --password=value).");
    bool useStdin = parsed.HasFlag("password-stdin");
    if (parsed.HasOption("password") && useStdin)
        throw new UsageException("use either --password or --password-stdin, not both.");

    var request = new PasswordRequest
    {
        FlagValue = parsed.PeekOption("password"),
        UseStdin = useStdin,
        EnvVarName = "FOLDERLOCK_PASSWORD",
        PromptText = "Password: ",
    };

    engine.Unlock(parsed.Paths[0], request, force: parsed.HasFlag("force"), fast: parsed.HasFlag("fast"));
    return 0;
}

static int CommandHide(ParsedCommand parsed, FolderLockEngine engine, bool add)
{
    parsed.RequireNoUnknown("recursive");
    parsed.RequireAtLeastOnePath();

    bool ok = add ? engine.Hide(parsed.Paths.ToArray(), parsed.HasFlag("recursive"))
                  : engine.Unhide(parsed.Paths.ToArray(), parsed.HasFlag("recursive"));
    return ok ? 0 : 1;
}

static int CommandList(ParsedCommand parsed, FolderLockEngine engine)
{
    parsed.RequireNoUnknown("json");
    engine.List(json: parsed.HasFlag("json"));
    return 0;
}

static int CommandStatus(ParsedCommand parsed, FolderLockEngine engine)
{
    parsed.RequireNoUnknown("json");
    parsed.RequirePathCount(1);
    engine.Status(parsed.Paths[0], json: parsed.HasFlag("json"));
    return 0;
}

static int CommandPasswd(ParsedCommand parsed, FolderLockEngine engine)
{
    parsed.RequireNoUnknown("password", "password-stdin", "old-password", "force");
    parsed.RequirePathCount(1);

    if (parsed.HasFlag("password"))
        throw new UsageException("--password requires a value (or use --password=value).");
    if (parsed.HasFlag("old-password"))
        throw new UsageException("--old-password requires a value (or use --old-password=value).");
    bool useStdin = parsed.HasFlag("password-stdin");
    if (parsed.HasOption("password") && useStdin)
        throw new UsageException("use either --password or --password-stdin, not both.");

    var newRequest = new PasswordRequest
    {
        FlagValue = parsed.PeekOption("password"),
        UseStdin = useStdin,
        EnvVarName = "FOLDERLOCK_PASSWORD",
        PromptText = "New password: ",
    };
    var oldRequest = new PasswordRequest
    {
        FlagValue = parsed.PeekOption("old-password"),
        UseStdin = false,
        EnvVarName = "FOLDERLOCK_OLD_PASSWORD",
        PromptText = "Current password: ",
    };

    engine.SetPassword(parsed.Paths[0], newRequest, oldRequest, force: parsed.HasFlag("force"));
    return 0;
}

static int CommandMaster(ParsedCommand parsed, FolderLockEngine engine)
{
    parsed.RequireNoUnknown("password", "password-stdin", "old-password", "force");
    parsed.RequireAtLeastOnePath();

    string action = parsed.Paths[0].Trim().ToLowerInvariant();
    switch (action)
    {
        case "set":
        {
            if (parsed.HasFlag("password"))
                throw new UsageException("--password requires a value (or use --password=value).");
            bool useStdin = parsed.HasFlag("password-stdin");
            if (parsed.HasOption("password") && useStdin)
                throw new UsageException("use either --password or --password-stdin, not both.");

            var newRequest = new PasswordRequest
            {
                FlagValue = parsed.PeekOption("password"),
                UseStdin = useStdin,
                EnvVarName = "FOLDERLOCK_PASSWORD",
                PromptText = "New master password: ",
            };
            var oldRequest = new PasswordRequest
            {
                FlagValue = parsed.PeekOption("old-password"),
                UseStdin = false,
                EnvVarName = "FOLDERLOCK_OLD_PASSWORD",
                PromptText = "Current master password: ",
            };

            engine.SetMasterPassword(newRequest, oldRequest, force: parsed.HasFlag("force"));
            return 0;
        }
        case "clear":
            engine.ClearMasterPassword();
            return 0;
        case "status":
            engine.MasterPasswordStatus();
            return 0;
        default:
            throw new UsageException(
                $"unknown 'master' action '{action}'. Use: master set | clear | status.");
    }
}

static int CommandRecover(ParsedCommand parsed, FolderLockEngine engine)
{
    parsed.RequireNoUnknown("force", "fast");
    parsed.RequirePathCount(1);
    engine.Recover(parsed.Paths[0], force: parsed.HasFlag("force"), fast: parsed.HasFlag("fast"));
    return 0;
}

static int CommandRemove(ParsedCommand parsed, FolderLockEngine engine)
{
    parsed.RequireNoUnknown("force");
    parsed.RequirePathCount(1);
    engine.Remove(parsed.Paths[0], force: parsed.HasFlag("force"));
    return 0;
}

static int CommandServe(ParsedCommand parsed, FolderLockEngine engine, IHost host)
{
    var options = ServeOptions.Parse(parsed);

    using var cancellationTokenSource = new CancellationTokenSource();
    Console.CancelKeyPress += (_, e) =>
    {
        e.Cancel = true; // let the server shut down (re-locking stripped items) cleanly
        cancellationTokenSource.Cancel();
    };

    var service = new ServeService(engine.Index, host, options);
    return service.Run(cancellationTokenSource.Token).GetAwaiter().GetResult();
}

static void PrintVersion()
{
    var version = Assembly.GetExecutingAssembly().GetName().Version?.ToString(3) ?? "1.0.0";
    Console.Out.WriteLine($"folderlock {version}");
}

static void PrintUsage(ConsoleHost host)
{
    string text =
$@"folderlock — hide and lock files/folders on Windows, better than the hidden attribute.

USAGE
  folderlock <command> [paths...] [options]

HIDING (no password needed)
  hide <path...> [--recursive]        Set Hidden+System attributes and record the item in the
                                      index so 'list' shows it. Invisible in Explorer even with
                                      'Show hidden files' on (only 'Show protected operating
                                      system files' reveals them).
  unhide <path...> [--recursive]      Clear Hidden+System attributes. A hidden-only item is
                                      forgotten by the index once it is visible again.

LOCKING (password-gated)
  lock <path> [options]               Lock an item: deny read access to it and everything inside
                                        (Deny ACE propagated to the whole tree) + Hidden+System
                                        attributes. Sets the password on first use.
      --password <pw>                 Password (avoid: visible in process lists).
      --password-stdin                Read the password from the first stdin line.
      --everyone                      Deny all local users (default: only the current user).
      --force                         Re-lock even if already locked (replaces the password).

  unlock <path> [options]             Unlock: remove the deny ACE (propagates to the whole tree)
                                      and restore the original attributes.
      --password <pw>                 Password.
      --password-stdin                Read the password from the first stdin line.
      --fast                          Skip the descendant sweep (faster on huge trees; assumes no
                                        items with protected ACLs inside).
      --force                         Unlock without checking the password.

MANAGEMENT
  list [--json]                       List items FolderLock tracks (locked and hidden).
  status <path> [--json]              Show index + live state of one item.
  passwd <path> [options]             Set or change the password.
      --password <pw>                 The new password.
      --password-stdin                Read the new password from stdin.
      --old-password <pw>             Current password (asked interactively if omitted).
      --force                         Replace without verifying the current password.
  recover <path> [options]            Restore access without a working password/index entry.
      --force                         Skip the confirmation prompt.
      --fast                          Skip the descendant sweep.
  remove <path> [--force]             Forget the index entry (does not change the item itself).

MASTER PASSWORD (serve-wide key)
  master set [options]                Set or change the master password — one password that
  master clear                        opens EVERY item in 'serve', in addition to each item's
  master status                       own password. Stored in the index like any password.
      --password <pw>                 The new master password.
      --password-stdin                Read it from stdin.
      --old-password <pw>             Current master password (asked interactively if omitted).
      --force                         Replace without verifying the current one.

SERVING (browse/play locked items from a browser)
  serve [options]                      Start an HTTP server over the index. Each item opens behind
                                         its own FolderLock password (verified against the index),
                                         or the master password if one is set ('master set').
                                         Locked items are read via backup semantics — the deny ACEs
                                         never move, so items stay locked on disk while served.
                                         Falls back to stripping the ACEs per session if the
                                         process lacks SeBackupPrivilege (they return on log out).
                                         Listings show thumbnails: images via GDI+ (cached on
                                         disk), video first frames via ffmpeg when available.
      --port <n>                       Port to listen on (default 8899).
      --bind <prefix>                  Bind prefix: + (all interfaces, default), localhost, or an IP.
      --session-hours <n>              Session lifetime in hours (default 24).
      --strip                          Force ACE-strip mode even when backup semantics are available.
      --open                           Open the URL in the default browser.
  Non-localhost binds need a one-time HTTP.sys reservation (admin):
    netsh http add urlacl url=http://+:8899/ user=DOMAIN\username
  On a tailnet, plain HTTP is fine — Tailscale encrypts the hop. Reach it at
  http://<tailscale-ip>:<port>/ from any of your devices.

GLOBAL
  --verbose                           Print debug details and stack traces.
  -h, --help                          Show this help.
  --version                           Show the version.

PASSWORD SOURCES (priority order)
  --password / --password-stdin / FOLDERLOCK_PASSWORD env var / interactive masked prompt.
  'passwd' uses FOLDERLOCK_OLD_PASSWORD for the current password.

EXAMPLES
  folderlock lock D:\Projects\secret --password-stdin
  echo hunter2 | folderlock unlock D:\Projects\secret --password-stdin
  folderlock hide C:\Users\con_k\notes --recursive
  folderlock list
  folderlock serve --open   (browse locked items in a browser)
  folderlock master set     (one password for every item in serve)
  folderlock recover E:\data   (after forgetting the password)

NOTES
  - Data is NOT encrypted: contents stay plaintext on disk. The lock denies read
    access; the password gates FolderLock's commands. A process running as you can
    still bypass it by rewriting ACLs directly — that is inherent to not encrypting.
  - Forgot the password? 'recover' restores access without it.
  - The index lives at %APPDATA%\FolderLock\index.json (FOLDERLOCK_INDEX overrides it).
";
    host.Info(text);
}

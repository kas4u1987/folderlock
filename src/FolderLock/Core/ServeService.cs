using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Security.Cryptography;
using System.Text;
using FolderLock.Cli;

namespace FolderLock.Core;

/// <summary>Options for `folderlock serve`.</summary>
public sealed class ServeOptions
{
    public int Port { get; init; } = 8899;
    public string Bind { get; init; } = "+";
    public int SessionHours { get; init; } = 24;
    /// <summary>Force ACE-strip mode even when backup-semantics reads are available.</summary>
    public bool ForceStrip { get; init; }
    public bool OpenBrowser { get; init; }

    public static ServeOptions Parse(ParsedCommand parsed)
    {
        parsed.RequireNoUnknown("port", "bind", "session-hours", "strip", "open");
        parsed.RequirePathCount(0);

        int port = 8899;
        if (parsed.HasOption("port"))
        {
            if (!int.TryParse(parsed.GetOption("port"), out port) || port is < 1 or > 65535)
                throw new UsageException("--port must be a number between 1 and 65535.");
        }

        int sessionHours = 24;
        if (parsed.HasOption("session-hours"))
        {
            if (!int.TryParse(parsed.GetOption("session-hours"), out sessionHours) || sessionHours is < 1 or > 8760)
                throw new UsageException("--session-hours must be a number between 1 and 8760.");
        }

        return new ServeOptions
        {
            Port = port,
            Bind = parsed.PeekOption("bind") ?? "+",
            SessionHours = sessionHours,
            ForceStrip = parsed.HasFlag("strip"),
            OpenBrowser = parsed.HasFlag("open"),
        };
    }
}

/// <summary>
/// The `serve` web server: browse and play items tracked in the index from a
/// browser (e.g. over Tailscale). Each item is gated behind its FolderLock
/// password — verified against the PBKDF2 verifier stored in the index — or
/// the master password, if one is set (it opens every item).
///
/// Locked items are read two ways:
///   1. Backup semantics (default when the process holds SeBackupPrivilege):
///      files/dirs are opened with FILE_FLAG_BACKUP_SEMANTICS, so the deny ACEs
///      never move — the item stays locked on disk while it is being served.
///   2. ACE strip (fallback, or --strip): the deny ACE is removed when a
///      session opens and re-applied when the session ends (re-lock button,
///      logout, expiry or server shutdown).
/// </summary>
public sealed class ServeService
{
    private const string CookieName = "fls";

    private readonly IHost _host;
    private readonly ServeOptions _options;
    private readonly ConcurrentDictionary<string, Session> _sessions = new(StringComparer.Ordinal);
    private VaultIndex _index;

    private sealed class Session
    {
        public required string EntryId { get; init; }
        public required string EntryPath { get; init; }
        public required DateTime ExpiresUtc { get; init; }

        /// <summary>True when the session was opened with the master password:
        /// it passes every item's gate, not just the one it was created for.</summary>
        public bool Master { get; init; }

        /// <summary>Paths whose deny ACEs are currently stripped (strip mode).
        /// Re-applied when the session ends.</summary>
        public ConcurrentDictionary<string, byte> Stripped { get; } = new(StringComparer.OrdinalIgnoreCase);
    }

    /// <summary>True when reads go through backup semantics (ACEs untouched).</summary>
    public bool BackupMode { get; private set; }

    public ServeService(VaultIndex index, IHost host, ServeOptions options)
    {
        _index = index;
        _host = host;
        _options = options;
    }

    /// <summary>
    /// Re-read the index from disk so changes made through the CLI while the
    /// server runs (lock/unlock/hide/passwd/master) take effect without a restart.
    /// The index file is small; a re-read per request is cheap.
    /// </summary>
    private void ReloadIndex()
    {
        try
        {
            _index = new VaultIndex(_index.FilePath);
        }
        catch
        {
            // Keep the in-memory copy on a failed reload.
        }
    }

    // ------------------------------------------------------------------ run

    public async Task<int> Run(CancellationToken cancellationToken)
    {
        BackupMode = !_options.ForceStrip && NtBackup.TryEnableSeBackupPrivilege();

        // Heal stale strips: a previous server instance that was killed (not shut
        // down cleanly) leaves locked items without their deny ACEs — the clean-
        // shutdown sweep never ran. The index is the source of truth: re-apply
        // anything marked locked whose root ACE is missing.
        foreach (VaultEntry entry in _index.Entries)
        {
            if (!entry.Locked)
                continue;
            try
            {
                string api = Paths.ToApiPath(entry.Path);
                var rule = AclGuard.BuildRuleForEntry(entry);
                if (!AclGuard.HasDeny(api, rule))
                {
                    ReapplyDenies(entry);
                    _host.Info($"Re-applied deny ACEs to '{entry.Path}' (left stripped by a previous run).");
                }
            }
            catch (Exception ex)
            {
                _host.Warn($"could not heal '{entry.Path}': {ex.Message}");
            }
        }

        string prefix = $"http://{_options.Bind}:{_options.Port}/";
        var listener = new HttpListener();
        listener.Prefixes.Add(prefix);

        try
        {
            listener.Start();
        }
        catch (HttpListenerException ex) when (ex.ErrorCode == 5) // access denied
        {
            string user = $"{Environment.UserDomainName}\\{Environment.UserName}";
            throw new FolderLockException(
                $"could not bind {prefix} (access denied).\n" +
                "HTTP.sys needs a URL reservation for non-localhost binds. Run once as administrator:\n" +
                $"  netsh http add urlacl url=http://+:{_options.Port}/ user={user}\n" +
                "or use --bind localhost (local machine only), or a port that is already reserved.");
        }
        catch (Exception ex)
        {
            throw new FolderLockException($"could not bind {prefix}: {ex.Message}");
        }

        _host.Info($"Serving index: {_index.FilePath}");
        _host.Info(BackupMode
            ? "Read mode: backup semantics (items stay locked on disk while served)."
            : "Read mode: ACE strip (deny ACEs removed while a session is open, re-applied when it ends).");
        _host.Info($"URLs (port {_options.Port}):");
        _host.Info($"  local:     http://localhost:{_options.Port}/");

        string? tailscaleIp = DetectTailscaleIp();
        if (tailscaleIp is not null)
            _host.Info($"  tailscale: http://{tailscaleIp}:{_options.Port}/");
        string? lanIp = DetectLanIp(exclude: tailscaleIp);
        if (lanIp is not null)
            _host.Info($"  lan:       http://{lanIp}:{_options.Port}/");

        _host.Info($"Sessions last {_options.SessionHours} hour(s). Press Ctrl+C to stop.");

        if (_options.OpenBrowser)
        {
            string openUrl = tailscaleIp is not null
                ? $"http://{tailscaleIp}:{_options.Port}/"
                : $"http://localhost:{_options.Port}/";
            _ = Task.Run(async () =>
            {
                try
                {
                    await Task.Delay(500).ConfigureAwait(false);
                    Process.Start(new ProcessStartInfo(openUrl) { UseShellExecute = true });
                }
                catch
                {
                    // Best effort.
                }
            });
        }

        using (cancellationToken.Register(() =>
               {
                   try { listener.Stop(); } catch { /* already stopping */ }
               }))
        {
            while (!cancellationToken.IsCancellationRequested)
            {
                HttpListenerContext context;
                try
                {
                    context = await listener.GetContextAsync().ConfigureAwait(false);
                }
                catch (Exception)
                {
                    break; // listener stopped/closed
                }

                _ = Task.Run(() => HandleAsync(context));
            }
        }

        // Re-lock anything still stripped so the disk does not stay unlocked.
        foreach ((string token, Session session) in _sessions)
        {
            if (!session.Stripped.IsEmpty)
                EndSession(token, session);
        }

        listener.Close();
        return 0;
    }

    // ------------------------------------------------------------- routing

    private async Task HandleAsync(HttpListenerContext context)
    {
        try
        {
            await RouteAsync(context).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            try
            {
                WriteHtml(context.Response, 500, Page("FolderLock — error",
                    $"<h1>Error</h1><p class=\"error\">{WebUtility.HtmlEncode(ex.Message)}</p><p><a href=\"/\">back to the index</a></p>"));
            }
            catch
            {
                // Response already partly written; nothing more to do.
            }
        }
    }

    private async Task RouteAsync(HttpListenerContext context)
    {
        ReloadIndex();

        var request = context.Request;
        var response = context.Response;
        string path = request.Url!.AbsolutePath;
        string method = request.HttpMethod;

        if (path == "/" || path == "")
        {
            if (method is not "GET" and not "HEAD") { WriteHtml(response, 405, SimplePage("Method not allowed")); return; }
            WriteHtml(response, 200, LandingPage(GetAnySession(request)));
            return;
        }

        if (path.StartsWith("/f/", StringComparison.Ordinal))
        {
            string rest = path[3..];
            int slash = rest.IndexOf('/');
            string id = slash < 0 ? rest : rest[..slash];
            string tail = slash < 0 ? "" : rest[(slash + 1)..];

            var entry = FindEntry(id);
            if (entry is null) { WriteHtml(response, 404, SimplePage("No such item")); return; }

            if (tail == "" && method == "GET")
            {
                if (entry.Password is not null && GetSession(request, entry.Id) is null)
                {
                    WriteHtml(response, 200, LoginPage(entry, error: null,
                        masterSet: _index.MasterPassword is not null));
                    return;
                }
                response.Redirect($"/browse/{entry.Id}");
                response.Close();
                return;
            }

            if (tail == "login" && method == "POST")
            {
                var form = await ReadFormAsync(request).ConfigureAwait(false);
                form.TryGetValue("password", out string? submitted);
                submitted ??= "";

                bool itemOk = entry.Password is null || PasswordHasher.Verify(submitted, entry.Password);
                bool masterOk = _index.MasterPassword is not null
                                && PasswordHasher.Verify(submitted, _index.MasterPassword);

                if (!itemOk && !masterOk)
                {
                    WriteHtml(response, 401, LoginPage(entry, error: "incorrect password.",
                        masterSet: _index.MasterPassword is not null));
                    return;
                }

                // Master login -> a session that opens every item, not just this one.
                string token = CreateSession(entry, master: masterOk);
                SetSessionCookie(response, token);
                response.Redirect($"/browse/{entry.Id}");
                response.Close();
                return;
            }

            WriteHtml(response, 404, SimplePage("Not found"));
            return;
        }

        if (path.StartsWith("/browse/", StringComparison.Ordinal))
        {
            string rest = path[8..];
            int slash = rest.IndexOf('/');
            string id = slash < 0 ? rest : rest[..slash];
            string subEncoded = slash < 0 ? "" : rest[(slash + 1)..];

            var entry = FindEntry(id);
            if (entry is null) { WriteHtml(response, 404, SimplePage("No such item")); return; }

            // Re-lock (strip-mode sessions only).
            if (subEncoded == "relock" && method == "POST")
            {
                var relockSession = GetSession(request, entry.Id);
                if (relockSession is not null)
                {
                    if (relockSession.Stripped.TryRemove(entry.Path, out _))
                        ReapplyDenies(entry);

                    if (!relockSession.Master)
                    {
                        // Single-item session: nothing left to browse — end it.
                        string? relockToken = GetToken(request);
                        if (relockToken is not null) EndSession(relockToken, relockSession);
                        ClearSessionCookie(response);
                    }
                    // Master session: stay logged in; only this item re-locks.
                }
                response.Redirect("/");
                response.Close();
                return;
            }

            // No session: password-less items open directly; others go to the login page.
            var session = GetSession(request, entry.Id);
            if (session is null)
            {
                if (entry.Password is not null)
                {
                    response.Redirect($"/f/{entry.Id}");
                    response.Close();
                    return;
                }
                CreateSession(entry, master: false);
            }
            else if (!BackupMode && entry.Locked && !session.Stripped.ContainsKey(entry.Path)
                     && StripDenies(entry))
            {
                // Master sessions browse items they have not opened yet: strip this
                // one's ACEs now so strip-mode reads work (re-applied on session end).
                session.Stripped[entry.Path] = 0;
            }

            if (method is not "GET" and not "HEAD") { WriteHtml(response, 405, SimplePage("Method not allowed")); return; }

            string sub = DecodeSubPath(subEncoded);
            ServeEntry(context, entry, sub);
            return;
        }

        if (path == "/logout" && method == "POST")
        {
            string? logoutToken = GetToken(request);
            if (logoutToken is not null && _sessions.TryGetValue(logoutToken, out var session))
                EndSession(logoutToken, session);
            ClearSessionCookie(response);
            response.Redirect("/");
            response.Close();
            return;
        }

        WriteHtml(response, 404, SimplePage("Not found"));
    }

    // -------------------------------------------------------- entry serving

    private VaultEntry? FindEntry(string id)
        => _index.Entries.FirstOrDefault(e => string.Equals(e.Id, id, StringComparison.OrdinalIgnoreCase));

    private void ServeEntry(HttpListenerContext context, VaultEntry entry, string sub)
    {
        var request = context.Request;
        var response = context.Response;

        string rootUserForm = entry.Path;
        string rootApi = Paths.ToApiPath(rootUserForm);

        string targetUserForm = rootUserForm;
        if (sub.Length > 0)
        {
            if (entry.ItemType == "File" || sub[0] is '\\' or '/' || sub.Contains(':'))
            {
                WriteHtml(response, 404, SimplePage("Not found"));
                return;
            }

            try
            {
                targetUserForm = Path.GetFullPath(Path.Combine(rootUserForm, sub));
            }
            catch (Exception)
            {
                WriteHtml(response, 404, SimplePage("Invalid path"));
                return;
            }

            if (!targetUserForm.StartsWith(rootUserForm, StringComparison.OrdinalIgnoreCase))
            {
                WriteHtml(response, 404, SimplePage("Path escapes the item"));
                return;
            }
        }

        string targetApi = Paths.ToApiPath(targetUserForm);
        var state = Paths.Probe(targetApi);

        if (state == Paths.ItemState.Missing)
        {
            WriteHtml(response, 404, SimplePage("Path does not exist (moved or deleted?)"));
            return;
        }

        if (state == Paths.ItemState.Directory)
        {
            List<NtBackup.DirEntry> items = BackupMode
                ? NtBackup.EnumerateBackup(targetApi)
                : EnumerateNormal(targetApi);

            items = items
                .OrderByDescending(i => i.IsDirectory)
                .ThenBy(i => i.Name, StringComparer.OrdinalIgnoreCase)
                .ToList();

            WriteHtml(response, 200, BrowsePage(entry, targetUserForm, rootUserForm, items,
                relockAvailable: !BackupMode && entry.Locked));
            return;
        }

        // File (or ExistsButDenied, which behaves like a locked file).
        ServeFile(context, entry, targetUserForm, targetApi, rootUserForm);
    }

    private List<NtBackup.DirEntry> EnumerateNormal(string api)
    {
        var result = new List<NtBackup.DirEntry>();
        foreach (FileSystemInfo info in new DirectoryInfo(api).EnumerateFileSystemInfos())
        {
            bool isDirectory = (info.Attributes & FileAttributes.Directory) != 0;
            result.Add(new NtBackup.DirEntry(
                info.Name,
                isDirectory,
                isDirectory ? 0 : ((FileInfo)info).Length,
                info.LastWriteTimeUtc));
        }
        return result;
    }

    private void ServeFile(HttpListenerContext context, VaultEntry entry,
        string targetUserForm, string targetApi, string rootUserForm)
    {
        var request = context.Request;
        var response = context.Response;
        bool head = request.HttpMethod == "HEAD";
        bool download = request.QueryString["dl"] == "1";

        // ?thumb=1: a cached JPEG derived from the original (see Thumbs).
        // Falls through to the original when generation is not possible.
        if (request.QueryString["thumb"] == "1")
        {
            byte[]? thumb = Thumbs.TryGetThumbnail(targetUserForm);
            if (thumb is not null)
            {
                response.StatusCode = 200;
                response.ContentType = "image/jpeg";
                response.ContentLength64 = thumb.Length;
                if (!head)
                    response.OutputStream.Write(thumb);
                response.Close();
                return;
            }
        }

        string extension = Path.GetExtension(targetUserForm).ToLowerInvariant();
        string contentType = ContentTypeFor(extension);

        FileStream stream = BackupMode
            ? NtBackup.OpenBackupFile(targetApi)
            : new FileStream(targetApi, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);

        using (stream)
        {
            long length = stream.Length;

            (long start, long end)? range = null;
            string? rangeHeader = request.Headers["Range"];
            if (rangeHeader is not null)
                range = ParseRange(rangeHeader, length);

            long startByte = range?.start ?? 0;
            long endByte = range?.end ?? length - 1;
            long count = endByte - startByte + 1;

            response.StatusCode = range is null ? 200 : 206;
            response.ContentType = contentType;
            response.ContentLength64 = count;
            response.Headers["Accept-Ranges"] = "bytes";
            if (range is not null)
                response.Headers["Content-Range"] = $"bytes {startByte}-{endByte}/{length}";
            if (download || !IsInline(contentType))
                response.Headers["Content-Disposition"] =
                    $"attachment; filename=\"{Path.GetFileName(targetUserForm).Replace("\"", "")}\"";

            if (!head)
                CopyRange(stream, response.OutputStream, startByte, count);
        }

        response.Close();
    }

    // ------------------------------------------------------------- sessions

    private string GetToken(HttpListenerRequest request)
        => request.Cookies[CookieName]?.Value ?? "";

    private Session? GetSession(HttpListenerRequest request, string entryId)
    {
        var session = GetAnySession(request);
        if (session is null)
            return null;
        if (!session.Master && !string.Equals(session.EntryId, entryId, StringComparison.OrdinalIgnoreCase))
            return null;
        return session;
    }

    /// <summary>The session a request's cookie points at, regardless of which
    /// item it was created for (master sessions span items).</summary>
    private Session? GetAnySession(HttpListenerRequest request)
    {
        string token = GetToken(request);
        if (string.IsNullOrEmpty(token))
            return null;
        if (!_sessions.TryGetValue(token, out var session))
            return null;
        if (session.ExpiresUtc < DateTime.UtcNow)
        {
            _sessions.TryRemove(token, out _);
            return null;
        }
        return session;
    }

    private string CreateSession(VaultEntry entry, bool master)
    {
        // Lazy prune of expired sessions.
        foreach ((string expiredToken, Session stale) in _sessions)
        {
            if (stale.ExpiresUtc < DateTime.UtcNow)
                _sessions.TryRemove(expiredToken, out _);
        }

        string token = Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();
        var session = new Session
        {
            EntryId = entry.Id,
            EntryPath = entry.Path,
            ExpiresUtc = DateTime.UtcNow.AddHours(_options.SessionHours),
            Master = master,
        };

        if (!BackupMode && StripDenies(entry))
            session.Stripped[entry.Path] = 0;

        _sessions[token] = session;
        return token;
    }

    private void EndSession(string token, Session session)
    {
        if (_sessions.TryRemove(token, out _))
        {
            foreach (string strippedPath in session.Stripped.Keys)
            {
                var entry = _index.Find(strippedPath);
                if (entry is not null)
                    ReapplyDenies(entry);
            }
        }
    }

    private static void SetSessionCookie(HttpListenerResponse response, string value)
        => response.AppendHeader("Set-Cookie", $"{CookieName}={value}; path=/; HttpOnly; SameSite=Lax");

    private static void ClearSessionCookie(HttpListenerResponse response)
        => response.AppendHeader("Set-Cookie",
            $"{CookieName}=; path=/; HttpOnly; SameSite=Lax; Expires=Thu, 01 Jan 1970 00:00:00 GMT");

    private static void WriteHtml(HttpListenerResponse response, int status, string html)
    {
        response.StatusCode = status;
        response.ContentType = "text/html; charset=utf-8";
        byte[] bytes = Encoding.UTF8.GetBytes(html);
        response.ContentLength64 = bytes.Length;
        response.OutputStream.Write(bytes);
        response.OutputStream.Flush();
        response.Close();
    }

    // ------------------------------------------------------- strip / relock

    private bool StripDenies(VaultEntry entry)
    {
        if (!entry.Locked)
            return false; // nothing on disk to strip (hidden-only or unlocked item)

        string api = Paths.ToApiPath(entry.Path);
        var rule = AclGuard.BuildRuleForEntry(entry);
        try
        {
            AclGuard.RemoveDeny(api, rule);
            AclGuard.SweepDescendants(api, r => AclGuard.IsLockRule(r, rule));
            return true;
        }
        catch (Exception ex)
        {
            _host.Warn($"serve: could not strip deny ACEs from '{entry.Path}': {ex.Message}");
            return false;
        }
    }

    private void ReapplyDenies(VaultEntry entry)
    {
        string api = Paths.ToApiPath(entry.Path);
        var rule = AclGuard.BuildRuleForEntry(entry);
        try
        {
            AclGuard.ApplyDeny(api, rule);
            if (entry.ItemType != "File")
                AclGuard.ReapplyDenyToProtected(api, rule);
        }
        catch (Exception ex)
        {
            _host.Warn($"serve: could not re-apply deny ACEs to '{entry.Path}': {ex.Message}");
        }
    }

    // ---------------------------------------------------------------- pages

    private string LandingPage(Session? session)
    {
        var rows = new StringBuilder();
        foreach (VaultEntry entry in _index.Entries.OrderBy(e => e.Path, StringComparer.OrdinalIgnoreCase))
        {
            string status = entry.Locked ? "locked" : entry.Hidden ? "hidden" : "unlocked";
            bool missing = Paths.Probe(Paths.ToApiPath(entry.Path)) == Paths.ItemState.Missing;

            rows.Append("<tr>")
                .Append($"<td><a href=\"/f/{entry.Id}\">{WebUtility.HtmlEncode(entry.Path)}</a>{(missing ? " <span class=\"muted\">[missing on disk]</span>" : "")}</td>")
                .Append($"<td><span class=\"badge {status}\">{status.ToUpperInvariant()}</span></td>")
                .Append($"<td class=\"muted\">{(entry.Password is not null ? "password set" : "no password")}</td>")
                .Append($"<td class=\"num\"><a href=\"/f/{entry.Id}\">open &rarr;</a></td>")
                .Append("</tr>");
        }

        string masterNote = session is { Master: true }
            ? "<p class=\"master\">Master session — every item opens directly, no passwords asked.</p>"
            : "";

        string body = $@"
<h1>FolderLock</h1>
{masterNote}
<p class=""muted"">Items in the index — each opens behind its own FolderLock password{( _index.MasterPassword is not null ? " (or the master password)" : "")}.</p>
<table>{rows}</table>
<p class=""muted"">Read mode: {(BackupMode ? "backup semantics (items stay locked on disk)" : "ACE strip (re-locks when a session ends)")}. Sessions last {_options.SessionHours} hour(s).</p>";

        return Page("FolderLock", body);
    }

    private static string LoginPage(VaultEntry entry, string? error, bool masterSet)
    {
        string errorHtml = error is null ? "" : $"<p class=\"error\">{WebUtility.HtmlEncode(error)}</p>";
        string hint = masterSet
            ? "<p class=\"muted\">Item password, or the master password.</p>"
            : "";
        string body = $@"
<div class=""card"">
<h1>Password required</h1>
<p class=""muted"">{WebUtility.HtmlEncode(entry.Path)}</p>
{errorHtml}
{hint}
<form method=""post"" action=""/f/{entry.Id}/login"">
  <div class=""pwfield"">
    <input type=""password"" id=""pw"" name=""password"" autofocus placeholder=""FolderLock password"">
    <button type=""button"" id=""pwbtn"" onclick=""togglePw()"">show</button>
  </div>
  <button type=""submit"">Unlock</button>
</form>
<p><a href=""/"">&larr; back to the index</a></p>
</div>";
        return Page("FolderLock — password", body);
    }

    private string BrowsePage(VaultEntry entry, string targetUserForm, string rootUserForm,
        List<NtBackup.DirEntry> items, bool relockAvailable)
    {
        // Breadcrumbs: item root + each sub directory.
        var crumbs = new StringBuilder($"<a href=\"/\">index</a> &raquo; ");
        string rel = "";
        void AddCrumb(string label, string relSoFar, bool last)
        {
            if (last)
                crumbs.Append(WebUtility.HtmlEncode(label));
            else
                crumbs.Append($"<a href=\"/browse/{entry.Id}/{Uri.EscapeDataString(relSoFar)}\">{WebUtility.HtmlEncode(label)}</a> &raquo; ");
        }

        string rootName = Path.GetFileName(rootUserForm.TrimEnd('\\'));
        if (entry.ItemType == "File")
            AddCrumb(rootName, "", last: true);
        else
            AddCrumb(rootName, "", last: targetUserForm.Equals(rootUserForm, StringComparison.OrdinalIgnoreCase));

        if (!targetUserForm.Equals(rootUserForm, StringComparison.OrdinalIgnoreCase))
        {
            string sub = targetUserForm[rootUserForm.Length..].Trim('\\');
            string[] segments = sub.Split('\\', StringSplitOptions.RemoveEmptyEntries);
            rel = "";
            for (int i = 0; i < segments.Length; i++)
            {
                rel = rel.Length == 0 ? segments[i] : rel + "\\" + segments[i];
                AddCrumb(segments[i], rel, last: i == segments.Length - 1);
            }
        }

        var rows = new StringBuilder();
        foreach (NtBackup.DirEntry item in items)
        {
            string itemRel = rel.Length == 0 ? item.Name : rel + "\\" + item.Name;
            string href = $"/browse/{entry.Id}/{Uri.EscapeDataString(itemRel)}";
            string size = item.IsDirectory ? "" : FormatSize(item.Size);
            string nameHtml = item.IsDirectory
                ? $"<a href=\"{href}/\">{WebUtility.HtmlEncode(item.Name)}</a>"
                : $"<a href=\"{href}\">{WebUtility.HtmlEncode(item.Name)}</a> <a class=\"muted\" href=\"{href}?dl=1\" title=\"download\">&#8681;</a>";

            // First column: a thumbnail for media, a glyph for everything else.
            // Videos without ffmpeg fall back to a browser-rendered poster.
            string thumb;
            if (!item.IsDirectory && (Thumbs.IsImage(item.Name) ||
                (Thumbs.IsVideo(item.Name) && Thumbs.VideoAvailable)))
                thumb = $"<img class=\"thumb\" loading=\"lazy\" src=\"{href}?thumb=1\" alt=\"\">";
            else if (!item.IsDirectory && Thumbs.IsVideo(item.Name))
                thumb = $"<video class=\"thumb\" preload=\"metadata\" muted src=\"{href}\"></video>";
            else
                thumb = $"<span class=\"icon\">{(item.IsDirectory ? "&#128193;" : "&#128196;")}</span>";

            rows.Append("<tr>")
                .Append($"<td class=\"thumbcell\">{thumb}</td>")
                .Append($"<td>{nameHtml}</td>")
                .Append($"<td class=\"num muted\">{size}</td>")
                .Append($"<td class=\"num muted\">{item.LastWriteUtc:yyyy-MM-dd HH:mm}</td>")
                .Append("</tr>");
        }

        string toolbar =
            (relockAvailable ? $"<form class=\"inline\" method=\"post\" action=\"/browse/{entry.Id}/relock\"><button type=\"submit\">Re-lock now</button></form> " : "") +
            $"<form class=\"inline\" method=\"post\" action=\"/logout\"><button type=\"submit\">Log out</button></form>";

        string body = $@"
<nav>{crumbs}</nav>
<p>{toolbar}</p>
<table>{rows}</table>
<p class=""muted"">{items.Count} item(s). {(BackupMode ? "Item stays locked on disk." : "Deny ACEs are off while this session is open — they return on log out / re-lock.")}</p>";

        return Page("FolderLock — " + rootName, body);
    }

    private static string SimplePage(string message) =>
        Page("FolderLock", $"<h1>{WebUtility.HtmlEncode(message)}</h1><p><a href=\"/\">back to the index</a></p>");

    private static string Page(string title, string body) => $@"<!doctype html>
<html lang=""en""><head><meta charset=""utf-8""><meta name=""viewport"" content=""width=device-width, initial-scale=1"">
<title>{WebUtility.HtmlEncode(title)}</title>
<style>
:root {{ color-scheme: dark; }}
body {{ background:#111418; color:#d7dde4; font:14px/1.5 system-ui, sans-serif; margin:0; }}
.wrap {{ max-width:960px; margin:0 auto; padding:24px 16px 64px; }}
h1 {{ font-size:18px; font-weight:600; }}
a {{ color:#6fb3ff; text-decoration:none; }} a:hover {{ text-decoration:underline; }}
table {{ border-collapse:collapse; width:100%; }}
td,th {{ padding:6px 10px; border-bottom:1px solid #232a33; text-align:left; }}
.badge {{ font-size:11px; padding:2px 8px; border-radius:10px; background:#232a33; color:#9aa7b4; white-space:nowrap; }}
.badge.locked {{ background:#3a1f24; color:#ff8f8f; }}
.badge.hidden {{ background:#1f2a3a; color:#8fb8ff; }}
.muted {{ color:#77808c; }} .num {{ text-align:right; white-space:nowrap; }}
form.inline {{ display:inline; }}
button {{ background:#1d242c; color:#d7dde4; border:1px solid #2c3540; border-radius:6px; padding:6px 12px; cursor:pointer; }}
button:hover {{ background:#242d37; }}
input[type=password], input[type=text] {{ background:#0c0f13; border:1px solid #2c3540; color:#d7dde4; border-radius:6px; padding:8px 10px; width:240px; }}
.pwfield {{ display:flex; gap:8px; margin:12px 0; }}
.pwfield input {{ flex:1; width:auto; min-width:0; }}
.master {{ color:#8fb8ff; }}
.thumbcell {{ width:112px; }}
.thumb {{ width:96px; height:72px; object-fit:cover; border-radius:6px; background:#0c0f13; display:block; }}
.icon {{ font-size:22px; }}
.card {{ background:#161b21; border:1px solid #232a33; border-radius:10px; padding:24px; max-width:420px; margin:48px auto; }}
.error {{ color:#ff8f8f; }}
nav {{ margin:8px 0 16px; }}
</style>
<script>
function togglePw() {{
  var i = document.getElementById('pw');
  var b = document.getElementById('pwbtn');
  var show = i.type === 'password';
  i.type = show ? 'text' : 'password';
  b.textContent = show ? 'hide' : 'show';
  i.focus();
}}
</script></head>
<body><div class=""wrap"">{body}</div></body></html>";

    // ------------------------------------------------------------- helpers

    private static async Task<Dictionary<string, string>> ReadFormAsync(HttpListenerRequest request)
    {
        var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        using var reader = new StreamReader(request.InputStream, request.ContentEncoding ?? Encoding.UTF8);
        string body = await reader.ReadToEndAsync().ConfigureAwait(false);

        foreach (string pair in body.Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            int eq = pair.IndexOf('=');
            string key = eq < 0 ? pair : pair[..eq];
            string value = eq < 0 ? "" : pair[(eq + 1)..];
            result[Uri.UnescapeDataString(key.Replace('+', ' '))] =
                Uri.UnescapeDataString(value.Replace('+', ' '));
        }
        return result;
    }

    private static string DecodeSubPath(string subEncoded)
    {
        if (subEncoded.Length == 0)
            return "";
        return string.Join("\\", subEncoded.Split('/', StringSplitOptions.RemoveEmptyEntries)
            .Select(segment => Uri.UnescapeDataString(segment)));
    }

    private static (long start, long end)? ParseRange(string header, long length)
    {
        if (!header.StartsWith("bytes=", StringComparison.OrdinalIgnoreCase))
            return null;

        string spec = header[6..].Trim();
        int comma = spec.IndexOf(',');
        if (comma >= 0)
            spec = spec[..comma]; // single range only

        int dash = spec.IndexOf('-');
        if (dash < 0)
            return null;

        string startText = spec[..dash];
        string endText = spec[(dash + 1)..];

        if (startText.Length == 0 && endText.Length == 0)
            return null;

        long start, end;
        if (startText.Length == 0)
        {
            if (!long.TryParse(endText, out long suffix) || suffix <= 0)
                return null;
            start = Math.Max(0, length - suffix);
            end = length - 1;
        }
        else
        {
            if (!long.TryParse(startText, out start))
                return null;
            end = endText.Length == 0 ? length - 1 : long.TryParse(endText, out long parsedEnd) ? parsedEnd : length - 1;
        }

        if (start > end || start >= length)
            return null;

        return (start, Math.Min(end, length - 1));
    }

    private static void CopyRange(Stream source, Stream destination, long start, long count)
    {
        source.Seek(start, SeekOrigin.Begin);
        long remaining = count;
        var buffer = new byte[65536];
        while (remaining > 0)
        {
            int read = source.Read(buffer, 0, (int)Math.Min(buffer.Length, remaining));
            if (read == 0)
                break;
            destination.Write(buffer, 0, read);
            remaining -= read;
        }
    }

    private static string ContentTypeFor(string extension) => extension switch
    {
        ".jpg" or ".jpeg" => "image/jpeg",
        ".png" => "image/png",
        ".gif" => "image/gif",
        ".webp" => "image/webp",
        ".avif" => "image/avif",
        ".bmp" => "image/bmp",
        ".ico" => "image/x-icon",
        ".svg" => "image/svg+xml",
        ".mp4" or ".m4v" => "video/mp4",
        ".webm" => "video/webm",
        ".mkv" => "video/x-matroska",
        ".mov" => "video/quicktime",
        ".avi" => "video/x-msvideo",
        ".mp3" => "audio/mpeg",
        ".wav" => "audio/wav",
        ".flac" => "audio/flac",
        ".ogg" or ".oga" => "audio/ogg",
        ".opus" => "audio/opus",
        ".m4a" => "audio/mp4",
        ".aac" => "audio/aac",
        ".pdf" => "application/pdf",
        ".json" => "application/json",
        ".txt" or ".md" or ".log" or ".csv" or ".cs" or ".js" or ".css" or ".html"
            or ".xml" or ".yml" or ".yaml" or ".ps1" or ".jsonc" => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    };

    private static bool IsInline(string contentType)
        => contentType.StartsWith("image/", StringComparison.Ordinal)
        || contentType.StartsWith("video/", StringComparison.Ordinal)
        || contentType.StartsWith("audio/", StringComparison.Ordinal)
        || contentType.StartsWith("text/", StringComparison.Ordinal)
        || contentType == "application/pdf"
        || contentType == "application/json";

    private static string FormatSize(long bytes)
    {
        string[] units = ["B", "KB", "MB", "GB", "TB"];
        double size = bytes;
        int unit = 0;
        while (size >= 1024 && unit < units.Length - 1)
        {
            size /= 1024;
            unit++;
        }
        return unit == 0 ? $"{bytes} B" : $"{size:0.#} {units[unit]}";
    }

    // -------------------------------------------------------- network detect

    private static string? DetectTailscaleIp()
    {
        foreach (NetworkInterface nic in NetworkInterface.GetAllNetworkInterfaces())
        {
            foreach (UnicastIPAddressInformation unicast in nic.GetIPProperties().UnicastAddresses)
            {
                if (unicast.Address.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork)
                    continue;
                byte[] b = unicast.Address.GetAddressBytes();
                // 100.64.0.0/10 — the Tailscale CGNAT range.
                if (b[0] == 100 && b[1] is >= 64 and <= 127)
                    return unicast.Address.ToString();
            }
        }

        // CLI fallback (interface may not be up yet / NIC enumeration miss).
        try
        {
            var psi = new ProcessStartInfo("tailscale", "ip -4")
            {
                RedirectStandardOutput = true,
                UseShellExecute = false,
                CreateNoWindow = true,
            };
            using var process = Process.Start(psi);
            if (process is not null)
            {
                if (process.WaitForExit(3000))
                {
                    string? line = process.StandardOutput.ReadLine();
                    if (!string.IsNullOrWhiteSpace(line) && IPAddress.TryParse(line.Trim(), out _))
                        return line.Trim();
                }
                else
                {
                    process.Kill(entireProcessTree: true);
                }
            }
        }
        catch
        {
            // tailscale CLI not installed / not running.
        }
        return null;
    }

    private static string? DetectLanIp(string? exclude)
    {
        foreach (NetworkInterface nic in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (nic.OperationalStatus != OperationalStatus.Up)
                continue;
            foreach (UnicastIPAddressInformation unicast in nic.GetIPProperties().UnicastAddresses)
            {
                if (unicast.Address.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork)
                    continue;
                string ip = unicast.Address.ToString();
                if (!ip.StartsWith("169.254.", StringComparison.Ordinal) && ip != exclude)
                    return ip;
            }
        }
        return null;
    }
}

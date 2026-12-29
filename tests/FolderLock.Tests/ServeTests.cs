using System.Net;
using FolderLock.Cli;
using FolderLock.Core;

namespace FolderLock.Tests;

public class ServeTests
{
    private static PasswordRequest Pw(string value) => new()
    {
        FlagValue = value,
        EnvVarName = "FL_SERVE_TEST_UNUSED_" + Guid.NewGuid().ToString("N"),
        PromptText = "Password: ",
    };

    private static PasswordRequest Unused() => new()
    {
        FlagValue = "unused-old",
        EnvVarName = "FL_SERVE_TEST_OLD_" + Guid.NewGuid().ToString("N"),
        PromptText = "Current master password: ",
    };

    private static FormUrlEncodedContent PwForm(string password) =>
        new(new Dictionary<string, string> { ["password"] = password });

    private static int FreePort()
    {
        var listener = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();
        return port;
    }

    /// <summary>Starts a ServeService on a free localhost port and waits until it answers.</summary>
    private sealed class RunningServer : IDisposable
    {
        public HttpClient Client { get; }
        public string BaseUrl { get; }
        public ServeService Service { get; }

        private readonly CancellationTokenSource _cts = new();
        private readonly Task _serverTask;

        public RunningServer(VaultIndex index, FakeHost host, bool forceStrip = false)
        {
            int port = FreePort();
            BaseUrl = $"http://localhost:{port}";
            Service = new ServeService(index, host, new ServeOptions
            {
                Port = port,
                Bind = "localhost",
                ForceStrip = forceStrip,
            });
            _serverTask = Task.Run(() => Service.Run(_cts.Token));

            var deadline = DateTime.UtcNow.AddSeconds(10);
            while (DateTime.UtcNow < deadline)
            {
                if (_serverTask.IsCompleted)
                    _serverTask.GetAwaiter().GetResult(); // surface a bind failure immediately

                using var probe = new HttpClient { Timeout = TimeSpan.FromSeconds(2) };
                try
                {
                    probe.GetStringAsync(BaseUrl + "/").GetAwaiter().GetResult();
                    break;
                }
                catch (Exception)
                {
                    Thread.Sleep(50);
                }
            }

            Client = new HttpClient(new HttpClientHandler { UseCookies = true, AllowAutoRedirect = false })
            {
                BaseAddress = new Uri(BaseUrl),
            };
        }

        public void Dispose()
        {
            _cts.Cancel();
            try { _serverTask.GetAwaiter().GetResult(); } catch { /* shutdown noise */ }
            _cts.Dispose();
            Client.Dispose();
        }
    }

    [Fact]
    public async Task Landing_ListsEntries_WithStatus()
    {
        using var ws = new TempWorkspace();
        var vault = ws.MakeTree("vault", "secret.txt");
        var host = new FakeHost();
        var engine = ws.NewEngine(host);
        engine.Lock(vault, Pw("pw"), everyone: false, force: false);
        var entry = engine.Index.Find(ws.PathIn("vault"))!;

        using var server = new RunningServer(engine.Index, host);

        var resp = await server.Client.GetAsync("/");
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        string html = await resp.Content.ReadAsStringAsync();
        Assert.Contains("vault", html);
        Assert.Contains("LOCKED", html);
        Assert.Contains(entry.Id, html);
    }

    [Fact]
    public async Task Login_ThenBrowse_ServeFile_AndRange()
    {
        using var ws = new TempWorkspace();
        var vault = ws.MakeTree("vault", "secret.txt");
        var host = new FakeHost();
        var engine = ws.NewEngine(host);
        engine.Lock(vault, Pw("s3cret"), everyone: false, force: false);
        var entry = engine.Index.Find(ws.PathIn("vault"))!;
        string expected = "vault/secret.txt";

        using var server = new RunningServer(engine.Index, host);

        // Unauthenticated browse -> redirect to the login page.
        var r1 = await server.Client.GetAsync($"/browse/{entry.Id}/");
        Assert.Equal(HttpStatusCode.Redirect, r1.StatusCode);
        Assert.EndsWith($"/f/{entry.Id}", r1.Headers.Location?.OriginalString);

        // Wrong password -> 401.
        var r2 = await server.Client.PostAsync($"/f/{entry.Id}/login", PwForm("nope"));
        Assert.Equal(HttpStatusCode.Unauthorized, r2.StatusCode);

        // Correct password -> redirect + session cookie.
        var r3 = await server.Client.PostAsync($"/f/{entry.Id}/login", PwForm("s3cret"));
        Assert.Equal(HttpStatusCode.Redirect, r3.StatusCode);

        // Directory listing.
        var r4 = await server.Client.GetAsync($"/browse/{entry.Id}/");
        Assert.Equal(HttpStatusCode.OK, r4.StatusCode);
        Assert.Contains("secret.txt", await r4.Content.ReadAsStringAsync());

        // Full file.
        var r5 = await server.Client.GetAsync($"/browse/{entry.Id}/secret.txt");
        Assert.Equal(HttpStatusCode.OK, r5.StatusCode);
        Assert.Equal(expected, await r5.Content.ReadAsStringAsync());

        // Range request (video/audio seeking relies on this).
        using var ranged = new HttpRequestMessage(HttpMethod.Get, $"/browse/{entry.Id}/secret.txt");
        ranged.Headers.Range = new System.Net.Http.Headers.RangeHeaderValue(0, 3);
        var r6 = await server.Client.SendAsync(ranged);
        Assert.Equal(HttpStatusCode.PartialContent, r6.StatusCode);
        Assert.Equal($"bytes 0-3/{expected.Length}", r6.Content.Headers.ContentRange?.ToString());
        Assert.Equal(expected[..4], await r6.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task NestedDirectories_AreListedAndServed()
    {
        using var ws = new TempWorkspace();
        var vault = ws.MakeTree("vault", "secret.txt");
        Directory.CreateDirectory(ws.PathIn(@"vault\sub"));
        File.WriteAllText(ws.PathIn(@"vault\sub\inner.txt"), "inner");
        var host = new FakeHost();
        var engine = ws.NewEngine(host);
        engine.Lock(vault, Pw("s3cret"), everyone: false, force: false);
        var entry = engine.Index.Find(ws.PathIn("vault"))!;

        using var server = new RunningServer(engine.Index, host);

        await server.Client.PostAsync($"/f/{entry.Id}/login", PwForm("s3cret"));

        var listing = await server.Client.GetAsync($"/browse/{entry.Id}/");
        Assert.Contains("sub", await listing.Content.ReadAsStringAsync());

        var inner = await server.Client.GetAsync($"/browse/{entry.Id}/sub/inner.txt");
        Assert.Equal(HttpStatusCode.OK, inner.StatusCode);
        Assert.Equal("inner", await inner.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task PathTraversal_IsBlocked()
    {
        using var ws = new TempWorkspace();
        var vault = ws.MakeTree("vault", "secret.txt");
        File.WriteAllText(ws.PathIn("outside.txt"), "outside");
        var host = new FakeHost();
        var engine = ws.NewEngine(host);
        engine.Lock(vault, Pw("s3cret"), everyone: false, force: false);
        var entry = engine.Index.Find(ws.PathIn("vault"))!;

        using var server = new RunningServer(engine.Index, host);
        await server.Client.PostAsync($"/f/{entry.Id}/login", PwForm("s3cret"));

        // %5c is a backslash: Uri keeps the dot-segment inside one path segment,
        // the server decodes it and the prefix check must reject the escape.
        var resp = await server.Client.GetAsync($"/browse/{entry.Id}/..%5coutside.txt");
        Assert.Equal(HttpStatusCode.NotFound, resp.StatusCode);
    }

    [Fact]
    public async Task HiddenOnlyItem_OpensWithoutPassword()
    {
        using var ws = new TempWorkspace();
        var vault = ws.MakeTree("vault", "secret.txt");
        var host = new FakeHost();
        var engine = ws.NewEngine(host);
        engine.Hide(new[] { vault }, recursive: false);
        var entry = engine.Index.Find(ws.PathIn("vault"))!;

        using var server = new RunningServer(engine.Index, host);

        // No password set -> browse opens directly, no login page.
        var listing = await server.Client.GetAsync($"/browse/{entry.Id}/");
        Assert.Equal(HttpStatusCode.OK, listing.StatusCode);
        Assert.Contains("secret.txt", await listing.Content.ReadAsStringAsync());

        var file = await server.Client.GetAsync($"/browse/{entry.Id}/secret.txt");
        Assert.Equal(HttpStatusCode.OK, file.StatusCode);
        Assert.Equal("vault/secret.txt", await file.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task StripMode_RemovesDeniesForSession_AndReappliesOnLogout()
    {
        using var ws = new TempWorkspace();
        var vault = ws.MakeTree("vault", "secret.txt");
        var host = new FakeHost();
        var engine = ws.NewEngine(host);
        engine.Lock(vault, Pw("s3cret"), everyone: false, force: false);
        var entry = engine.Index.Find(ws.PathIn("vault"))!;
        var rule = AclGuard.BuildRuleForEntry(entry);
        string api = Paths.ToApiPath(entry.Path);
        Assert.True(AclGuard.HasDeny(api, rule));

        using var server = new RunningServer(engine.Index, host, forceStrip: true);
        Assert.False(server.Service.BackupMode);

        var login = await server.Client.PostAsync($"/f/{entry.Id}/login", PwForm("s3cret"));
        Assert.Equal(HttpStatusCode.Redirect, login.StatusCode);
        Assert.False(AclGuard.HasDeny(api, rule), "deny ACE should be stripped while the session is open");

        var file = await server.Client.GetAsync($"/browse/{entry.Id}/secret.txt");
        Assert.Equal(HttpStatusCode.OK, file.StatusCode);
        Assert.Equal("vault/secret.txt", await file.Content.ReadAsStringAsync());

        var logout = await server.Client.PostAsync("/logout",
            new FormUrlEncodedContent(Array.Empty<KeyValuePair<string, string>>()));
        Assert.Equal(HttpStatusCode.Redirect, logout.StatusCode);
        Assert.True(AclGuard.HasDeny(api, rule), "deny ACE should be back after logout");
    }

    [Fact]
    public async Task BackupMode_KeepsDeniesWhileServing()
    {
        using var ws = new TempWorkspace();
        var vault = ws.MakeTree("vault", "secret.txt");
        var host = new FakeHost();
        var engine = ws.NewEngine(host);
        engine.Lock(vault, Pw("s3cret"), everyone: false, force: false);
        var entry = engine.Index.Find(ws.PathIn("vault"))!;
        var rule = AclGuard.BuildRuleForEntry(entry);
        string api = Paths.ToApiPath(entry.Path);

        using var server = new RunningServer(engine.Index, host);
        if (!server.Service.BackupMode)
            return; // this token has no SeBackupPrivilege; the strip path is covered above

        await server.Client.PostAsync($"/f/{entry.Id}/login", PwForm("s3cret"));
        var file = await server.Client.GetAsync($"/browse/{entry.Id}/secret.txt");
        Assert.Equal(HttpStatusCode.OK, file.StatusCode);
        Assert.Equal("vault/secret.txt", await file.Content.ReadAsStringAsync());
        Assert.True(AclGuard.HasDeny(api, rule), "backup-mode reads must not touch the ACEs");
    }

    [Fact]
    public async Task MasterPassword_OpensEveryItem_MasterSessionSpansItems()
    {
        using var ws = new TempWorkspace();
        var vault = ws.MakeTree("vault", "secret.txt");
        var vault2 = ws.MakeTree("vault2", "other.txt");
        var host = new FakeHost();
        var engine = ws.NewEngine(host);
        engine.Lock(vault, Pw("s3cret"), everyone: false, force: false);
        engine.Lock(vault2, Pw("otherpw"), everyone: false, force: false);
        engine.SetMasterPassword(Pw("masterpw"), Unused(), force: false);
        var e1 = engine.Index.Find(ws.PathIn("vault"))!;
        var e2 = engine.Index.Find(ws.PathIn("vault2"))!;

        using var server = new RunningServer(engine.Index, host);

        // The item's own password still works.
        var own = await server.Client.PostAsync($"/f/{e1.Id}/login", PwForm("s3cret"));
        Assert.Equal(HttpStatusCode.Redirect, own.StatusCode);
        var f1 = await server.Client.GetAsync($"/browse/{e1.Id}/secret.txt");
        Assert.Equal("vault/secret.txt", await f1.Content.ReadAsStringAsync());

        // Logging into a DIFFERENT item with the master password creates a
        // master session: it opens vault2 (not its own password) and keeps
        // access to vault1 (a password this session never saw).
        var master = await server.Client.PostAsync($"/f/{e2.Id}/login", PwForm("masterpw"));
        Assert.Equal(HttpStatusCode.Redirect, master.StatusCode);

        var f2 = await server.Client.GetAsync($"/browse/{e2.Id}/other.txt");
        Assert.Equal(HttpStatusCode.OK, f2.StatusCode);
        Assert.Equal("vault2/other.txt", await f2.Content.ReadAsStringAsync());

        var f1again = await server.Client.GetAsync($"/browse/{e1.Id}/secret.txt");
        Assert.Equal(HttpStatusCode.OK, f1again.StatusCode);
        Assert.Equal("vault/secret.txt", await f1again.Content.ReadAsStringAsync());

        // The landing page announces the master session.
        var landing = await server.Client.GetAsync("/");
        Assert.Contains("Master session", await landing.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task MasterPassword_WrongOne_StillRejected()
    {
        using var ws = new TempWorkspace();
        var vault = ws.MakeTree("vault", "secret.txt");
        var host = new FakeHost();
        var engine = ws.NewEngine(host);
        engine.Lock(vault, Pw("s3cret"), everyone: false, force: false);
        engine.SetMasterPassword(Pw("masterpw"), Unused(), force: false);
        var entry = engine.Index.Find(ws.PathIn("vault"))!;

        using var server = new RunningServer(engine.Index, host);

        var wrong = await server.Client.PostAsync($"/f/{entry.Id}/login", PwForm("no-such-pw"));
        Assert.Equal(HttpStatusCode.Unauthorized, wrong.StatusCode);

        // The login page mentions the master password as an alternative.
        var page = await server.Client.GetAsync($"/f/{entry.Id}");
        Assert.Contains("master password", await page.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task MasterSetAfterServerStart_IsPickedUpLive()
    {
        // The server re-reads the index per request, so 'folderlock master set'
        // from another process takes effect without a restart.
        using var ws = new TempWorkspace();
        var vault = ws.MakeTree("vault", "secret.txt");
        var host = new FakeHost();
        var engine = ws.NewEngine(host);
        engine.Lock(vault, Pw("s3cret"), everyone: false, force: false);
        var entry = engine.Index.Find(ws.PathIn("vault"))!;

        using var server = new RunningServer(engine.Index, host);

        // Set the master password AFTER the server started (separate write to
        // the same index file — exactly what the CLI does).
        engine.SetMasterPassword(Pw("late-master"), Unused(), force: false);

        var login = await server.Client.PostAsync($"/f/{entry.Id}/login", PwForm("late-master"));
        Assert.Equal(HttpStatusCode.Redirect, login.StatusCode);
        var file = await server.Client.GetAsync($"/browse/{entry.Id}/secret.txt");
        Assert.Equal(HttpStatusCode.OK, file.StatusCode);
    }

    [Fact]
    public async Task LoginPage_HasShowPasswordToggle()
    {
        using var ws = new TempWorkspace();
        var vault = ws.MakeTree("vault", "secret.txt");
        var host = new FakeHost();
        var engine = ws.NewEngine(host);
        engine.Lock(vault, Pw("s3cret"), everyone: false, force: false);
        var entry = engine.Index.Find(ws.PathIn("vault"))!;

        using var server = new RunningServer(engine.Index, host);

        var page = await server.Client.GetAsync($"/f/{entry.Id}");
        string html = await page.Content.ReadAsStringAsync();
        Assert.Contains("togglePw", html);          // the show/hide script hook
        Assert.Contains("id=\"pwbtn\"", html);      // the toggle button
        Assert.Contains("type=\"password\"", html); // still masked by default
    }

    [Fact]
    public async Task ThumbnailEndpoint_ServesJpeg_AndBrowsePageShowsThumbs()
    {
        using var ws = new TempWorkspace();
        var vault = ws.MakeTree("vault", "secret.txt");
        string png = ws.PathIn(@"vault\pic.png");
        using (var bmp = new System.Drawing.Bitmap(640, 480))
        {
            using var g = System.Drawing.Graphics.FromImage(bmp);
            g.Clear(System.Drawing.Color.SteelBlue);
            bmp.Save(png, System.Drawing.Imaging.ImageFormat.Png);
        }
        var host = new FakeHost();
        var engine = ws.NewEngine(host);
        engine.Lock(vault, Pw("s3cret"), everyone: false, force: false);
        var entry = engine.Index.Find(ws.PathIn("vault"))!;

        using var server = new RunningServer(engine.Index, host);
        await server.Client.PostAsync($"/f/{entry.Id}/login", PwForm("s3cret"));

        // The thumbnail endpoint returns a JPEG derived from the PNG.
        var thumb = await server.Client.GetAsync($"/browse/{entry.Id}/pic.png?thumb=1");
        Assert.Equal(HttpStatusCode.OK, thumb.StatusCode);
        Assert.Equal("image/jpeg", thumb.Content.Headers.ContentType?.MediaType);
        byte[] bytes = await thumb.Content.ReadAsByteArrayAsync();
        Assert.True(bytes.Length > 2 && bytes[0] == 0xFF && bytes[1] == 0xD8);

        // Without ?thumb=1 the original PNG is served.
        var original = await server.Client.GetAsync($"/browse/{entry.Id}/pic.png");
        Assert.Equal(HttpStatusCode.OK, original.StatusCode);
        byte[] orig = await original.Content.ReadAsByteArrayAsync();
        Assert.True(orig.Length > 4 && orig[0] == 0x89 && orig[1] == (byte)'P');

        // The directory listing renders a thumbnail cell for the image.
        var listing = await server.Client.GetAsync($"/browse/{entry.Id}/");
        Assert.Contains("class=\"thumb\"", await listing.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task ServerStart_HealsLockedItemsMissingDenyAce()
    {
        // A previous server instance killed without a clean shutdown leaves
        // locked items stripped; the next start must re-apply the ACEs.
        using var ws = new TempWorkspace();
        var vault = ws.MakeTree("vault", "secret.txt");
        var host = new FakeHost();
        var engine = ws.NewEngine(host);
        engine.Lock(vault, Pw("s3cret"), everyone: false, force: false);
        var entry = engine.Index.Find(ws.PathIn("vault"))!;
        var rule = AclGuard.BuildRuleForEntry(entry);
        string api = Paths.ToApiPath(entry.Path);

        // Simulate the killed-server state: deny ACE gone, index still says locked.
        AclGuard.RemoveDeny(api, rule);
        Assert.False(AclGuard.HasDeny(api, rule));

        using var server = new RunningServer(engine.Index, host);
        Assert.True(AclGuard.HasDeny(api, rule), "startup should re-apply the deny ACE");
        Assert.Contains("Re-applied deny ACEs", host.AllInfo);
    }

    [Fact]
    public void EnumerateBackup_ListsDirectoryContents_AndStatsChildren()
    {
        using var ws = new TempWorkspace();
        ws.MakeTree("vault", "a.txt", "b.txt");
        Directory.CreateDirectory(ws.PathIn(@"vault\sub"));
        File.WriteAllText(ws.PathIn(@"vault\sub\c.txt"), "c");

        List<NtBackup.DirEntry> entries =
            NtBackup.EnumerateBackup(Paths.ToApiPath(ws.PathIn("vault")));

        Assert.Contains(entries, e => e.Name == "a.txt" && !e.IsDirectory && e.Size > 0);
        Assert.Contains(entries, e => e.Name == "b.txt" && !e.IsDirectory);
        Assert.Contains(entries, e => e.Name == "sub" && e.IsDirectory);
        Assert.DoesNotContain(entries, e => e.Name is "." or "..");
    }

    [Fact]
    public void ServeOptions_Parse_Validates()
    {
        var options = ServeOptions.Parse(ParsedCommand.Parse(
            new[] { "serve", "--port", "9001", "--session-hours", "3", "--strip" }));
        Assert.Equal(9001, options.Port);
        Assert.Equal(3, options.SessionHours);
        Assert.True(options.ForceStrip);
        Assert.Equal("+", options.Bind);

        Assert.Throws<UsageException>(() =>
            ServeOptions.Parse(ParsedCommand.Parse(new[] { "serve", "--port", "abc" })));
        Assert.Throws<UsageException>(() =>
            ServeOptions.Parse(ParsedCommand.Parse(new[] { "serve", "--port", "70000" })));
        Assert.Throws<UsageException>(() =>
            ServeOptions.Parse(ParsedCommand.Parse(new[] { "serve", "--session-hours", "0" })));
        Assert.Throws<UsageException>(() =>
            ServeOptions.Parse(ParsedCommand.Parse(new[] { "serve", "somepath" })));
        Assert.Throws<UsageException>(() =>
            ServeOptions.Parse(ParsedCommand.Parse(new[] { "serve", "--bogus" })));
    }
}

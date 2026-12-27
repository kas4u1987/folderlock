using FolderLock.Core;

namespace FolderLock.Tests;

public class MasterPasswordTests
{
    private static PasswordRequest Pw(string value) => new()
    {
        FlagValue = value,
        EnvVarName = "FL_MASTER_TEST_UNUSED_" + Guid.NewGuid().ToString("N"),
        PromptText = "Password: ",
    };

    private static PasswordRequest Unused() => new()
    {
        FlagValue = "unused-old",
        EnvVarName = "FL_MASTER_TEST_OLD_" + Guid.NewGuid().ToString("N"),
        PromptText = "Current master password: ",
    };

    [Fact]
    public void Set_StoresVerifier_ThatVerifies()
    {
        using var ws = new TempWorkspace();
        var host = new FakeHost();
        var engine = ws.NewEngine(host);

        Assert.False(engine.HasMasterPassword);
        engine.SetMasterPassword(Pw("master-one"), Unused(), force: false);

        Assert.True(engine.HasMasterPassword);
        var spec = engine.Index.MasterPassword!;
        Assert.True(PasswordHasher.Verify("master-one", spec));
        Assert.False(PasswordHasher.Verify("wrong", spec));
        Assert.Contains("Master password set", host.AllInfo);
    }

    [Fact]
    public void Set_PersistsAcrossReload()
    {
        using var ws = new TempWorkspace();
        var host = new FakeHost();
        var engine = ws.NewEngine(host);
        engine.SetMasterPassword(Pw("master-two"), Unused(), force: false);

        var reloaded = new VaultIndex(ws.IndexFile);
        Assert.NotNull(reloaded.MasterPassword);
        Assert.True(PasswordHasher.Verify("master-two", reloaded.MasterPassword!));
    }

    [Fact]
    public void Set_Again_RequiresOldPassword_OrForce()
    {
        using var ws = new TempWorkspace();
        var host = new FakeHost();
        var engine = ws.NewEngine(host);
        engine.SetMasterPassword(Pw("old-master"), Unused(), force: false);

        // Wrong old password -> rejected, verifier unchanged.
        Assert.Throws<FolderLockException>(() =>
            engine.SetMasterPassword(Pw("new-master"), Pw("wrong-old"), force: false));
        Assert.True(PasswordHasher.Verify("old-master", engine.Index.MasterPassword!));

        // Right old password -> replaced.
        engine.SetMasterPassword(Pw("new-master"), Pw("old-master"), force: false);
        Assert.True(PasswordHasher.Verify("new-master", engine.Index.MasterPassword!));
        Assert.False(PasswordHasher.Verify("old-master", engine.Index.MasterPassword!));

        // --force skips the old password entirely.
        engine.SetMasterPassword(Pw("forced-master"), Unused(), force: true);
        Assert.True(PasswordHasher.Verify("forced-master", engine.Index.MasterPassword!));
    }

    [Fact]
    public void Clear_Removes_WhenSet_IsNoOpWhenUnset()
    {
        using var ws = new TempWorkspace();
        var host = new FakeHost();
        var engine = ws.NewEngine(host);

        engine.ClearMasterPassword(); // nothing set: informative, no throw
        Assert.Contains("No master password", host.AllInfo);

        engine.SetMasterPassword(Pw("temp-master"), Unused(), force: false);
        engine.ClearMasterPassword();
        Assert.False(engine.HasMasterPassword);
        Assert.Contains("Master password cleared", host.AllInfo);

        var reloaded = new VaultIndex(ws.IndexFile);
        Assert.Null(reloaded.MasterPassword);
    }
}

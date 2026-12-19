using FolderLock.Core;

namespace FolderLock.Tests;

public class PasswordHasherTests
{
    [Fact]
    public void Create_ThenVerify_Succeeds()
    {
        var spec = PasswordHasher.Create("hunter2", iterations: 1000);
        Assert.True(PasswordHasher.Verify("hunter2", spec));
    }

    [Fact]
    public void Verify_WrongPassword_Fails()
    {
        var spec = PasswordHasher.Create("hunter2", iterations: 1000);
        Assert.False(PasswordHasher.Verify("hunter3", spec));
        Assert.False(PasswordHasher.Verify("HUNTER2", spec));
        Assert.False(PasswordHasher.Verify("hunter2 ", spec));
    }

    [Fact]
    public void Verify_TamperedHash_Fails()
    {
        var spec = PasswordHasher.Create("hunter2", iterations: 1000);
        var bytes = Convert.FromBase64String(spec.Hash);
        bytes[0] ^= 0xFF;
        spec.Hash = Convert.ToBase64String(bytes);
        Assert.False(PasswordHasher.Verify("hunter2", spec));
    }

    [Fact]
    public void Verify_TamperedSalt_Fails()
    {
        var spec = PasswordHasher.Create("hunter2", iterations: 1000);
        var bytes = Convert.FromBase64String(spec.Salt);
        bytes[0] ^= 0xFF;
        spec.Salt = Convert.ToBase64String(bytes);
        Assert.False(PasswordHasher.Verify("hunter2", spec));
    }

    [Fact]
    public void Verify_InvalidBase64_ReturnsFalse()
    {
        var spec = PasswordHasher.Create("hunter2", iterations: 1000);
        spec.Hash = "not base64!!";
        Assert.False(PasswordHasher.Verify("hunter2", spec));
    }

    [Fact]
    public void Verify_NullInputs_ReturnsFalse()
    {
        Assert.False(PasswordHasher.Verify(null, null));
        Assert.False(PasswordHasher.Verify("", null));
        Assert.False(PasswordHasher.Verify("x", null));
    }

    [Fact]
    public void Verify_EmptyPassword_ReturnsFalse()
    {
        var spec = PasswordHasher.Create("hunter2", iterations: 1000);
        Assert.False(PasswordHasher.Verify("", spec));
    }

    [Fact]
    public void Create_EmptyPassword_Throws()
    {
        Assert.Throws<FolderLockException>(() => PasswordHasher.Create("", iterations: 1000));
    }

    [Fact]
    public void Create_SameTwice_ProducesDifferentSalts()
    {
        var a = PasswordHasher.Create("same", iterations: 1000);
        var b = PasswordHasher.Create("same", iterations: 1000);
        Assert.NotEqual(a.Salt, b.Salt);
        Assert.NotEqual(a.Hash, b.Hash);
        Assert.True(PasswordHasher.Verify("same", a));
        Assert.True(PasswordHasher.Verify("same", b));
    }

    [Fact]
    public void Verify_UsesStoredIterations()
    {
        var spec = PasswordHasher.Create("pw", iterations: 500);
        Assert.Equal(500, spec.Iterations);
        Assert.True(PasswordHasher.Verify("pw", spec));

        // A spec claiming zero/negative iterations is invalid.
        spec.Iterations = 0;
        Assert.False(PasswordHasher.Verify("pw", spec));
    }

    [Fact]
    public void DefaultIterations_IsOwaspGuideline()
    {
        Assert.Equal(600_000, PasswordHasher.DefaultIterations);
    }
}

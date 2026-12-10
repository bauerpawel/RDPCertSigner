using System.Security.Cryptography;

namespace RDPCertSigner.Tests;

public class PfxLoadErrorTests
{
    private static string? Describe(Exception ex) => MainWindow.DescribePfxLoadError(ex, key => $"<{key}>");

    [Fact]
    public void DescribePfxLoadError_WrongPassword_UsesPasswordMessage() =>
        Assert.Equal("<Msg_ErrorPfxPassword>", Describe(new CryptographicException("bad")));

    [Fact]
    public void DescribePfxLoadError_NoPrivateKey_UsesNoKeyMessage() =>
        Assert.Equal("<Msg_ErrorPfxNoKey>", Describe(new InvalidOperationException("no key")));

    [Fact]
    public void DescribePfxLoadError_UnreadableFile_UsesExceptionMessage()
    {
        Assert.Equal("locked", Describe(new IOException("locked")));
        Assert.Equal("denied", Describe(new UnauthorizedAccessException("denied")));
    }

    [Fact]
    public void DescribePfxLoadError_UnexpectedException_IsNotHandled() =>
        Assert.Null(Describe(new ArgumentException("bug")));
}

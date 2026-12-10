using System.Text;
using RDPCertSigner.Services;

namespace RDPCertSigner.Tests;

[Trait("Category", "Integration")]
public sealed class RdpSignerTests : IClassFixture<CurrentUserSigningCertificateFixture>, IDisposable
{
    private readonly CurrentUserSigningCertificateFixture _fixture;
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "RdpSignerTests_" + Guid.NewGuid().ToString("N"));

    public RdpSignerTests(CurrentUserSigningCertificateFixture fixture)
    {
        _fixture = fixture;
        Directory.CreateDirectory(_dir);
    }

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    private string CreateRdpFile(string name, string server = "server-a.example.com")
    {
        string path = Path.Combine(_dir, name);
        File.WriteAllText(path, $"full address:s:{server}\r\nusername:s:test\r\n", Encoding.Unicode);
        return path;
    }

    private static int SignatureLines(string path) =>
        File.ReadAllLines(path, Encoding.Unicode).Count(l => l.StartsWith("signature:s:", StringComparison.Ordinal));

    [Fact]
    public void SignFile_ValidCertificate_AddsSignature()
    {
        string path = CreateRdpFile("a.rdp");

        var result = RdpSigner.SignFile(path, _fixture.Thumbprint);

        Assert.Equal(RdpSignStatus.Success, result.Status);
        Assert.Equal(0, result.ExitCode);
        Assert.Equal(path, result.FilePath);
        Assert.Equal(1, SignatureLines(path));
    }

    [Fact]
    public void SignFile_AlreadySigned_ReplacesSignature()
    {
        string path = CreateRdpFile("a.rdp");

        var first = RdpSigner.SignFile(path, _fixture.Thumbprint);
        var second = RdpSigner.SignFile(path, _fixture.Thumbprint);

        Assert.Equal(RdpSignStatus.Success, first.Status);
        Assert.Equal(RdpSignStatus.Success, second.Status);
        Assert.Equal(1, SignatureLines(path));
    }

    [Fact]
    public void SignFile_MissingFile_ReturnsFileNotFoundWithoutExitCode()
    {
        var result = RdpSigner.SignFile(Path.Combine(_dir, "brak.rdp"), _fixture.Thumbprint);

        Assert.Equal(RdpSignStatus.FileNotFound, result.Status);
        Assert.Null(result.ExitCode);
    }

    [Fact]
    public void SignFile_EmptyThumbprint_ReturnsMissingThumbprint()
    {
        string path = CreateRdpFile("a.rdp");
        string before = File.ReadAllText(path, Encoding.Unicode);

        var result = RdpSigner.SignFile(path, "");

        Assert.Equal(RdpSignStatus.MissingThumbprint, result.Status);
        Assert.Null(result.ExitCode);
        Assert.Equal(before, File.ReadAllText(path, Encoding.Unicode));
    }

    [Fact]
    public void SignFile_UnknownThumbprint_ReturnsToolFailed()
    {
        string path = CreateRdpFile("a.rdp");

        var result = RdpSigner.SignFile(path, new string('A', 40));

        Assert.Equal(RdpSignStatus.ToolFailed, result.Status);
        Assert.NotNull(result.ExitCode);
        Assert.NotEqual(0, result.ExitCode);
    }

    [Fact]
    public void SignFiles_ContinuesAfterFailure()
    {
        string ok1 = CreateRdpFile("a.rdp");
        string missing = Path.Combine(_dir, "brak.rdp");
        string ok2 = CreateRdpFile("b.rdp", "server-b.example.com");
        var progress = new CollectingProgress();

        var results = RdpSigner.SignFiles(new[] { ok1, missing, ok2 }, _fixture.Thumbprint, progress);

        Assert.Equal(new[] { RdpSignStatus.Success, RdpSignStatus.FileNotFound, RdpSignStatus.Success },
            results.Select(r => r.Status));
        Assert.Equal(new[] { ok1, missing, ok2 }, progress.Reported.Select(r => r.FilePath));
    }

    [Fact]
    public void SignFile_IgnoresRdpsignPlantedNextToTheApplication()
    {
        // Aplikacja działa jako administrator: rdpsign.exe z folderu aplikacji albo bieżącego katalogu
        // nie może zostać uruchomiony zamiast systemowego.
        string planted = Path.Combine(AppContext.BaseDirectory, "rdpsign.exe");
        File.Copy(Path.Combine(Environment.SystemDirectory, "whoami.exe"), planted, overwrite: true);
        string previousDirectory = Environment.CurrentDirectory;
        try
        {
            Environment.CurrentDirectory = AppContext.BaseDirectory;
            string path = CreateRdpFile("a.rdp");

            var result = RdpSigner.SignFile(path, _fixture.Thumbprint);

            Assert.Equal(RdpSignStatus.Success, result.Status);
            Assert.Equal(1, SignatureLines(path));
        }
        finally
        {
            Environment.CurrentDirectory = previousDirectory;
            File.Delete(planted);
        }
    }

    /// <summary>Synchroniczne IProgress (Progress&lt;T&gt; raportuje asynchronicznie).</summary>
    private sealed class CollectingProgress : IProgress<RdpSignResult>
    {
        public List<RdpSignResult> Reported { get; } = new();
        public void Report(RdpSignResult value) => Reported.Add(value);
    }
}

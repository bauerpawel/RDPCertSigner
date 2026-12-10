using System.IO.Compression;
using System.Text;
using RDPCertSigner.Services;

namespace RDPCertSigner.Tests;

public sealed class ClientPackageBuilderTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "PackageTests_" + Guid.NewGuid().ToString("N"));

    public ClientPackageBuilderTests() => Directory.CreateDirectory(_dir);

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    [Theory]
    [InlineData("Firma XYZ", "Firma XYZ")]
    [InlineData("Firma: \"XYZ\"/IT", "Firma_ _XYZ__IT")]
    [InlineData("Firma. ", "Firma")]
    [InlineData("   ", "certificate")]
    public void SanitizeFileName_ReplacesInvalidCharacters(string input, string expected) =>
        Assert.Equal(expected, ClientPackageBuilder.SanitizeFileName(input));

    [Fact]
    public void FormatInstructions_InsertsPublisherThumbprintAndExpiry()
    {
        using var cert = CertificateManager.CreatePublisherCertificate("Firma XYZ", 5);

        Assert.Equal($"W:Firma XYZ|T:{cert.Thumbprint}|D:{cert.NotAfter:yyyy-MM-dd}",
            ClientPackageBuilder.FormatInstructions("W:{0}|T:{1}|D:{2}", cert));
    }

    [Fact]
    public void Create_WritesRdpFilesCertificateAndInstructions()
    {
        string dir1 = Directory.CreateDirectory(Path.Combine(_dir, "1")).FullName;
        string dir2 = Directory.CreateDirectory(Path.Combine(_dir, "2")).FullName;
        string a1 = Path.Combine(dir1, "a.rdp"), a2 = Path.Combine(dir2, "A.rdp"), b = Path.Combine(dir1, "b.rdp");
        File.WriteAllText(a1, "full address:s:a1\r\n", Encoding.Unicode);
        File.WriteAllText(a2, "full address:s:a2\r\n", Encoding.Unicode);
        File.WriteAllText(b, "full address:s:b\r\n", Encoding.Unicode);
        string zip = Path.Combine(_dir, "pakiet.zip");
        using (var old = ZipFile.Open(zip, ZipArchiveMode.Create))
            old.CreateEntry("stary.txt");
        using var cert = CertificateManager.CreatePublisherCertificate("Firma: XYZ", 5);

        ClientPackageBuilder.Create(zip, new[] { a1, a2, b }, cert, "Instrukcja.txt", "Linia 1\nLinia 2 zażółć");

        using var archive = ZipFile.OpenRead(zip);
        Assert.Equal(new[] { "a.rdp", "A_2.rdp", "b.rdp", "Firma_ XYZ.cer", "Instrukcja.txt" },
            archive.Entries.Select(e => e.FullName));
        Assert.Equal(File.ReadAllBytes(a1), ReadEntry(archive, "a.rdp"));
        Assert.Equal(File.ReadAllBytes(a2), ReadEntry(archive, "A_2.rdp"));
        Assert.Equal(File.ReadAllBytes(b), ReadEntry(archive, "b.rdp"));
        Assert.Equal(cert.RawData, ReadEntry(archive, "Firma_ XYZ.cer"));
        Assert.Equal(new byte[] { 0xEF, 0xBB, 0xBF }.Concat(Encoding.UTF8.GetBytes("Linia 1\r\nLinia 2 zażółć")),
            ReadEntry(archive, "Instrukcja.txt"));
    }

    private static byte[] ReadEntry(ZipArchive archive, string name)
    {
        using var stream = archive.GetEntry(name)!.Open();
        using var buffer = new MemoryStream();
        stream.CopyTo(buffer);
        return buffer.ToArray();
    }
}

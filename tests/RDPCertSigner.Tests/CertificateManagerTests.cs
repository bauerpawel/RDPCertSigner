using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using RDPCertSigner.Services;

namespace RDPCertSigner.Tests;

public class CertificateManagerTests
{
    const string SpecialName = "Test Wydawca, Sp. z o.o. \"IT\"";

    [Fact]
    public void CreatePublisherCertificate_UsesNameAsSubjectAndIssuer()
    {
        using var cert = CertificateManager.CreatePublisherCertificate(SpecialName, 5);
        Assert.Equal(SpecialName, CertificateManager.GetPublisherName(cert));
        Assert.Equal(cert.Subject, cert.Issuer);
    }

    [Fact]
    public void CreatePublisherCertificate_TrimsName()
    {
        using var cert = CertificateManager.CreatePublisherCertificate("  Firma XYZ  ", 5);
        Assert.Equal("Firma XYZ", CertificateManager.GetPublisherName(cert));
    }

    [Fact]
    public void CreatePublisherCertificate_HasSigningExtensionsAndNoSan()
    {
        using var cert = CertificateManager.CreatePublisherCertificate("Firma XYZ", 5);
        Assert.False(cert.Extensions.OfType<X509BasicConstraintsExtension>().Single().CertificateAuthority);
        Assert.Equal(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment,
            cert.Extensions.OfType<X509KeyUsageExtension>().Single().KeyUsages);
        var eku = cert.Extensions.OfType<X509EnhancedKeyUsageExtension>().Single();
        Assert.True(eku.Critical);
        Assert.Equal(new[] { "1.3.6.1.5.5.7.3.1" }, eku.EnhancedKeyUsages.Cast<Oid>().Select(o => o.Value));
        Assert.DoesNotContain(cert.Extensions.Cast<X509Extension>(), e => e.Oid?.Value == "2.5.29.17");
        Assert.Equal(2048, cert.GetRSAPublicKey()!.KeySize);
        Assert.Equal("1.2.840.113549.1.1.11", cert.SignatureAlgorithm.Value); // sha256RSA
    }

    [Theory, InlineData(1), InlineData(5), InlineData(20)]
    public void CreatePublisherCertificate_ValidForRequestedYears(int years)
    {
        var now = DateTime.UtcNow;
        using var cert = CertificateManager.CreatePublisherCertificate("Firma XYZ", years);
        Assert.InRange(cert.NotBefore.ToUniversalTime(), now.AddDays(-1).AddMinutes(-2), now.AddDays(-1).AddMinutes(2));
        Assert.InRange(cert.NotAfter.ToUniversalTime(), now.AddYears(years).AddMinutes(-2), now.AddYears(years).AddMinutes(2));
    }

    [Theory, InlineData(0), InlineData(21)]
    public void CreatePublisherCertificate_RejectsValidityOutOfRange(int years) =>
        Assert.Throws<ArgumentOutOfRangeException>(() => CertificateManager.CreatePublisherCertificate("Firma XYZ", years));

    [Theory, InlineData(""), InlineData("   ")]
    public void CreatePublisherCertificate_RejectsEmptyName(string name) =>
        Assert.Throws<ArgumentException>(() => CertificateManager.CreatePublisherCertificate(name, 5));

    [Fact]
    public void CreatePublisherCertificate_IsMarkedAsAppCertificateWithPrivateKey()
    {
        using var cert = CertificateManager.CreatePublisherCertificate("Firma XYZ", 5);
        Assert.Equal("RDPCertSigner: Firma XYZ", cert.FriendlyName);
        Assert.True(CertificateManager.IsAppCertificate(cert));
        Assert.True(cert.HasPrivateKey);
    }

    [Fact]
    public void ExportPfx_LoadPfxFile_RoundTripKeepsUsableExportableKey()
    {
        using var cert = CertificateManager.CreatePublisherCertificate("Firma XYZ", 5);
        using var file = new TempFile(".pfx");
        File.WriteAllBytes(file.Path, CertificateManager.ExportPfx(cert, "Haslo!123"));

        using var loaded = CertificateManager.LoadPfxFile(file.Path, "Haslo!123");

        Assert.Equal(cert.Thumbprint, loaded.Thumbprint);
        using var rsa = loaded.GetRSAPrivateKey()!;
        Assert.NotEmpty(rsa.SignData(new byte[] { 1, 2, 3 }, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
        Assert.NotEmpty(CertificateManager.ExportPfx(loaded, "inne"));
    }

    [Theory, InlineData(""), InlineData("  ")]
    public void ExportPfx_RejectsEmptyPassword(string password)
    {
        using var cert = CertificateManager.CreatePublisherCertificate("Firma XYZ", 5);
        Assert.Throws<ArgumentException>(() => CertificateManager.ExportPfx(cert, password));
    }

    [Fact]
    public void LoadPfxFile_WrongPassword_ThrowsCryptographicException()
    {
        using var cert = CertificateManager.CreatePublisherCertificate("Firma XYZ", 5);
        using var file = new TempFile(".pfx");
        File.WriteAllBytes(file.Path, CertificateManager.ExportPfx(cert, "dobre"));

        Assert.ThrowsAny<CryptographicException>(() => CertificateManager.LoadPfxFile(file.Path, "zle"));
    }

    [Fact]
    public void LoadPfxFile_WithoutPrivateKey_ThrowsInvalidOperationException()
    {
        using var cert = CertificateManager.CreatePublisherCertificate("Firma XYZ", 5);
        using var publicOnly = X509CertificateLoader.LoadCertificate(cert.RawData);
        using var file = new TempFile(".pfx");
        File.WriteAllBytes(file.Path, publicOnly.Export(X509ContentType.Pfx, "x"));

        Assert.Throws<InvalidOperationException>(() => CertificateManager.LoadPfxFile(file.Path, "x"));
    }

    [Fact]
    public void LoadPfxFile_SetsFriendlyNameWhenMissing()
    {
        using var cert = CertificateManager.CreatePublisherCertificate("Firma XYZ", 5);
        cert.FriendlyName = "";
        using var file = new TempFile(".pfx");
        File.WriteAllBytes(file.Path, CertificateManager.ExportPfx(cert, "x"));

        using var loaded = CertificateManager.LoadPfxFile(file.Path, "x");

        Assert.Equal("RDPCertSigner: Firma XYZ", loaded.FriendlyName);
    }

    [Fact]
    public void ExportCer_WritesDerWithoutPrivateKey()
    {
        using var cert = CertificateManager.CreatePublisherCertificate("Firma XYZ", 5);
        using var file = new TempFile(".cer");

        CertificateManager.ExportCer(cert, file.Path);

        using var loaded = X509CertificateLoader.LoadCertificateFromFile(file.Path);
        Assert.Equal(cert.Thumbprint, loaded.Thumbprint);
        Assert.False(loaded.HasPrivateKey);
        Assert.Equal(cert.RawData, File.ReadAllBytes(file.Path));
    }

    [Fact]
    public void SelectSigningCertificates_FiltersInvalidAndOrdersAppCertificatesFirst()
    {
        var now = DateTimeOffset.Now;
        using var appOld = TestCertificates.Create("A1", now.AddDays(-1), now.AddYears(1), "RDPCertSigner: A1");
        using var appNew = TestCertificates.Create("A2", now.AddDays(-1), now.AddYears(3), "RDPCertSigner: A2");
        using var other = TestCertificates.Create("O1", now.AddDays(-1), now.AddYears(10));
        using var expired = TestCertificates.Create("E", now.AddYears(-2), now.AddDays(-1), "RDPCertSigner: E");
        using var future = TestCertificates.Create("F", now.AddDays(1), now.AddYears(1));
        using var withKey = TestCertificates.Create("P", now.AddDays(-1), now.AddYears(1));
        using var noKey = X509CertificateLoader.LoadCertificate(withKey.RawData);

        var result = CertificateManager.SelectSigningCertificates(
            new[] { other, expired, appOld, noKey, future, appNew }, now.DateTime);

        Assert.Equal(new[] { appNew.Thumbprint, appOld.Thumbprint, other.Thumbprint },
            result.Select(c => c.Thumbprint));
    }
}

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
}

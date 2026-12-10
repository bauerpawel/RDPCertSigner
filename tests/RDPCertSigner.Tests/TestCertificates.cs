using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace RDPCertSigner.Tests;

internal static class TestCertificates
{
    public static X509Certificate2 Create(string name, DateTimeOffset notBefore, DateTimeOffset notAfter, string? friendlyName = null)
    {
        using RSA rsa = RSA.Create(2048);
        var request = new CertificateRequest($"CN={name}", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var cert = request.CreateSelfSigned(notBefore, notAfter);
        if (friendlyName != null)
            cert.FriendlyName = friendlyName;
        return cert;
    }
}

/// <summary>Ścieżka do pliku tymczasowego, usuwanego przy Dispose.</summary>
internal sealed class TempFile : IDisposable
{
    public string Path { get; } = System.IO.Path.Combine(System.IO.Path.GetTempPath(), Guid.NewGuid().ToString("N"));

    public TempFile(string extension = "") => Path += extension;

    public void Dispose()
    {
        if (File.Exists(Path))
            File.Delete(Path);
    }
}

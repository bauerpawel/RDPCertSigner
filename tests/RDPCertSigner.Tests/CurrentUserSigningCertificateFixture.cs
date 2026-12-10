using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using RDPCertSigner.Services;

namespace RDPCertSigner.Tests;

/// <summary>
/// Tymczasowy certyfikat wydawcy w CurrentUser\My (rdpsign szuka tam certyfikatu; nie wymaga administratora).
/// Dispose usuwa certyfikat z magazynu i kasuje jego trwały klucz.
/// </summary>
public sealed class CurrentUserSigningCertificateFixture : IDisposable
{
    private readonly X509Certificate2 _cert;

    public string Thumbprint => _cert.Thumbprint;

    public CurrentUserSigningCertificateFixture()
    {
        using var created = CertificateManager.CreatePublisherCertificate("RDPCertSigner Test", 1);
        byte[] pfx = created.Export(X509ContentType.Pfx, "fixture");
        _cert = X509CertificateLoader.LoadPkcs12(pfx, "fixture",
            X509KeyStorageFlags.UserKeySet | X509KeyStorageFlags.PersistKeySet);

        using var store = new X509Store(StoreName.My, StoreLocation.CurrentUser);
        store.Open(OpenFlags.ReadWrite);
        store.Add(_cert);
    }

    public void Dispose()
    {
        using (var store = new X509Store(StoreName.My, StoreLocation.CurrentUser))
        {
            store.Open(OpenFlags.ReadWrite);
            store.Remove(_cert);
        }

        using (RSA? key = _cert.GetRSAPrivateKey())
        {
            switch (key)
            {
                case RSACng cng:
                    cng.Key.Delete();
                    break;
                case RSACryptoServiceProvider csp:
                    csp.PersistKeyInCsp = false;
                    csp.Clear();
                    break;
            }
        }
        _cert.Dispose();
    }
}

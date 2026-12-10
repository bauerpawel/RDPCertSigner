using System;
using System.IO;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace RDPCertSigner.Services
{
    public static class CertificateManager
    {
        public const string AppFriendlyNamePrefix = "RDPCertSigner: ";
        public const int MinValidityYears = 1, MaxValidityYears = 20, DefaultValidityYears = 5;

        private const string ServerAuthenticationOid = "1.3.6.1.5.5.7.3.1";

        /// <summary>
        /// Tworzy certyfikat wydawcy plików RDP (self-signed, CN = nazwa wydawcy) z kluczem w pamięci.
        /// Nie zapisuje go w żadnym magazynie.
        /// </summary>
        public static X509Certificate2 CreatePublisherCertificate(string publisherName, int validityYears)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(publisherName);
            ArgumentOutOfRangeException.ThrowIfLessThan(validityYears, MinValidityYears);
            ArgumentOutOfRangeException.ThrowIfGreaterThan(validityYears, MaxValidityYears);

            string name = publisherName.Trim();
            var subject = new X500DistinguishedNameBuilder();
            subject.AddCommonName(name);

            using RSA rsa = RSA.Create(2048);
            var request = new CertificateRequest(subject.Build(), rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
            request.CertificateExtensions.Add(new X509KeyUsageExtension(
                X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, false));
            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
                new OidCollection { new Oid(ServerAuthenticationOid) }, true));

            var now = DateTimeOffset.UtcNow;
            var cert = request.CreateSelfSigned(now.AddDays(-1), now.AddYears(validityYears));
            cert.FriendlyName = AppFriendlyNamePrefix + name;
            return cert;
        }

        public static string GetPublisherName(X509Certificate2 cert) =>
            cert.GetNameInfo(X509NameType.SimpleName, false);

        public static bool IsAppCertificate(X509Certificate2 cert) =>
            cert.FriendlyName.StartsWith(AppFriendlyNamePrefix, StringComparison.Ordinal);

        public static X509Certificate2 GenerateSelfSignedCertificate(string subjectName)
        {
            using (RSA rsa = RSA.Create(2048))
            {
                var request = new CertificateRequest($"CN={subjectName}", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

                // Basic Constraints
                request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));

                // Key Usage - Digital Signature is required for RDP signing
                request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, false));

                // Enhanced Key Usage - Server Authentication
                var eku = new OidCollection
                {
                    new Oid("1.3.6.1.5.5.7.3.1") // Server Authentication
                };
                request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(eku, true));

                // Subject Alternative Name
                var sanBuilder = new SubjectAlternativeNameBuilder();
                sanBuilder.AddDnsName(Environment.MachineName);
                if (subjectName != Environment.MachineName)
                {
                    sanBuilder.AddDnsName(subjectName);
                }
                request.CertificateExtensions.Add(sanBuilder.Build());

                var notBefore = DateTimeOffset.UtcNow.AddDays(-1);
                var notAfter = DateTimeOffset.UtcNow.AddYears(5);

                // Create self-signed cert
                var cert = request.CreateSelfSigned(notBefore, notAfter);
                
                // Export and re-import to persist private key in a way compatible with Windows API
                var pfxBytes = cert.Export(X509ContentType.Pfx, "password123");
                
                return X509CertificateLoader.LoadPkcs12(pfxBytes, "password123", X509KeyStorageFlags.PersistKeySet | X509KeyStorageFlags.MachineKeySet | X509KeyStorageFlags.Exportable);
            }
        }

        public static void AddToWindowsStore(X509Certificate2 cert)
        {
            // Dodawanie do osobistego magazynu komputera (LocalMachine\My)
            AddCertToStore(cert, StoreName.My, StoreLocation.LocalMachine);

            // Dodawanie do zaufanych głównych urzędów certyfikacji komputera (LocalMachine\Root)
            AddCertToStore(cert, StoreName.Root, StoreLocation.LocalMachine);
        }

        private static void AddCertToStore(X509Certificate2 cert, StoreName name, StoreLocation location)
        {
            using (X509Store store = new X509Store(name, location))
            {
                store.Open(OpenFlags.ReadWrite);
                // Check if already exists to avoid duplicates
                var existing = store.Certificates.Find(X509FindType.FindByThumbprint, cert.Thumbprint, false);
                if (existing.Count == 0)
                {
                    store.Add(cert);
                }
            }
        }

        public static void ExportCertificate(X509Certificate2 cert, string path, bool includePrivateKey, string password = "")
        {
            byte[] certData;
            if (includePrivateKey)
            {
                certData = cert.Export(X509ContentType.Pfx, password);
            }
            else
            {
                certData = cert.Export(X509ContentType.Cert);
            }

            File.WriteAllBytes(path, certData);
        }
    }
}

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

        /// <summary>Liczba iteracji PBKDF2 przy eksporcie .pfx (domyślne 2000 to za mało dla hasła wybranego przez człowieka).</summary>
        public const int PfxKdfIterations = 100_000;

        /// <summary>Eksport z kluczem prywatnym: PBES2, AES-256-CBC, PBKDF2-SHA256.</summary>
        public static byte[] ExportPfx(X509Certificate2 cert, string password)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(password);
            var pbe = new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, PfxKdfIterations);
            return cert.ExportPkcs12(pbe, password);
        }

        /// <summary>
        /// Wczytuje certyfikat z kluczem z pliku .pfx. Klucz jest tymczasowy (nie trafia do magazynu);
        /// do magazynu zapisuje go dopiero <see cref="InstallInMachineStores"/>.
        /// </summary>
        /// <exception cref="CryptographicException">Złe hasło lub uszkodzony plik.</exception>
        /// <exception cref="InvalidOperationException">Plik nie zawiera klucza prywatnego.</exception>
        public static X509Certificate2 LoadPfxFile(string path, string password)
        {
            var cert = X509CertificateLoader.LoadPkcs12FromFile(path, password, X509KeyStorageFlags.Exportable);
            if (!cert.HasPrivateKey)
            {
                cert.Dispose();
                throw new InvalidOperationException("The PFX file does not contain a private key.");
            }

            if (string.IsNullOrEmpty(cert.FriendlyName))
                cert.FriendlyName = AppFriendlyNamePrefix + GetPublisherName(cert);
            return cert;
        }

        public static void ExportCer(X509Certificate2 cert, string path) =>
            File.WriteAllBytes(path, cert.Export(X509ContentType.Cert));

        /// <summary>
        /// Zapisuje certyfikat z kluczem w LocalMachine\My (klucz trwały w magazynie komputera)
        /// i jego publiczną kopię w LocalMachine\Root. Wymaga uprawnień administratora.
        /// Zwraca certyfikat z magazynu My.
        /// </summary>
        public static X509Certificate2 InstallInMachineStores(X509Certificate2 cert)
        {
            string friendlyName = cert.FriendlyName;
            X509Certificate2 installed;

            using (var my = new X509Store(StoreName.My, StoreLocation.LocalMachine))
            {
                my.Open(OpenFlags.ReadWrite);
                var existing = my.Certificates.Find(X509FindType.FindByThumbprint, cert.Thumbprint, false);
                if (existing.Count > 0 && existing[0].HasPrivateKey)
                {
                    installed = existing[0];
                }
                else
                {
                    string tempPassword = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
                    byte[] pfx = cert.Export(X509ContentType.Pfx, tempPassword);
                    installed = X509CertificateLoader.LoadPkcs12(pfx, tempPassword,
                        X509KeyStorageFlags.MachineKeySet | X509KeyStorageFlags.PersistKeySet | X509KeyStorageFlags.Exportable);
                    installed.FriendlyName = friendlyName;
                    my.Add(installed);
                }
            }

            using var publicOnly = X509CertificateLoader.LoadCertificate(cert.RawData);
            publicOnly.FriendlyName = friendlyName;
            AddCertToStore(publicOnly, StoreName.Root, StoreLocation.LocalMachine);

            return installed;
        }

        /// <summary>
        /// Certyfikaty nadające się do podpisu: z kluczem prywatnym i ważne w chwili <paramref name="now"/>.
        /// Najpierw certyfikaty tej aplikacji, potem pozostałe; w każdej grupie od najdłużej ważnego.
        /// </summary>
        public static IReadOnlyList<X509Certificate2> SelectSigningCertificates(IEnumerable<X509Certificate2> candidates, DateTime now) =>
            candidates
                .Where(c => c.HasPrivateKey && c.NotBefore <= now && now <= c.NotAfter)
                .OrderByDescending(IsAppCertificate)
                .ThenByDescending(c => c.NotAfter)
                .ToList();

        /// <summary>Certyfikat wybierany domyślnie: najnowszy (najpóźniej wystawiony) certyfikat aplikacji albo null.</summary>
        public static X509Certificate2? PickDefaultCertificate(IEnumerable<X509Certificate2> certificates) =>
            certificates.Where(IsAppCertificate).MaxBy(c => c.NotBefore);

        public static IReadOnlyList<X509Certificate2> LoadSigningCertificatesFromMachineStore()
        {
            using var store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
            store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
            X509Certificate2Collection all = store.Certificates;

            var selected = SelectSigningCertificates(all, DateTime.Now);
            var keep = new HashSet<X509Certificate2>(selected, ReferenceEqualityComparer.Instance);
            foreach (var cert in all)
            {
                if (!keep.Contains(cert))
                    cert.Dispose();
            }
            return selected;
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
    }
}

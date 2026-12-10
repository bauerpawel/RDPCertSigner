using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace RDPCertSigner.Services
{
    /// <summary>Paczka dla klienta: podpisane pliki .rdp, certyfikat .cer i instrukcja instalacji w jednym .zip.</summary>
    public static class ClientPackageBuilder
    {
        private const string FallbackFileName = "certificate";

        public static string SanitizeFileName(string name)
        {
            var invalid = Path.GetInvalidFileNameChars();
            var builder = new StringBuilder(name.Length);
            foreach (char c in name)
                builder.Append(Array.IndexOf(invalid, c) >= 0 ? '_' : c);

            string result = builder.ToString().Trim(' ', '.');
            return result.Length == 0 ? FallbackFileName : result;
        }

        /// <summary>Wstawia do szablonu: {0} wydawcę, {1} odcisk SHA-1, {2} datę ważności (RRRR-MM-DD).</summary>
        public static string FormatInstructions(string template, X509Certificate2 cert) =>
            string.Format(CultureInfo.InvariantCulture, template,
                CertificateManager.GetPublisherName(cert),
                cert.Thumbprint,
                cert.NotAfter.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture));

        public static void Create(string zipPath, IReadOnlyList<string> rdpFiles, X509Certificate2 cert,
            string instructionsFileName, string instructionsText)
        {
            if (File.Exists(zipPath))
                File.Delete(zipPath);

            using var archive = ZipFile.Open(zipPath, ZipArchiveMode.Create);

            var usedNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (string rdpFile in rdpFiles)
                archive.CreateEntryFromFile(rdpFile, UniqueEntryName(Path.GetFileName(rdpFile), usedNames));

            string cerName = SanitizeFileName(CertificateManager.GetPublisherName(cert)) + ".cer";
            WriteEntry(archive, cerName, cert.RawData);

            var utf8WithBom = new UTF8Encoding(encoderShouldEmitUTF8Identifier: true);
            byte[] text = utf8WithBom.GetPreamble()
                .Concat(utf8WithBom.GetBytes(instructionsText.ReplaceLineEndings("\r\n")))
                .ToArray();
            WriteEntry(archive, instructionsFileName, text);
        }

        private static string UniqueEntryName(string fileName, HashSet<string> usedNames)
        {
            string candidate = fileName;
            string stem = Path.GetFileNameWithoutExtension(fileName);
            string extension = Path.GetExtension(fileName);
            for (int i = 2; !usedNames.Add(candidate); i++)
                candidate = $"{stem}_{i}{extension}";
            return candidate;
        }

        private static void WriteEntry(ZipArchive archive, string name, byte[] content)
        {
            using var stream = archive.CreateEntry(name).Open();
            stream.Write(content);
        }
    }
}

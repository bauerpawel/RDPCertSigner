using System.Diagnostics;
using System.IO;

namespace RDPCertSigner.Services
{
    public enum RdpSignStatus
    {
        Success,
        FileNotFound,
        MissingThumbprint,
        ToolFailed,
        ToolNotStarted
    }

    /// <param name="ExitCode">Kod wyjścia rdpsign; null, gdy narzędzie nie zostało uruchomione.</param>
    /// <param name="Output">Wyjście rdpsign (stdout + stderr) albo treść wyjątku przy <see cref="RdpSignStatus.ToolNotStarted"/>.</param>
    public sealed record RdpSignResult(string FilePath, RdpSignStatus Status, int? ExitCode, string Output);

    public static class RdpSigner
    {
        /// <param name="thumbprint">
        /// Odcisk SHA-1 certyfikatu (<c>X509Certificate2.Thumbprint</c>). Mimo przełącznika <c>/sha256</c>
        /// rdpsign szuka certyfikatu po odcisku SHA-1; skrót SHA-256 kończy się błędem 0x80092004.
        /// </param>
        public static RdpSignResult SignFile(string rdpFilePath, string thumbprint)
        {
            if (string.IsNullOrWhiteSpace(thumbprint))
                return new RdpSignResult(rdpFilePath, RdpSignStatus.MissingThumbprint, null, "");

            if (string.IsNullOrWhiteSpace(rdpFilePath) || !File.Exists(rdpFilePath))
                return new RdpSignResult(rdpFilePath, RdpSignStatus.FileNotFound, null, "");

            try
            {
                var processInfo = new ProcessStartInfo
                {
                    // Pełna ścieżka: aplikacja działa jako administrator, a sama nazwa pozwoliłaby uruchomić
                    // rdpsign.exe podłożony w folderze aplikacji lub bieżącym katalogu.
                    FileName = Path.Combine(Environment.SystemDirectory, "rdpsign.exe"),
                    Arguments = $"/sha256 {thumbprint} \"{rdpFilePath}\"",
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    UseShellExecute = false,
                    CreateNoWindow = true
                };

                using var process = Process.Start(processInfo);
                if (process == null)
                    return new RdpSignResult(rdpFilePath, RdpSignStatus.ToolNotStarted, null, "");

                var stderr = process.StandardError.ReadToEndAsync();
                string output = process.StandardOutput.ReadToEnd();
                process.WaitForExit();
                output = (output + stderr.Result).Trim();

                var status = process.ExitCode == 0 ? RdpSignStatus.Success : RdpSignStatus.ToolFailed;
                return new RdpSignResult(rdpFilePath, status, process.ExitCode, output);
            }
            catch (Exception ex)
            {
                return new RdpSignResult(rdpFilePath, RdpSignStatus.ToolNotStarted, null, ex.Message);
            }
        }

        /// <summary>Podpisuje pliki po kolei; błąd jednego pliku nie przerywa pozostałych.</summary>
        public static IReadOnlyList<RdpSignResult> SignFiles(IReadOnlyList<string> rdpFilePaths, string thumbprint,
            IProgress<RdpSignResult>? progress = null)
        {
            var results = new List<RdpSignResult>(rdpFilePaths.Count);
            foreach (string path in rdpFilePaths)
            {
                var result = SignFile(path, thumbprint);
                results.Add(result);
                progress?.Report(result);
            }
            return results;
        }
    }
}

using System;
using System.Diagnostics;
using System.IO;

namespace RDPCertSigner.Services
{
    public class RdpSigner
    {
        public static (bool Success, string Output) SignRdpFile(string rdpFilePath, string thumbprint)
        {
            if (string.IsNullOrWhiteSpace(rdpFilePath) || !File.Exists(rdpFilePath))
            {
                return (false, "Nie znaleziono pliku RDP.");
            }

            if (string.IsNullOrWhiteSpace(thumbprint))
            {
                return (false, "Brak odcisku palca certyfikatu (thumbprint). Wygeneruj lub wybierz certyfikat.");
            }

            try
            {
                var processInfo = new ProcessStartInfo
                {
                    FileName = "rdpsign.exe",
                    Arguments = $"/sha256 {thumbprint} \"{rdpFilePath}\"",
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    UseShellExecute = false,
                    CreateNoWindow = true
                };

                using var process = Process.Start(processInfo);
                if (process == null)
                    return (false, "Nie można uruchomić rdpsign.exe.");

                string output = process.StandardOutput.ReadToEnd();
                string error = process.StandardError.ReadToEnd();
                process.WaitForExit();

                if (process.ExitCode == 0)
                {
                    return (true, $"Sukces!\n\n{output}");
                }
                else
                {
                    return (false, $"Błąd podpisywania (Kod {process.ExitCode}):\n\n{output}\n{error}");
                }
            }
            catch (Exception ex)
            {
                return (false, $"Wyjątek podczas uruchamiania rdpsign: {ex.Message}");
            }
        }
    }
}

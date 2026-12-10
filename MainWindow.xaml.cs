using Microsoft.Win32;
using RDPCertSigner.Services;
using System.Collections.ObjectModel;
using System.Globalization;
using System.IO;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;

namespace RDPCertSigner
{
    public partial class MainWindow : Window
    {
        /// <summary>
        /// Pozycja listy. Klasa, nie record: przy równości wartości ComboBox po podmianie ItemsSource
        /// zatrzymałby stary (zwolniony) obiekt jako SelectedItem.
        /// </summary>
        private sealed class CertificateListItem(X509Certificate2 certificate, string display)
        {
            public X509Certificate2 Certificate { get; } = certificate;
            public string Display { get; } = display;
        }

        private IReadOnlyList<X509Certificate2> _certificates = Array.Empty<X509Certificate2>();
        private readonly ObservableCollection<string> _rdpFiles = new();

        public X509Certificate2? SelectedCertificate => (CmbCertificates.SelectedItem as CertificateListItem)?.Certificate;

        public MainWindow()
        {
            InitializeComponent();
            LstRdpFiles.ItemsSource = _rdpFiles;
            TxtValidityYears.Text = CertificateManager.DefaultValidityYears.ToString(CultureInfo.InvariantCulture);
            LogMessage(GetString("Log_AppStarted"));
            RefreshCertificates();
        }

        private string GetString(string key)
        {
            return Application.Current.FindResource(key)?.ToString() ?? key;
        }

        private void LogMessage(string message)
        {
            TxtLog.AppendText($"[{DateTime.Now:HH:mm:ss}] {message}\n");
            TxtLog.ScrollToEnd();
        }

        private void ShowError(string message)
        {
            LogMessage(message);
            MessageBox.Show(this, message, GetString("Msg_TitleError"), MessageBoxButton.OK, MessageBoxImage.Error);
        }

        private void ShowWarning(string message)
        {
            MessageBox.Show(this, message, GetString("Msg_TitleError"), MessageBoxButton.OK, MessageBoxImage.Warning);
        }

        private void BtnLangPL_Click(object sender, RoutedEventArgs e) => SwitchLanguage("pl");

        private void BtnLangEN_Click(object sender, RoutedEventArgs e) => SwitchLanguage("en");

        private void SwitchLanguage(string langCode)
        {
            ((App)Application.Current).ChangeLanguage(langCode);
            RefreshCertificates(SelectedCertificate?.Thumbprint);
            LogMessage(GetString("Msg_InfoProvideLang"));
        }

        // ---------- Krok 1: certyfikat wydawcy ----------

        /// <summary>
        /// Wczytuje certyfikaty z LocalMachine\My i wybiera wskazany (albo, bez wskazania, najnowszy certyfikat aplikacji).
        /// </summary>
        private void RefreshCertificates(string? selectThumbprint = null)
        {
            IReadOnlyList<X509Certificate2> loaded;
            try
            {
                loaded = CertificateManager.LoadSigningCertificatesFromMachineStore();
            }
            catch (CryptographicException ex)
            {
                LogMessage($"{GetString("Log_ErrorLoadCertificates")} {ex.Message}");
                loaded = Array.Empty<X509Certificate2>();
            }

            ShowCertificates(loaded, selectThumbprint);
        }

        /// <summary>
        /// Pokazuje certyfikaty na liście (przejmuje je na własność, poprzednie zwalnia) i wybiera wskazany.
        /// </summary>
        internal void ShowCertificates(IReadOnlyList<X509Certificate2> certificates, string? selectThumbprint)
        {
            var previous = _certificates;
            _certificates = certificates;

            var toSelect = selectThumbprint != null
                ? certificates.FirstOrDefault(c => string.Equals(c.Thumbprint, selectThumbprint, StringComparison.OrdinalIgnoreCase))
                : CertificateManager.PickDefaultCertificate(certificates);

            var items = certificates.Select(c => new CertificateListItem(c, FormatListItem(c))).ToList();
            CmbCertificates.ItemsSource = items;
            CmbCertificates.SelectedItem = items.FirstOrDefault(i => ReferenceEquals(i.Certificate, toSelect));

            foreach (var cert in previous)
                cert.Dispose();

            UpdateCertificateState();
        }

        private string FormatListItem(X509Certificate2 cert) =>
            string.Format(GetString("CertListItemFormat"),
                CertificateManager.GetPublisherName(cert),
                cert.NotAfter.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture),
                cert.Thumbprint[..8]);

        private void UpdateCertificateState()
        {
            var cert = SelectedCertificate;
            TxtCertInfo.Text = cert == null
                ? GetString("NoCertificateSelected")
                : string.Format(GetString("CertInfoFormat"),
                    CertificateManager.GetPublisherName(cert),
                    cert.NotAfter.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture),
                    cert.Thumbprint);

            bool hasCertificate = cert != null;
            BorderShare.IsEnabled = hasCertificate;
            BorderShare.Opacity = hasCertificate ? 1.0 : 0.5;
            BorderSign.IsEnabled = hasCertificate;
            BorderSign.Opacity = hasCertificate ? 1.0 : 0.5;
            UpdateSignButtonStatus();
        }

        private void CmbCertificates_SelectionChanged(object sender, SelectionChangedEventArgs e) => UpdateCertificateState();

        private void BtnRefresh_Click(object sender, RoutedEventArgs e) => RefreshCertificates(SelectedCertificate?.Thumbprint);

        private void BtnGenerate_Click(object sender, RoutedEventArgs e)
        {
            string publisherName = TxtPublisherName.Text.Trim();
            if (publisherName.Length == 0)
            {
                ShowWarning(GetString("Msg_ErrorProvidePublisher"));
                return;
            }

            if (!int.TryParse(TxtValidityYears.Text.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out int years)
                || years < CertificateManager.MinValidityYears || years > CertificateManager.MaxValidityYears)
            {
                ShowWarning(GetString("Msg_ErrorValidityYears"));
                return;
            }

            var existing = CertificateManager.PickDefaultCertificate(_certificates);
            if (existing != null)
            {
                string question = string.Format(GetString("Msg_ConfirmNewCertFormat"), CertificateManager.GetPublisherName(existing));
                if (MessageBox.Show(this, question, GetString("Msg_TitleConfirm"), MessageBoxButton.YesNo, MessageBoxImage.Warning) != MessageBoxResult.Yes)
                    return;
            }

            LogMessage($"{GetString("Log_GenerateStart")} {publisherName}...");
            try
            {
                using var created = CertificateManager.CreatePublisherCertificate(publisherName, years);
                OnCertificateInstalled(CertificateManager.InstallInMachineStores(created));
            }
            catch (Exception ex) when (ex is CryptographicException or UnauthorizedAccessException)
            {
                ReportStoreError(ex);
            }
        }

        private void BtnImportPfx_Click(object sender, RoutedEventArgs e)
        {
            var openDialog = new OpenFileDialog
            {
                Filter = GetString("Filter_Pfx"),
                Title = GetString("FileDialog_TitlePfxOpen")
            };
            if (openDialog.ShowDialog(this) != true)
                return;

            var passwordDialog = new PasswordDialog(requireConfirmation: false) { Owner = this };
            if (passwordDialog.ShowDialog() != true)
                return;

            LogMessage($"{GetString("Log_ImportStart")} {openDialog.FileName}");

            // Najpierw wczytanie (sprawdza hasło i klucz), dopiero potem zapis do magazynu.
            X509Certificate2 loaded;
            try
            {
                loaded = CertificateManager.LoadPfxFile(openDialog.FileName, passwordDialog.Password);
            }
            catch (Exception ex) when (DescribePfxLoadError(ex, GetString) is { } message)
            {
                ShowError(message);
                return;
            }

            try
            {
                using (loaded)
                    OnCertificateInstalled(CertificateManager.InstallInMachineStores(loaded));
            }
            catch (Exception ex) when (ex is CryptographicException or UnauthorizedAccessException)
            {
                ReportStoreError(ex);
            }
        }

        /// <summary>
        /// Komunikat dla błędu wczytania pliku .pfx albo null, gdy wyjątek nie jest oczekiwanym błędem użytkownika.
        /// </summary>
        internal static string? DescribePfxLoadError(Exception ex, Func<string, string> getString) => ex switch
        {
            CryptographicException => getString("Msg_ErrorPfxPassword"),
            InvalidOperationException => getString("Msg_ErrorPfxNoKey"),
            IOException or UnauthorizedAccessException => ex.Message,
            _ => null
        };

        private void OnCertificateInstalled(X509Certificate2 installed)
        {
            string thumbprint = installed.Thumbprint;
            installed.Dispose(); // lista wczytuje certyfikat ponownie z magazynu
            LogMessage(string.Format(GetString("Log_CertInstalledFormat"), thumbprint));
            RefreshCertificates(thumbprint);
        }

        private void ReportStoreError(Exception ex)
        {
            LogMessage($"{GetString("Log_ErrorAddStore")} {ex.Message}");
            LogMessage(GetString("Log_AdminRequired"));
            MessageBox.Show(this, $"{GetString("Msg_ErrorAddStore")}\n\n{ex.Message}", GetString("Msg_TitleError"), MessageBoxButton.OK, MessageBoxImage.Error);
        }

        // ---------- Krok 2: udostępnianie certyfikatu ----------

        private string DefaultCertificateFileName(X509Certificate2 cert, string extension) =>
            ClientPackageBuilder.SanitizeFileName(CertificateManager.GetPublisherName(cert)) + extension;

        private void BtnExportCer_Click(object sender, RoutedEventArgs e)
        {
            var cert = SelectedCertificate;
            if (cert == null)
                return;

            var saveDialog = new SaveFileDialog
            {
                Filter = GetString("Filter_Cer"),
                Title = GetString("FileDialog_TitleCer"),
                FileName = DefaultCertificateFileName(cert, ".cer")
            };
            if (saveDialog.ShowDialog(this) != true)
                return;

            try
            {
                CertificateManager.ExportCer(cert, saveDialog.FileName);
                LogMessage($"{GetString("Log_ExportSuccess")} {saveDialog.FileName}");
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                ShowError($"{GetString("Log_ExportError")} {ex.Message}");
            }
        }

        private void BtnExportPfx_Click(object sender, RoutedEventArgs e)
        {
            var cert = SelectedCertificate;
            if (cert == null)
                return;

            var saveDialog = new SaveFileDialog
            {
                Filter = GetString("Filter_Pfx"),
                Title = GetString("FileDialog_TitlePfxSave"),
                FileName = DefaultCertificateFileName(cert, ".pfx")
            };
            if (saveDialog.ShowDialog(this) != true)
                return;

            var passwordDialog = new PasswordDialog(requireConfirmation: true) { Owner = this };
            if (passwordDialog.ShowDialog() != true)
                return;

            try
            {
                File.WriteAllBytes(saveDialog.FileName, CertificateManager.ExportPfx(cert, passwordDialog.Password));
                LogMessage($"{GetString("Log_PfxExportSuccess")} {saveDialog.FileName}");
            }
            catch (CryptographicException)
            {
                ShowError(GetString("Msg_ErrorKeyNotExportable"));
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                ShowError($"{GetString("Log_ExportError")} {ex.Message}");
            }
        }

        // ---------- Krok 3: podpisywanie plików RDP ----------

        private void BtnSelectRdp_Click(object sender, RoutedEventArgs e)
        {
            var openDialog = new OpenFileDialog
            {
                Filter = GetString("Filter_Rdp"),
                Title = GetString("FileDialog_TitleRdp"),
                Multiselect = true
            };
            if (openDialog.ShowDialog(this) != true)
                return;

            foreach (string file in openDialog.FileNames)
            {
                if (_rdpFiles.Contains(file, StringComparer.OrdinalIgnoreCase))
                    continue;
                _rdpFiles.Add(file);
                LogMessage($"{GetString("Log_SelectRdp")} {file}");
            }
            UpdateSignButtonStatus();
        }

        private void BtnClearRdp_Click(object sender, RoutedEventArgs e)
        {
            _rdpFiles.Clear();
            UpdateSignButtonStatus();
        }

        private void UpdateSignButtonStatus()
        {
            bool canSign = SelectedCertificate != null && _rdpFiles.Count > 0;
            BtnSign.IsEnabled = canSign;
            BtnSignAndPackage.IsEnabled = canSign;
        }

        /// <summary>
        /// Kopia publiczna wybranego certyfikatu: odświeżenie listy w trakcie podpisywania zwalnia obiekty z listy.
        /// rdpsign potrzebuje tylko odcisku, a paczka — danych publicznych.
        /// </summary>
        private X509Certificate2? CopyOfSelectedCertificate() =>
            SelectedCertificate is { } selected ? X509CertificateLoader.LoadCertificate(selected.RawData) : null;

        private async Task<IReadOnlyList<RdpSignResult>> SignSelectedFilesAsync(X509Certificate2 cert)
        {
            var files = _rdpFiles.ToList();
            string thumbprint = cert.Thumbprint;
            LogMessage(string.Format(GetString("Log_SignStartFormat"), files.Count, CertificateManager.GetPublisherName(cert)));

            var progress = new Progress<RdpSignResult>(LogSignResult);
            PanelSteps.IsEnabled = false;
            Cursor = Cursors.Wait;
            try
            {
                return await Task.Run(() => RdpSigner.SignFiles(files, thumbprint, progress));
            }
            finally
            {
                PanelSteps.IsEnabled = true;
                Cursor = null;
            }
        }

        private void LogSignResult(RdpSignResult result)
        {
            if (result.Status == RdpSignStatus.Success)
            {
                LogMessage(string.Format(GetString("Log_SignFileOkFormat"), result.FilePath));
                return;
            }

            string reason = result.Status switch
            {
                RdpSignStatus.FileNotFound => GetString("Sign_Err_FileNotFound"),
                RdpSignStatus.MissingThumbprint => GetString("Sign_Err_MissingThumbprint"),
                RdpSignStatus.ToolFailed => string.Format(GetString("Sign_Err_ToolFailedFormat"), result.ExitCode),
                _ => GetString("Sign_Err_ToolNotStarted")
            };
            if (!string.IsNullOrWhiteSpace(result.Output))
                reason += $" ({result.Output.ReplaceLineEndings(" ")})";
            LogMessage(string.Format(GetString("Log_SignFileErrorFormat"), result.FilePath, reason));
        }

        private string SignSummary(IReadOnlyList<RdpSignResult> results, out bool allSucceeded)
        {
            int succeeded = results.Count(r => r.Status == RdpSignStatus.Success);
            allSucceeded = succeeded == results.Count;
            return string.Format(GetString("Msg_SignSummaryFormat"), succeeded, results.Count);
        }

        private async void BtnSign_Click(object sender, RoutedEventArgs e)
        {
            using var cert = CopyOfSelectedCertificate();
            if (cert == null || _rdpFiles.Count == 0)
                return;

            var results = await SignSelectedFilesAsync(cert);
            string summary = SignSummary(results, out bool allSucceeded);
            LogMessage(summary);
            MessageBox.Show(this, summary, GetString(allSucceeded ? "Msg_TitleSuccess" : "Msg_TitleError"),
                MessageBoxButton.OK, allSucceeded ? MessageBoxImage.Information : MessageBoxImage.Error);
        }

        private async void BtnSignAndPackage_Click(object sender, RoutedEventArgs e)
        {
            using var cert = CopyOfSelectedCertificate();
            if (cert == null || _rdpFiles.Count == 0)
                return;

            var results = await SignSelectedFilesAsync(cert);
            string summary = SignSummary(results, out bool allSucceeded);
            LogMessage(summary);
            if (!allSucceeded)
            {
                LogMessage(GetString("Msg_PackageNotCreated"));
                MessageBox.Show(this, $"{summary}\n\n{GetString("Msg_PackageNotCreated")}", GetString("Msg_TitleError"),
                    MessageBoxButton.OK, MessageBoxImage.Error);
                return;
            }

            var files = results.Select(r => r.FilePath).ToList();
            var saveDialog = new SaveFileDialog
            {
                Filter = GetString("Filter_Zip"),
                Title = GetString("FileDialog_TitleZip"),
                FileName = Path.GetFileNameWithoutExtension(files[0]) + ".zip",
                InitialDirectory = Path.GetDirectoryName(files[0])
            };
            if (saveDialog.ShowDialog(this) != true)
                return;

            try
            {
                ClientPackageBuilder.Create(saveDialog.FileName, files, cert,
                    GetString("InstructionsFileName"),
                    ClientPackageBuilder.FormatInstructions(GetString("InstructionsTemplate"), cert));
                string saved = $"{GetString("Log_PackageSaved")} {saveDialog.FileName}";
                LogMessage(saved);
                MessageBox.Show(this, $"{summary}\n\n{saved}", GetString("Msg_TitleSuccess"), MessageBoxButton.OK, MessageBoxImage.Information);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                ShowError($"{GetString("Log_PackageError")} {ex.Message}");
            }
        }
    }
}

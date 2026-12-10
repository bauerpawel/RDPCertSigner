using Microsoft.Win32;
using RDPCertSigner.Services;
using System.Globalization;
using System.IO;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Windows;
using System.Windows.Controls;

namespace RDPCertSigner
{
    public partial class MainWindow : Window
    {
        private sealed record CertificateListItem(X509Certificate2 Certificate, string Display);

        private IReadOnlyList<X509Certificate2> _certificates = Array.Empty<X509Certificate2>();
        private string? _rdpFilePath;

        public X509Certificate2? SelectedCertificate => (CmbCertificates.SelectedItem as CertificateListItem)?.Certificate;

        public MainWindow()
        {
            InitializeComponent();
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

            var previous = _certificates;
            _certificates = loaded;

            var items = loaded.Select(c => new CertificateListItem(c, FormatListItem(c))).ToList();
            CmbCertificates.ItemsSource = items;
            CmbCertificates.SelectedItem = selectThumbprint != null
                ? items.FirstOrDefault(i => string.Equals(i.Certificate.Thumbprint, selectThumbprint, StringComparison.OrdinalIgnoreCase))
                : items.FirstOrDefault(i => CertificateManager.IsAppCertificate(i.Certificate));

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

            var existing = _certificates.FirstOrDefault(CertificateManager.IsAppCertificate);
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
            catch (CryptographicException)
            {
                ShowError(GetString("Msg_ErrorPfxPassword"));
                return;
            }
            catch (InvalidOperationException)
            {
                ShowError(GetString("Msg_ErrorPfxNoKey"));
                return;
            }
            catch (IOException ex)
            {
                ShowError(ex.Message);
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

        // ---------- Krok 3: podpisywanie (jednoplikowe do czasu Task 6) ----------

        private void BtnSelectRdp_Click(object sender, RoutedEventArgs e)
        {
            OpenFileDialog openFileDialog = new OpenFileDialog
            {
                Filter = GetString("Filter_Rdp"),
                Title = GetString("FileDialog_TitleRdp")
            };

            if (openFileDialog.ShowDialog() == true)
            {
                _rdpFilePath = openFileDialog.FileName;
                TxtRdpPath.Text = _rdpFilePath;
                LogMessage($"{GetString("Log_SelectRdp")} {_rdpFilePath}");
                UpdateSignButtonStatus();
            }
        }

        private void UpdateSignButtonStatus()
        {
            BtnSign.IsEnabled = SelectedCertificate != null && !string.IsNullOrEmpty(_rdpFilePath);
        }

        private void BtnSign_Click(object sender, RoutedEventArgs e)
        {
            var cert = SelectedCertificate;
            if (string.IsNullOrEmpty(_rdpFilePath) || cert == null)
                return;

            LogMessage($"{GetString("Log_SignStart")} {cert.Thumbprint}...");

            var result = RdpSigner.SignFile(_rdpFilePath, cert.Thumbprint);

            LogMessage($"{result.Status}: {result.Output}");

            if (result.Status == RdpSignStatus.Success)
            {
                MessageBox.Show(GetString("Msg_SignSuccess"), GetString("Msg_TitleSuccess"), MessageBoxButton.OK, MessageBoxImage.Information);
            }
            else
            {
                MessageBox.Show(GetString("Msg_SignError"), GetString("Msg_TitleError"), MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }
    }
}

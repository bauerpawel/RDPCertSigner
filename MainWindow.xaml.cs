using Microsoft.Win32;
using RDPCertSigner.Services;
using System;
using System.Security.Cryptography.X509Certificates;
using System.Windows;

namespace RDPCertSigner
{
    public partial class MainWindow : Window
    {
        private X509Certificate2? _currentCertificate;
        private string? _currentThumbprint;
        private string? _rdpFilePath;

        public MainWindow()
        {
            InitializeComponent();
            TxtSubjectName.Text = Environment.MachineName;
            LogMessage(GetString("Log_AppStarted"));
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

        private void BtnLangPL_Click(object sender, RoutedEventArgs e)
        {
            ((App)Application.Current).ChangeLanguage("pl");
            LogMessage(GetString("Msg_InfoProvideLang"));
        }

        private void BtnLangEN_Click(object sender, RoutedEventArgs e)
        {
            ((App)Application.Current).ChangeLanguage("en");
            LogMessage(GetString("Msg_InfoProvideLang"));
        }

        private void BtnGenerate_Click(object sender, RoutedEventArgs e)
        {
            string hostName = TxtSubjectName.Text.Trim();
            if (string.IsNullOrEmpty(hostName))
            {
                MessageBox.Show(GetString("Msg_ErrorProvideHost"), GetString("Msg_TitleError"), MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }

            try
            {
                LogMessage($"{GetString("Log_GenerateStart")} {hostName}...");
                _currentCertificate = CertificateManager.GenerateSelfSignedCertificate(hostName);
                _currentThumbprint = _currentCertificate.Thumbprint;
                
                TxtThumbprint.Text = $"{GetString("Formatted_ThumbprintPrefix")} {_currentThumbprint}";
                LogMessage($"{GetString("Formatted_GeneratedSuccess")} {_currentThumbprint}");
                
                BorderStore.IsEnabled = true;
                BorderStore.Opacity = 1.0;
                
                UpdateSignButtonStatus();
            }
            catch (Exception ex)
            {
                LogMessage($"{GetString("Msg_ErrorGenerate")} {ex.Message}");
                MessageBox.Show(ex.Message, GetString("Msg_TitleError"), MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }

        private void BtnAddStore_Click(object sender, RoutedEventArgs e)
        {
            if (_currentCertificate == null) return;

            try
            {
                LogMessage(GetString("Log_AddStoreStart"));
                CertificateManager.AddToWindowsStore(_currentCertificate);
                LogMessage(GetString("Log_AddStoreSuccess"));
                MessageBox.Show(GetString("Msg_AddStoreSuccess"), GetString("Msg_TitleSuccess"), MessageBoxButton.OK, MessageBoxImage.Information);
            }
            catch (Exception ex)
            {
                LogMessage($"{GetString("Log_ErrorAddStore")} {ex.Message}");
                LogMessage(GetString("Log_AdminRequired"));
                MessageBox.Show($"{GetString("Msg_ErrorAddStore")}\n\n{ex.Message}", GetString("Msg_TitleError"), MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }

        private void BtnExportCer_Click(object sender, RoutedEventArgs e)
        {
            if (_currentCertificate == null) return;

            SaveFileDialog saveFileDialog = new SaveFileDialog
            {
                Filter = GetString("Filter_Cer"),
                Title = GetString("FileDialog_TitleCer"),
                FileName = $"{TxtSubjectName.Text.Replace(" ", "_")}_Public.cer"
            };

            if (saveFileDialog.ShowDialog() == true)
            {
                try
                {
                    CertificateManager.ExportCertificate(_currentCertificate, saveFileDialog.FileName, false);
                    LogMessage($"{GetString("Log_ExportSuccess")} {saveFileDialog.FileName}");
                }
                catch (Exception ex)
                {
                    LogMessage($"{GetString("Log_ExportError")} {ex.Message}");
                }
            }
        }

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
            BtnSign.IsEnabled = !string.IsNullOrEmpty(_currentThumbprint) && !string.IsNullOrEmpty(_rdpFilePath);
        }

        private void BtnSign_Click(object sender, RoutedEventArgs e)
        {
            if (string.IsNullOrEmpty(_rdpFilePath) || string.IsNullOrEmpty(_currentThumbprint))
            {
                return;
            }

            LogMessage($"{GetString("Log_SignStart")} {_currentThumbprint}...");
            
            var result = RdpSigner.SignFile(_rdpFilePath, _currentThumbprint);
            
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
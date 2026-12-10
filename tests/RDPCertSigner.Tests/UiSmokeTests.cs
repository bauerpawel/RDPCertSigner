using System.Runtime.ExceptionServices;
using System.Windows;
using System.Windows.Controls;

namespace RDPCertSigner.Tests;

/// <summary>
/// Ładuje okna aplikacji (BAML, StaticResource, zdarzenia) w wątku STA. Wychwytuje błędy XAML,
/// których kompilator nie zgłasza. MainWindow czyta LocalMachine\My tylko do odczytu.
/// </summary>
public class UiSmokeTests
{
    private static void RunOnSta(Action action)
    {
        ExceptionDispatchInfo? failure = null;
        var thread = new Thread(() =>
        {
            try { action(); }
            catch (Exception ex) { failure = ExceptionDispatchInfo.Capture(ex); }
        });
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        thread.Join();
        failure?.Throw();
    }

    [Fact]
    public void WindowsLoadInBothLanguages()
    {
        RunOnSta(() =>
        {
            var app = new App();
            app.InitializeComponent();

            foreach (string lang in new[] { "pl", "en" })
            {
                app.ChangeLanguage(lang);

                var main = new MainWindow();
                var info = (TextBlock)main.FindName("TxtCertInfo");
                Assert.False(string.IsNullOrWhiteSpace(info.Text));
                Assert.Equal(CertificateManagerDefaults.ValidityYearsText, ((TextBox)main.FindName("TxtValidityYears")).Text);
                Assert.Equal("", ((TextBox)main.FindName("TxtPublisherName")).Text);
                Assert.IsType<ListBox>(main.FindName("LstRdpFiles"));
                Assert.False(((Button)main.FindName("BtnSign")).IsEnabled);
                Assert.False(((Button)main.FindName("BtnSignAndPackage")).IsEnabled);
                Assert.IsType<Button>(main.FindName("BtnClearRdp"));
                main.Close();

                new PasswordDialog(requireConfirmation: true).Close();
                new PasswordDialog(requireConfirmation: false).Close();
            }

            app.Shutdown();
        });
    }

    private static class CertificateManagerDefaults
    {
        public static readonly string ValidityYearsText = RDPCertSigner.Services.CertificateManager.DefaultValidityYears.ToString();
    }
}

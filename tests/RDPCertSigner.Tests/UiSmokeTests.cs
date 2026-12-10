using System.Security.Cryptography.X509Certificates;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Threading;
using RDPCertSigner.Services;

namespace RDPCertSigner.Tests;

/// <summary>
/// Jeden wątek STA z jedną instancją App dla wszystkich testów UI (WPF pozwala na jedną aplikację w procesie).
/// </summary>
internal static class UiThread
{
    private static readonly Lazy<Dispatcher> Dispatcher = new(Start);

    private static Dispatcher Start()
    {
        Dispatcher? dispatcher = null;
        using var ready = new ManualResetEventSlim();
        var thread = new Thread(() =>
        {
            var app = new App { ShutdownMode = ShutdownMode.OnExplicitShutdown };
            app.InitializeComponent();
            dispatcher = System.Windows.Threading.Dispatcher.CurrentDispatcher;
            ready.Set();
            System.Windows.Threading.Dispatcher.Run();
        });
        thread.SetApartmentState(ApartmentState.STA);
        thread.IsBackground = true;
        thread.Start();
        ready.Wait();
        return dispatcher!;
    }

    public static void Run(Action action) => Dispatcher.Value.Invoke(action);
}

/// <summary>
/// Ładuje okna aplikacji (BAML, StaticResource, zdarzenia). Wychwytuje błędy XAML, których kompilator nie zgłasza.
/// MainWindow czyta LocalMachine\My tylko do odczytu.
/// </summary>
public class UiSmokeTests
{
    private static X509Certificate2 CopyOf(X509Certificate2 cert)
    {
        var copy = X509CertificateLoader.LoadCertificate(cert.RawData);
        copy.FriendlyName = cert.FriendlyName;
        return copy;
    }

    [Fact]
    public void WindowsLoadInBothLanguages()
    {
        UiThread.Run(() =>
        {
            var app = (App)Application.Current;
            foreach (string lang in new[] { "pl", "en" })
            {
                app.ChangeLanguage(lang);

                var main = new MainWindow();
                var info = (TextBlock)main.FindName("TxtCertInfo");
                Assert.False(string.IsNullOrWhiteSpace(info.Text));
                Assert.Equal(CertificateManager.DefaultValidityYears.ToString(), ((TextBox)main.FindName("TxtValidityYears")).Text);
                Assert.Equal("", ((TextBox)main.FindName("TxtPublisherName")).Text);
                Assert.IsType<ListBox>(main.FindName("LstRdpFiles"));
                Assert.False(((Button)main.FindName("BtnSign")).IsEnabled);
                Assert.False(((Button)main.FindName("BtnSignAndPackage")).IsEnabled);
                Assert.IsType<Button>(main.FindName("BtnClearRdp"));
                main.Close();

                new PasswordDialog(requireConfirmation: true).Close();
                new PasswordDialog(requireConfirmation: false).Close();
            }
            app.ChangeLanguage("pl");
        });
    }

    [Fact]
    public void ShowCertificates_SameCertificatesAgain_SelectsNewUsableInstance()
    {
        UiThread.Run(() =>
        {
            var main = new MainWindow();
            var now = DateTimeOffset.Now;
            var app1 = TestCertificates.Create("Firma XYZ", now.AddDays(-1), now.AddYears(5), "RDPCertSigner: Firma XYZ");
            var other1 = TestCertificates.Create("Inny", now.AddDays(-1), now.AddYears(1));
            main.ShowCertificates(new[] { app1, other1 }, null);
            Assert.Same(app1, main.SelectedCertificate);

            // Odświeżenie: te same certyfikaty jako nowe obiekty (poprzednie zostają zwolnione).
            var app2 = CopyOf(app1);
            var other2 = CopyOf(other1);
            main.ShowCertificates(new[] { app2, other2 }, app2.Thumbprint);

            Assert.Same(app2, main.SelectedCertificate);
            Assert.Contains("Firma XYZ", ((TextBlock)main.FindName("TxtCertInfo")).Text);
            main.Close();
        });
    }

    [Fact]
    public void ShowCertificates_WithoutSelection_SelectsNewestAppCertificate()
    {
        UiThread.Run(() =>
        {
            var main = new MainWindow();
            var now = DateTimeOffset.Now;
            var longLived = TestCertificates.Create("A20", now.AddDays(-10), now.AddYears(20), "RDPCertSigner: A20");
            var newest = TestCertificates.Create("A5", now.AddDays(-1), now.AddYears(5), "RDPCertSigner: A5");

            main.ShowCertificates(new[] { longLived, newest }, null);

            Assert.Same(newest, main.SelectedCertificate);
            main.Close();
        });
    }
}

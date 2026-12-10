using System.Windows;

namespace RDPCertSigner
{
    /// <summary>Okno hasła do pliku .pfx: jedno pole (import) albo hasło z potwierdzeniem (eksport).</summary>
    public partial class PasswordDialog : Window
    {
        private readonly bool _requireConfirmation;

        /// <summary>Hasło; ważne tylko, gdy <see cref="Window.ShowDialog"/> zwróciło true.</summary>
        public string Password { get; private set; } = "";

        public PasswordDialog(bool requireConfirmation)
        {
            InitializeComponent();
            _requireConfirmation = requireConfirmation;
            PanelConfirm.Visibility = requireConfirmation ? Visibility.Visible : Visibility.Collapsed;
            Loaded += (_, _) => PwdPassword.Focus();
        }

        private void BtnOk_Click(object sender, RoutedEventArgs e)
        {
            if (string.IsNullOrWhiteSpace(PwdPassword.Password))
            {
                ShowError("PwdErrorEmpty");
                return;
            }

            if (_requireConfirmation && PwdPassword.Password != PwdConfirm.Password)
            {
                ShowError("PwdErrorMismatch");
                return;
            }

            Password = PwdPassword.Password;
            DialogResult = true;
        }

        private void ShowError(string key)
        {
            TxtError.Text = GetString(key);
            TxtError.Visibility = Visibility.Visible;
        }

        private static string GetString(string key) =>
            Application.Current.FindResource(key)?.ToString() ?? key;
    }
}

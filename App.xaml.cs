using System.Configuration;
using System.Data;
using System.Windows;

using System;

namespace RDPCertSigner;

/// <summary>
/// Interaction logic for App.xaml
/// </summary>
public partial class App : Application
{
    public void ChangeLanguage(string langCode)
    {
        var dict = new ResourceDictionary
        {
            Source = new Uri($"/RDPCertSigner;component/Resources/Lang.{langCode}.xaml", UriKind.Relative)
        };
        this.Resources.MergedDictionaries.Clear();
        this.Resources.MergedDictionaries.Add(dict);
    }
}

using System.Text.RegularExpressions;
using System.Windows;
using System.Windows.Markup;
using System.Xml.Linq;

namespace RDPCertSigner.Tests;

/// <summary>
/// Pilnuje zasady z CLAUDE.md: każdy tekst UI w obu plikach językowych.
/// </summary>
public partial class LanguageResourcesTests
{
    private static readonly XNamespace X = "http://schemas.microsoft.com/winfx/2006/xaml";
    private static readonly string[] Languages = { "pl", "en" };

    private static string RepoRoot
    {
        get
        {
            var dir = new DirectoryInfo(AppContext.BaseDirectory);
            while (dir != null && !File.Exists(Path.Combine(dir.FullName, "RDPCertSigner.csproj")))
                dir = dir.Parent;
            return dir?.FullName ?? throw new InvalidOperationException("Repository root not found.");
        }
    }

    private static string LangFile(string lang) => Path.Combine(RepoRoot, "Resources", $"Lang.{lang}.xaml");

    private static Dictionary<string, string> LoadStrings(string lang) =>
        XDocument.Load(LangFile(lang), LoadOptions.PreserveWhitespace).Root!
            .Elements()
            .Where(e => e.Attribute(X + "Key") != null)
            .ToDictionary(e => e.Attribute(X + "Key")!.Value, e => e.Value);

    private static IEnumerable<string> KeysUsedByUi()
    {
        var files = Directory.EnumerateFiles(RepoRoot, "*.xaml", SearchOption.TopDirectoryOnly)
            .Concat(Directory.EnumerateFiles(RepoRoot, "*.xaml.cs", SearchOption.TopDirectoryOnly));
        foreach (string file in files)
        {
            string text = File.ReadAllText(file);
            foreach (Match m in DynamicResourceRegex().Matches(text))
                yield return m.Groups[1].Value;
            foreach (Match m in GetStringRegex().Matches(text))
                yield return m.Groups[1].Value;
        }
    }

    [GeneratedRegex(@"\{DynamicResource\s+(\w+)\}")]
    private static partial Regex DynamicResourceRegex();

    [GeneratedRegex(@"[Gg]etString\(""(\w+)""\)")]
    private static partial Regex GetStringRegex();

    [GeneratedRegex(@"\{(\d+)\}")]
    private static partial Regex PlaceholderRegex();

    [Fact]
    public void BothLanguagesDefineTheSameKeys()
    {
        var pl = LoadStrings("pl").Keys.Order();
        var en = LoadStrings("en").Keys.Order();
        Assert.Equal(pl, en);
    }

    [Theory, InlineData("pl"), InlineData("en")]
    public void AllKeysUsedByUiAreDefined(string lang)
    {
        var defined = LoadStrings(lang);
        var missing = KeysUsedByUi().Distinct().Where(k => !defined.ContainsKey(k)).Order().ToList();
        Assert.Empty(missing);
    }

    [Fact]
    public void FormatStringsUseTheSamePlaceholdersInBothLanguages()
    {
        var pl = LoadStrings("pl");
        var en = LoadStrings("en");
        foreach (var (key, value) in pl)
        {
            var plPlaceholders = PlaceholderRegex().Matches(value).Select(m => m.Value).Distinct().Order();
            var enPlaceholders = PlaceholderRegex().Matches(en.GetValueOrDefault(key, "")).Select(m => m.Value).Distinct().Order();
            Assert.True(plPlaceholders.SequenceEqual(enPlaceholders), $"Placeholders differ for key '{key}'.");
        }
    }

    [Theory, InlineData("pl"), InlineData("en")]
    public void XamlLoadsEveryStringVerbatim(string lang)
    {
        var expected = LoadStrings(lang);
        var dictionary = (ResourceDictionary)XamlReader.Parse(File.ReadAllText(LangFile(lang)));
        foreach (var (key, value) in expected)
            Assert.True(value == (string)dictionary[key], $"Key '{key}' is changed by XAML: '{dictionary[key]}' instead of '{value}'.");
    }
}

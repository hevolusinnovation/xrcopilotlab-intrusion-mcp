using System.Text;
using System.Text.RegularExpressions;
using Xunit;

namespace XrCopilotLab.Intrusion.Mcp.Core.Tests;

/// <summary>The monitoring page speaks Italian and English from one dictionary (<c>const UI = { it: {…}, en: {…} }</c>):
/// every key in both, every <c>data-i18n</c> in both, and the threat-level texts all there.</summary>
public partial class PageI18nTests
{
    /// <summary>The keys the threat levels added: the levels, the chips, the noise toggle and line, the badge, and one
    /// sentence per explanation code the server can send.</summary>
    public static readonly string[] LevelKeys =
    [
        "lvl_dangerous", "lvl_targeted", "lvl_noise", "lvlHint_dangerous", "lvlHint_targeted", "lvlHint_noise",
        "chipAll", "chipShown", "thLevel", "thWhy", "showNoise", "noiseLine", "flagCompromisedWhat", "what_c2", "what_host",
        "ex_scan_ports", "ex_probe_files_not_found", "ex_probe_pages", "ex_login_rejected", "ex_login_bruteforce_rejected",
        "ex_exploit_rejected", "ex_exploit_path_exists", "ex_exploit_succeeded", "ex_blacklisted", "ex_banned", "ex_repeated",
        "ex_login_after_failures", "ex_login_unexpected_country", "ex_host_activity", "ex_c2", "ex_prompt_injection",
        "ex_prompt_injection_delivered", "ex_campaign", "ex_ids", "ex_waf_alerts", "ex_flood", "ex_ics_commands", "ex_login_accepted", "ex_other",
    ];

    private static string Page()
    {
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir is not null; dir = dir.Parent)
        {
            var path = Path.Combine(dir.FullName, "src", "XrCopilotLab.Intrusion.Mcp.Server", "wwwroot", "index.html");
            if (File.Exists(path)) return File.ReadAllText(path);
        }
        throw new FileNotFoundException("wwwroot/index.html not found above the test directory");
    }

    [Fact]
    public void Italian_and_english_have_the_same_keys()
    {
        var (it, en) = Dictionaries(Page());

        Assert.NotEmpty(it);
        None(it.Except(en), "only in Italian");
        None(en.Except(it), "only in English");
    }

    [Fact]
    public void Every_threat_level_text_is_in_both_languages()
    {
        var (it, en) = Dictionaries(Page());

        None(LevelKeys.Where(k => !it.Contains(k)), "missing in Italian");
        None(LevelKeys.Where(k => !en.Contains(k)), "missing in English");
    }

    [Fact]
    public void Every_data_i18n_attribute_has_its_key()
    {
        var page = Page();
        var (it, en) = Dictionaries(page);
        var used = DataI18n().Matches(page).Select(m => m.Groups[1].Value).Distinct().ToList();

        Assert.NotEmpty(used);
        None(used.Where(k => !it.Contains(k) || !en.Contains(k)), "data-i18n without a key");
    }

    [Fact]
    public void Every_explanation_code_the_server_sends_has_a_sentence()
    {
        var (it, _) = Dictionaries(Page());

        foreach (var code in Analysis.ThreatClassifier.Codes)
            Assert.Contains("ex_" + code.Replace('-', '_'), it);
    }

    private static void None(IEnumerable<string> keys, string what)
    {
        var list = keys.Order(StringComparer.Ordinal).ToList();
        Assert.True(list.Count == 0, $"{what}: {string.Join(", ", list)}");
    }

    /// <summary>The top-level keys of <c>UI.it</c> and <c>UI.en</c>: a small scanner that skips strings, template
    /// literals (with their <c>${…}</c>) and nested objects.</summary>
    private static (HashSet<string> It, HashSet<string> En) Dictionaries(string page)
    {
        var start = page.IndexOf("const UI = {", StringComparison.Ordinal);
        Assert.True(start >= 0, "const UI not found");
        var body = Block(page, page.IndexOf('{', start));
        var it = TopKeys(Block(body, IndexOfKey(body, "it")));
        var en = TopKeys(Block(body, IndexOfKey(body, "en")));
        return (it, en);
    }

    private static int IndexOfKey(string obj, string key)
    {
        var m = new Regex(@"[{,]\s*" + key + @"\s*:\s*\{").Match(obj);
        Assert.True(m.Success, $"{key} not found");
        return m.Index + m.Length - 1;
    }

    /// <summary>The text of the object that opens at <paramref name="open"/>, braces included.</summary>
    private static string Block(string s, int open)
    {
        var depth = 0;
        foreach (var (i, _, d) in Scan(s, open))
        {
            depth = d;
            if (depth == 0) return s[open..(i + 1)];
        }
        throw new InvalidOperationException("unbalanced");
    }

    private static HashSet<string> TopKeys(string obj)
    {
        var keys = new HashSet<string>(StringComparer.Ordinal);
        var code = new StringBuilder();
        // Only the characters at depth 1, outside strings: the keys are there.
        foreach (var (i, c, depth) in Scan(obj, 0))
            code.Append(depth == 1 && c != '\0' ? obj[i] : ' ');
        foreach (Match m in TopKey().Matches(code.ToString())) keys.Add(m.Groups[1].Value);
        return keys;
    }

    /// <summary>Walks the code from <paramref name="from"/>: each position with its character (<c>\0</c> inside a string)
    /// and the nesting depth (braces, brackets, parentheses) after it.</summary>
    private static IEnumerable<(int Index, char Char, int Depth)> Scan(string s, int from)
    {
        var depth = 0;
        var templates = new Stack<int>();   // brace depth at which each open ${ of a template literal started
        char? quote = null;
        for (var i = from; i < s.Length; i++)
        {
            var c = s[i];
            if (quote is not null)
            {
                if (c == '\\') { yield return (i, '\0', depth); i++; continue; }
                if (quote == '`' && c == '$' && i + 1 < s.Length && s[i + 1] == '{')
                {
                    quote = null; depth++; templates.Push(depth); i++;
                    yield return (i, '\0', depth);
                    continue;
                }
                if (c == quote) quote = null;
                yield return (i, '\0', depth);
                continue;
            }
            if (c is '"' or '\'' or '`') { quote = c; yield return (i, '\0', depth); continue; }
            if (c == '/' && i + 1 < s.Length && s[i + 1] == '/') { while (i < s.Length && s[i] != '\n') i++; continue; }
            if (c is '{' or '(' or '[') depth++;
            else if (c is ')' or ']') depth--;
            else if (c == '}')
            {
                if (templates.Count > 0 && templates.Peek() == depth) { templates.Pop(); depth--; quote = '`'; yield return (i, '\0', depth); continue; }
                depth--;
            }
            yield return (i, c, depth);
            if (depth == 0 && i > from) yield break;
        }
    }

    [GeneratedRegex(@"data-i18n(?:-placeholder)?=""([^""]+)""")]
    private static partial Regex DataI18n();

    [GeneratedRegex(@"(?:^|[{,])\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*:")]
    private static partial Regex TopKey();
}

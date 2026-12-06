using XrCopilotLab.Intrusion.Mcp.Core.Analysis;
using XrCopilotLab.Intrusion.Mcp.Core.Geo;
using XrCopilotLab.Intrusion.Mcp.Core.Models;
using XrCopilotLab.Intrusion.Mcp.Core.Parsing;
using XrCopilotLab.Intrusion.Mcp.Core.Queries;
using Xunit;

namespace XrCopilotLab.Intrusion.Mcp.Core.Tests;

/// <summary>AI attack frameworks named by their user agent, and probes for the files an AI coding assistant keeps. Each
/// rule has a case that must match and a near miss that must not. RFC 5737 addresses only.</summary>
public class AgenticAttackTests
{
    private static readonly DateTimeOffset T0 = new(2026, 12, 6, 8, 0, 0, TimeSpan.Zero);

    private static string Line(string ip, string path, int status, string userAgent) =>
        $"{ip} - - [06/Dec/2026:09:00:00 +0100] \"GET {path} HTTP/1.1\" {status} 153 \"-\" \"{userAgent}\"";

    private static IpReport Only(params string[] lines)
    {
        var events = lines.Select(l => NginxAccessLogParser.TryParse(l, out var e) ? e! : throw new InvalidOperationException("not parsed: " + l)).ToList();
        return Assert.Single(new ThreatAnalyzer(new IntrusionPolicy(), new NoGeoLocator()).Reports(events, []));
    }

    // ---- the frameworks' user agents ----

    [Theory]
    [InlineData("artex-pentest/1.0", "ARTEX")]
    [InlineData("Mozilla/5.0 (X11; Linux x86_64) artex-verify/1.0", "ARTEX")]
    [InlineData("Mozilla/5.0 (compatible; ArtExVerify/1.0)", "ARTEX")]
    [InlineData("antifox-enrich/1.0", "ARTEX")]
    [InlineData("HexStrike-HTTP-Framework/1.0 (Advanced Security Testing)", "HexStrike")]
    [InlineData("Mozilla/5.0 (compatible; CyberStrikeAI-WebShell/1.0)", "CyberStrikeAI")]
    [InlineData("Security-BrowserAgent/1.0 (Security Testing)", "NyxStrike")]
    [InlineData("Mozilla/5.0 (compatible; RedAmon/4.7)", "RedAmon")]
    [InlineData("Vigilo-Greybox/1 (authorised security test)", "Vigilo")]
    [InlineData("Mozilla/5.0 (blitzstrike race probe)", "Blitz Strike")]
    [InlineData("agentic-bug-hunter/nosqli_scanner", "Agentic Bug Hunter")]
    [InlineData("Mozilla/5.0 (Windows NT 10.0; Win64; x64) Cybermes/3.2 (API Fuzzer)", "Cybermes")]
    public void A_framework_that_names_itself_is_recognised(string userAgent, string framework) =>
        Assert.Equal(framework, AgenticFrameworks.Named(userAgent));

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")]
    // An AI coding assistant reading a page for the person who uses it: ordinary work.
    [InlineData("Claude-User (claude-code/2.1.98; +https://support.anthropic.com/)")]
    [InlineData("opencode/1.0.0")]
    // Names that only look like a framework's.
    [InlineData("Mozilla/5.0 (compatible; smartex-crawler/2.0)")]
    [InlineData("Artex Group Monitoring/3.1")]
    [InlineData("raptor/0.1")]
    [InlineData("Security-HTTP-Framework/2.0")]
    public void Ordinary_and_lookalike_user_agents_are_not_a_framework(string? userAgent) =>
        Assert.Null(AgenticFrameworks.Named(userAgent));

    [Fact]
    public void Every_framework_has_a_name_and_no_name_twice()
    {
        Assert.NotEmpty(AgenticFrameworks.Names);
        Assert.Equal(AgenticFrameworks.Names.Count, AgenticFrameworks.Names.Distinct(StringComparer.OrdinalIgnoreCase).Count());
    }

    [Fact]
    public void A_request_whose_only_sign_is_the_frameworks_name_is_kept()
    {
        Assert.Equal((WebProbeRules.AgenticFrameworkRule, AttackType.AiAgentAttack), WebProbeRules.Match("/", 200, "HexStrike-HTTP-Framework/1.0"));
        Assert.Equal(AttackType.AiAgentAttack, WebProbeRules.TypeOf(WebProbeRules.AgenticFrameworkRule));
        // The same page asked by a browser is ordinary traffic.
        Assert.Null(WebProbeRules.Match("/", 200, "Mozilla/5.0"));
    }

    [Fact]
    public void An_exploit_sent_by_a_framework_stays_an_exploit_and_keeps_the_frameworks_name()
    {
        Assert.True(NginxAccessLogParser.TryParse(Line("203.0.113.40", "/index.php?id=1%20UNION%20SELECT%20a,b", 404, "artex-pentest/1.0"), out var e));

        Assert.Equal("sql-injection", e!.Rule);
        Assert.Equal("ARTEX", e.AgentFramework);
    }

    [Fact]
    public void An_address_using_a_framework_is_targeted_and_says_which_one()
    {
        var r = Only(
            Line("203.0.113.40", "/", 200, "HexStrike-HTTP-Framework/1.0 (Advanced Security Testing)"),
            Line("203.0.113.40", "/wp-login.php", 404, "HexStrike-HTTP-Framework/1.0 (Advanced Security Testing)"),
            Line("203.0.113.40", "/index.php?id=1%20UNION%20SELECT%20a,b", 404, "HexStrike-HTTP-Framework/1.0 (Advanced Security Testing)"));

        Assert.Contains(nameof(AttackType.AiAgentAttack), r.AttackTypes);
        Assert.Contains(nameof(AttackType.WebExploitAttempt), r.AttackTypes);
        Assert.Equal("targeted", r.Level);
        Assert.True(Enum.Parse<Severity>(r.Severity) >= Severity.High);
        var fact = r.Explanation![0];
        Assert.Equal(("agentic-framework", 3, "HexStrike"), (fact.Code, fact.Count, fact.Source));
    }

    [Fact]
    public void The_same_requests_from_a_browser_are_noise()
    {
        var r = Only(
            Line("203.0.113.41", "/wp-login.php", 404, "Mozilla/5.0"),
            Line("203.0.113.41", "/index.php?id=1%20UNION%20SELECT%20a,b", 404, "Mozilla/5.0"));

        Assert.DoesNotContain(nameof(AttackType.AiAgentAttack), r.AttackTypes);
        Assert.Equal("noise", r.Level);
        Assert.DoesNotContain(r.Explanation!, e => e.Code == "agentic-framework");
    }

    // ---- the files of AI coding assistants ----

    [Theory]
    [InlineData("/.claude/.credentials.json")]
    [InlineData("/.claude/settings.json")]
    [InlineData("/.claude/settings.local.json")]
    [InlineData("/.claude.json")]
    [InlineData("/.config/claude/.credentials.json")]
    [InlineData("/.cursor/mcp.json")]
    [InlineData("/.vscode/mcp.json")]
    [InlineData("/.codex/auth.json")]
    [InlineData("/.gemini/oauth_creds.json")]
    [InlineData("/.mcp.json")]
    [InlineData("/.mcp.json?v=1")]
    [InlineData("/%2Emcp.json")]
    public void An_ai_assistants_file_at_the_web_root_is_a_probe_whatever_the_answer(string path)
    {
        Assert.Equal((WebProbeRules.AiAssistantFileRule, AttackType.AiServiceProbe), WebProbeRules.Match(path, 404, "Mozilla/5.0"));
        Assert.Equal((WebProbeRules.AiAssistantFileRule, AttackType.AiServiceProbe), WebProbeRules.Match(path, 200, "Mozilla/5.0"));
    }

    [Theory]
    // Deeper than the root: an ordinary file in a code browser.
    [InlineData("/gitea/team/project/src/branch/main/.mcp.json")]
    [InlineData("/docs/.claude/settings.json")]
    // Other names in the same folders.
    [InlineData("/.claude/commands/review.md")]
    [InlineData("/.vscode/extensions.json")]
    [InlineData("/mcp.json")]
    public void The_same_names_elsewhere_are_ordinary_files(string path) =>
        Assert.Null(WebProbeRules.Match(path, 200, "Mozilla/5.0"));

    [Fact]
    public void An_assistants_credentials_refused_are_noise()
    {
        var r = Only(Line("203.0.113.42", "/.claude/.credentials.json", 404, "Mozilla/5.0"));

        Assert.Contains(nameof(AttackType.AiServiceProbe), r.AttackTypes);
        Assert.Equal("noise", r.Level);
        Assert.Equal("probe-files-not-found", r.Explanation![0].Code);
    }

    [Fact]
    public void An_assistants_credentials_served_are_dangerous()
    {
        var r = Only(Line("203.0.113.43", "/.claude/.credentials.json", 200, "Mozilla/5.0"));

        Assert.Equal("dangerous", r.Level);
        var fact = r.Explanation![0];
        Assert.Equal(("exploit-succeeded", "/.claude/.credentials.json", 200), (fact.Code, fact.Path, fact.Status));
    }
}

using System.Text.RegularExpressions;

namespace XrCopilotLab.Intrusion.Mcp.Core.Parsing;

/// <summary>
/// The AI attack frameworks that name themselves in the user agent of their requests: tools that hand an intrusion to
/// AI agents, which plan, run real attack tools and go on until they reach a goal. The strings are the ones each
/// framework's own code sends, or that a public report of its use published.
/// <para>
/// Source: <c>iocs/indicators.csv</c> of ThreatDefence/agentic-attack-detections (MIT), release 2.14.0, the rows of type
/// <c>user_agent</c> at <b>high</b> confidence. Left out on purpose: the user agents of AI coding assistants people use
/// for ordinary work (Claude Code, Codex, opencode, Qwen Code, Kimi CLI), which say nothing about an attack; the strings
/// only a framework's own machine sends (update checks, telemetry); and the names too common to mean anything alone
/// (<c>cyber</c>, <c>Nebula/3</c>, <c>Mitsu</c>, <c>raptor/</c>).
/// </para>
/// A user agent is the attacker's choice: a framework that hides its name is not seen here, and anyone can send one of
/// these names. So a match says "this tool, or someone posing as it", and what it obtained is read from the answers.
/// </summary>
public static partial class AgenticFrameworks
{
    private static readonly (string Name, string[] Marks)[] Frameworks =
    [
        // A mark that starts with ^ must start a word: Artex is also a company name, and "smartex-…" is not it.
        ("ARTEX", ["^artex-", "artexverify", "5.0 artex", "antifox-", "spa-api-recon"]),
        ("CyberStrikeAI", ["cyberstrikeai"]),
        ("HexStrike", ["hexstrike-"]),
        ("NyxStrike", ["nyxstrike", "security-http-framework/1.0 (", "security-browseragent/1.0 ("]),
        ("RedAmon", ["redamon"]),
        ("Xalgorix", ["xalgorix"]),
        ("Decepticon", ["decepticon-"]),
        ("NeuroSploit", ["neurosploit"]),
        ("Vigilo", ["vigilo-greybox", "vigilo-preflight"]),
        ("Pentest Copilot", ["pentestcopilot"]),
        ("pentest-ai", ["pentest-ai/", "pentest-ai-", "ptai-api-discovery"]),
        ("cyber-harness", ["chainreactors/cyber-harness", "chainreactors/aiscan"]),
        ("LazyOwn", ["lazyown"]),
        ("ARIA-X", ["aria-x/"]),
        ("RAPTOR", ["raptor security scanner", "gadievron/raptor"]),
        ("Blitz Strike", ["blitzstrike"]),
        ("Clearwing", ["clearwing"]),
        ("numasec", ["numasec-"]),
        ("Pentest Harness", ["pentest-harness/"]),
        ("Agentic Bug Hunter", ["agentic-bug-hunter/"]),
        ("PentesterFlow", ["pentesterflow/"]),
        ("PentestCode", ["pentestcode"]),
        ("KaliGPT", ["hackerx webrequestframework"]),
        ("Pensar Apex", ["pensar-apex"]),
        ("Guardian", ["guardian-cli/"]),
        ("Cybermes", ["cybermes"]),
    ];

    /// <summary>Every framework's name, for the documentation and the tests.</summary>
    public static IReadOnlyList<string> Names { get; } = [.. Frameworks.Select(f => f.Name)];

    // One pass that rejects ordinary user agents, which are nearly all of them, before the framework is looked up.
    private static readonly Regex Any = new(
        string.Join('|', Frameworks.SelectMany(f => f.Marks).Select(Pattern)),
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled, TimeSpan.FromMilliseconds(50));

    private static readonly (string Name, Regex Pattern)[] ByName =
    [
        .. Frameworks.Select(f => (f.Name, new Regex(string.Join('|', f.Marks.Select(Pattern)),
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled, TimeSpan.FromMilliseconds(50)))),
    ];

    /// <summary>The framework a user agent names, or null. The name returned is one of <see cref="Names"/>.</summary>
    public static string? Named(string? userAgent)
    {
        if (string.IsNullOrEmpty(userAgent)) return null;
        try
        {
            if (!Any.IsMatch(userAgent)) return null;
            foreach (var (name, pattern) in ByName)
                if (pattern.IsMatch(userAgent)) return name;
        }
        catch (RegexMatchTimeoutException)
        {
            // A user agent written to be slow to read is not a framework's.
        }
        return null;
    }

    // A mark is literal text, compared without case; a leading ^ asks for the start of a word.
    private static string Pattern(string mark) =>
        mark.StartsWith('^') ? @"\b" + Regex.Escape(mark[1..]) : Regex.Escape(mark);
}

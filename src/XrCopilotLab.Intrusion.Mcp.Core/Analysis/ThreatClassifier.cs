using System.Text.RegularExpressions;
using XrCopilotLab.Intrusion.Mcp.Core.Models;
using XrCopilotLab.Intrusion.Mcp.Core.Parsing;
using XrCopilotLab.Intrusion.Mcp.Core.Queries;

namespace XrCopilotLab.Intrusion.Mcp.Core.Analysis;

/// <summary>
/// The threat level of one address (<see cref="ThreatLevel"/>) and the facts behind it (<see cref="Explanation"/>),
/// from what happened in its events. Pure: the events of the address in the period and what the analyzer already
/// worked out about them come in as data.
/// <list type="bullet">
/// <item><b>dangerous</b>: an exploit or a sensitive file answered 2xx (up to <see cref="IntrusionPolicy.SucceededStatusMax"/>),
/// in nginx's log or in a WAF alert of an exploit family,
/// a suspicious login (after failures, from an unexpected country), activity inside the host tied to it, the host
/// calling a malware controller (AttackCatalog: not an outbound INFO/HUNTING/POLICY alert), text for an AI delivered in a request body the site answered 2xx.</item>
/// <item><b>targeted</b>: login failures (SSH, web, mail) from <see cref="IntrusionPolicy.MediumAttempts"/> or a
/// distributed campaign, an exploit or a sensitive file against a path that exists (answered 401 or 5xx), <see cref="IntrusionPolicy.TargetedMinRequests"/> attack requests, requests spread over
/// <see cref="IntrusionPolicy.TargetedMinSpanMinutes"/>, a CrowdSec brute-force or exploit scenario (alert or ban), a
/// fail2ban ban, text written for the AI, requests from an AI attack framework, commands to an industrial protocol, a successful login (any method)
/// from an address that also did something hostile.</item>
/// <item><b>noise</b>: the rest: closed ports, pages that do not exist, refused exploits, a few login tries.</item>
/// </list>
/// </summary>
public static partial class ThreatClassifier
{
    /// <summary>The codes an explanation can carry: the page has a sentence for each, in Italian and English.</summary>
    public static readonly IReadOnlyList<string> Codes =
    [
        "c2", "host-activity", "login-after-failures", "login-unexpected-country", "exploit-succeeded", "prompt-injection-delivered",
        "exploit-path-exists", "login-bruteforce-rejected", "campaign", "blacklisted", "banned", "repeated", "prompt-injection",
        "ics-commands", "agentic-framework", "probe-files-not-found", "probe-pages", "exploit-rejected", "waf-alerts", "login-rejected", "flood",
        "scan-ports", "ids", "login-accepted", "other",
    ];

    private static readonly HashSet<string> CodeSet = [.. Codes];

    public const int MaxExplanations = 2;

    // The web rules (WebProbeRules) that carry an attack whose success matters: exploits, and files that must never be served.
    private static readonly HashSet<string> ExploitRules = ["log4shell", "path-traversal", "sql-injection", "command-injection", "phpunit-rce"];
    private static readonly HashSet<string> SensitiveFileRules = ["env-file", "git-repository", "backup-file", "web-shell", WebProbeRules.AiAssistantFileRule];

    /// <summary>The WAF's attack families (ModSecurityParser) that are an exploit in the same sense as <see cref="ExploitRules"/>:
    /// SQL and command injection, traversal/LFI, and the code-execution families (RFI, PHP, Java such as Log4Shell). A WAF
    /// alert of one of them answered 2xx is an exploit that got through. XSS, generic, scanner and protocol hits are not.</summary>
    private static readonly HashSet<string> WafExploitFamilies =
        [.. ExploitRules, "remote-file-inclusion", "php-injection", "java-injection"];

    /// <summary>What the analyzer knows about one address besides its events.</summary>
    public sealed record Context(
        IReadOnlySet<AttackType> Types,
        IReadOnlyList<SuspiciousLogin> Suspicious,
        bool CurrentlyBanned,
        string? CampaignUser,
        bool AuthAvailable);

    public static (ThreatLevel Level, IReadOnlyList<Explanation> Explanation) Classify(IntrusionPolicy policy, IReadOnlyList<LogEvent> events, Context context)
    {
        var facts = new List<(int Rank, ThreatLevel Level, Explanation Fact)>();
        void Add(int rank, ThreatLevel level, Explanation fact)
        {
            // A code the page has no sentence for would show up raw: Codes is the contract, checked here and by the tests.
            if (!CodeSet.Contains(fact.Code)) throw new InvalidOperationException($"explanation code '{fact.Code}' is not in ThreatClassifier.Codes");
            facts.Add((rank, level, fact));
        }

        var web = events.Where(e => e.Kind == LogEventKind.WebRequest && e.Rule is not null).ToList();
        var waf = events.Where(e => e.Kind == LogEventKind.WafAlert).ToList();
        var ids = events.Where(e => e.Kind == LogEventKind.IdsAlert).ToList();
        var host = events.Where(e => e.Kind == LogEventKind.HostAlert).ToList();
        var blocks = events.Where(e => e.Kind == LogEventKind.FirewallBlock).ToList();
        var found = events.Where(e => e.Kind == LogEventKind.Found && e.Jail is not null && AttackCatalog.CountsAttempts(e.Jail)).ToList();
        var failures = events.Where(e => e.Kind == LogEventKind.FailedLogin).ToList();

        // ---- dangerous: something got through ----
        // Only a real controller (AttackCatalog.FromIdsAlert): an outbound ET INFO/HUNTING/POLICY alert is not one.
        if (context.Types.Contains(AttackType.CommandAndControl))
            Add(0, ThreatLevel.Dangerous, new Explanation("c2"));
        if (host.Count > 0)
            Add(1, ThreatLevel.Dangerous, new Explanation("host-activity", Count: host.Count));
        foreach (var s in context.Suspicious.Where(s => s.Reason == "after-failures").Take(1))
            Add(2, ThreatLevel.Dangerous, new Explanation("login-after-failures", Count: s.FailuresBefore, User: s.User));
        foreach (var s in context.Suspicious.Where(s => s.Reason == "unexpected-country").Take(1))
            Add(3, ThreatLevel.Dangerous, new Explanation("login-unexpected-country", User: s.User, Country: s.Location.CountryCode));

        bool IsAttack(LogEvent e) => ExploitRules.Contains(e.Rule!) || SensitiveFileRules.Contains(e.Rule!);
        bool Succeeded(LogEvent e) => e.Status is { } s && s >= 200 && s <= policy.SucceededStatusMax;

        var succeeded = web.Where(e => IsAttack(e) && Succeeded(e)).ToList();
        // The WAF sees what nginx's patterns do not (POST bodies): in detection-only mode, an exploit it answered 2xx went through.
        var wafSucceeded = waf.Where(e => Succeeded(e) && (e.Detail ?? "").Split(',').Any(WafExploitFamilies.Contains)).ToList();
        if (succeeded.Count + wafSucceeded.Count > 0)
        {
            var first = succeeded.Concat(wafSucceeded).OrderBy(e => e.Time).First();
            Add(4, ThreatLevel.Dangerous, new Explanation("exploit-succeeded", Count: succeeded.Count + wafSucceeded.Count, Path: first.Path, Status: first.Status));
        }

        var injections = events.Where(e => e.Injection is not null && e.Kind != LogEventKind.InvalidUser).ToList();
        if (injections.Count == 0) injections = events.Where(e => e.Injection is not null).ToList();
        var delivered = injections.Count(e => e.Kind == LogEventKind.WafAlert && ThreatAnalyzer.InjectionField(e) == "body" && e.Status is >= 200 and < 300);
        if (delivered > 0)
            Add(5, ThreatLevel.Dangerous, new Explanation("prompt-injection-delivered", Count: delivered));

        // ---- targeted: it really worked on this server ----
        // A framework's own name in the user agent: an operator pointed an AI agent at this server. What it obtained is in
        // the other facts; the name is ours (AgenticFrameworks), not the attacker's text.
        var agentic = web.Where(e => e.AgentFramework is not null).ToList();
        if (agentic.Count > 0)
            Add(8, ThreatLevel.Targeted, new Explanation("agentic-framework", Count: agentic.Count,
                Source: agentic.GroupBy(e => e.AgentFramework!).OrderByDescending(g => g.Count()).First().Key));
        // An address that attacked and also logged in is never noise, whatever the method: a person must look at it.
        var accepted = events.Where(e => e.Kind == LogEventKind.AcceptedLogin).ToList();
        var hostile = context.Types.Count > 0 || failures.Count > 0 || web.Count > 0 || waf.Count > 0 || found.Count > 0 || ids.Count > 0
            || blocks.Count > 0 || events.Any(e => e.Kind is LogEventKind.CrowdsecAlert or LogEventKind.CrowdsecDecision || e.IsBanStart);
        if (accepted.Count > 0 && hostile)
            Add(9, ThreatLevel.Targeted, new Explanation("login-accepted", Count: accepted.Count, User: accepted[^1].User, Method: accepted[^1].Method));
        // Only 401 (asks for a password) and 5xx (choked on it) say a path is there: a redirect (port 80 to HTTPS) or a
        // 403/404/405 does not.
        var exists = web.Where(e => IsAttack(e) && !Succeeded(e) && e.Status is 401 or >= 500).ToList();
        if (exists.Count > 0)
            Add(10, ThreatLevel.Targeted, new Explanation("exploit-path-exists", Count: exists.Count, Path: exists[0].Path, Status: exists[0].Status));

        var webLogin = web.Where(e => e.Rule == "auth-failure" || (e.Rule == "wordpress" && LoginPath().IsMatch(e.Path ?? ""))).ToList();
        var logins = new List<(int Tries, string? Path, string? Service)>
        {
            (context.AuthAvailable ? failures.Count : found.Count(e => IsJail(e, AttackType.SshBruteForce)), null, "ssh"),
            (Math.Max(webLogin.Count, found.Count(e => IsJail(e, AttackType.WebLoginBruteForce))), webLogin.FirstOrDefault()?.Path, webLogin.Count > 0 ? null : "web"),
            (found.Count(e => IsJail(e, AttackType.MailLoginBruteForce)), null, "mail"),
        };
        foreach (var (count, path, service) in logins.Where(l => l.Tries > 0).OrderByDescending(l => l.Tries))
        {
            var brute = count >= policy.MediumAttempts;
            Add(brute ? 11 : 22, brute ? ThreatLevel.Targeted : ThreatLevel.Noise,
                new Explanation(brute ? "login-bruteforce-rejected" : "login-rejected", Count: count, Path: path, Service: service));
        }
        if (context.CampaignUser is not null)
            Add(12, ThreatLevel.Targeted, new Explanation("campaign", User: context.CampaignUser));

        // CrowdSec alerts and bans come for mere probing too: only a brute-force or exploit scenario promotes. A scan
        // scenario, or a reputation list (CrowdSec, Suricata ET DROP/CINS…), is said but stays at whatever level the facts give.
        var crowdsecAlerts = events.Where(e => e.Kind == LogEventKind.CrowdsecAlert).ToList();
        var promoting = crowdsecAlerts.Count(e => AttackCatalog.CrowdsecPromotes(e.Rule));
        if (promoting > 0)
            Add(13, ThreatLevel.Targeted, new Explanation("blacklisted", Count: promoting, Source: "crowdsec"));
        else if (crowdsecAlerts.Count > 0)
            Add(19, ThreatLevel.Noise, new Explanation("blacklisted", Count: crowdsecAlerts.Count, Source: "crowdsec"));
        else if (ids.Any(a => AttackCatalog.FromIdsAlert(a) == AttackType.KnownMaliciousSource))
            Add(19, ThreatLevel.Noise, new Explanation("blacklisted", Source: "ids"));

        if (events.Any(e => e.Origin == LogOrigin.Fail2ban && e.IsBanStart) || context.CurrentlyBanned)
            Add(14, ThreatLevel.Targeted, new Explanation("banned", Source: "fail2ban"));
        else if (events.Any(e => e.Kind == LogEventKind.CrowdsecDecision && AttackCatalog.CrowdsecPromotes(e.Rule)))
            Add(14, ThreatLevel.Targeted, new Explanation("banned", Source: "crowdsec"));

        // Requests and login tries (not firewall blocks: a port scanner comes back for days without trying anything).
        var tries = events.Where(e => e.Kind is LogEventKind.WebRequest or LogEventKind.WafAlert or LogEventKind.FailedLogin
            || (e.Kind == LogEventKind.Found && e.Jail is not null && AttackCatalog.CountsAttempts(e.Jail))).ToList();
        if (tries.Count >= policy.TargetedSpanMinRequests)
        {
            var minutes = (int)Math.Round((tries.Max(e => e.Time) - tries.Min(e => e.Time)).TotalMinutes);
            if (minutes >= policy.TargetedMinSpanMinutes)
                Add(15, ThreatLevel.Targeted, new Explanation("repeated", Count: tries.Count, Minutes: minutes));
        }

        if (injections.Count > 0)
            Add(17, ThreatLevel.Targeted, new Explanation("prompt-injection", Count: injections.Count));
        var ics = ids.Count(a => AttackCatalog.FromIdsAlert(a) == AttackType.IndustrialProtocolCommand);
        if (ics > 0)
            Add(18, ThreatLevel.Targeted, new Explanation("ics-commands", Count: ics));

        // ---- what it did, in words: noise unless there were many requests ----
        var webFound = found.Count(e => AttackCatalog.IsWeb(AttackCatalog.FromJail(e.Jail!)));
        var many = Math.Max(webFound, Math.Max(web.Count, waf.Count)) >= policy.TargetedMinRequests;
        var bulk = many ? ThreatLevel.Targeted : ThreatLevel.Noise;
        var bulkRank = many ? 16 : 20;

        var exploitRefused = web.Where(e => ExploitRules.Contains(e.Rule!) && !Succeeded(e) && !exists.Contains(e)).ToList();
        // The rest of the web requests: scans for known paths, scanner user agents, AI endpoints, sensitive files not served.
        var probes = web.Where(e => !ExploitRules.Contains(e.Rule!) && !webLogin.Contains(e) && !succeeded.Contains(e) && !exists.Contains(e)
            && e.Rule is not ("rate-limited" or WebProbeRules.PromptInjectionRule or WebProbeRules.AgenticFrameworkRule)).ToList();
        var notFound = probes.Where(e => e.Status >= 400).ToList();
        if (notFound.Count > 0 && notFound.Count >= probes.Count - notFound.Count)
            Add(bulkRank, bulk, new Explanation("probe-files-not-found", Count: probes.Count, Path: notFound[0].Path));
        else if (probes.Count > 0)
            Add(bulkRank, bulk, new Explanation("probe-pages", Count: probes.Count, Path: probes[0].Path));
        if (exploitRefused.Count > 0)
            Add(bulkRank + 1, bulk, new Explanation("exploit-rejected", Count: exploitRefused.Count));
        if (waf.Count > 0 && web.Count == 0)
            Add(bulkRank + 1, bulk, new Explanation("waf-alerts", Count: waf.Count));
        var flood = web.Count(e => e.Rule == "rate-limited");
        if (flood > 0)
            Add(23, ThreatLevel.Noise, new Explanation("flood", Count: flood));
        if (blocks.Count > 0)
            Add(24, ThreatLevel.Noise, new Explanation("scan-ports", Count: blocks.Count));
        var inbound = ids.Count(a => !a.Outbound);
        if (inbound > 0)
            Add(25, ThreatLevel.Noise, new Explanation("ids", Count: inbound));
        if (facts.Count == 0)
            Add(30, ThreatLevel.Noise, new Explanation("other", Count: events.Count));

        var level = facts.Max(f => f.Level);
        var explanation = facts
            .OrderBy(f => f.Rank)
            .DistinctBy(f => f.Fact.Code)
            .Take(MaxExplanations)
            .Select(f => f.Fact)
            .ToList();
        return (level, explanation);
    }

    private static bool IsJail(LogEvent e, AttackType type) => AttackCatalog.FromJail(e.Jail!) == type;

    [GeneratedRegex(@"wp-login\.php|xmlrpc\.php", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex LoginPath();
}

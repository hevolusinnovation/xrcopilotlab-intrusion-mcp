using XrCopilotLab.Intrusion.Mcp.Core.Analysis;
using XrCopilotLab.Intrusion.Mcp.Core.Geo;
using XrCopilotLab.Intrusion.Mcp.Core.Models;
using XrCopilotLab.Intrusion.Mcp.Core.Queries;
using XrCopilotLab.Intrusion.Mcp.Core.Sources;
using Xunit;

namespace XrCopilotLab.Intrusion.Mcp.Core.Tests;

/// <summary>Threat levels (noise, targeted, dangerous): decided by what happened, not by what was tried. RFC 5737
/// addresses only.</summary>
public class ThreatLevelTests
{
    private static readonly DateTimeOffset T0 = new(2026, 12, 1, 8, 0, 0, TimeSpan.Zero);
    private static readonly DateTimeOffset Now = T0.AddHours(12);

    private static ThreatAnalyzer Analyzer(IntrusionPolicy? policy = null, IGeoLocator? geo = null) =>
        new(policy ?? new IntrusionPolicy(), geo ?? new NoGeoLocator());

    private static LogEvent Web(double minute, string ip, string path, int status, string rule) =>
        new(T0.AddMinutes(minute), LogEventKind.WebRequest, LogOrigin.WebAccess, ip, Method: "GET", Path: path, Status: status, Rule: rule);

    private static LogEvent Block(double minute, string ip, int port) =>
        new(T0.AddMinutes(minute), LogEventKind.FirewallBlock, LogOrigin.Firewall, ip, TargetPort: port, Protocol: "TCP");

    private static LogEvent Fail(double minute, string ip, string user = "root") =>
        new(T0.AddMinutes(minute), LogEventKind.FailedLogin, LogOrigin.Auth, ip, User: user, Port: 40000, Method: "password");

    private static LogEvent Login(double minute, string ip, string user) =>
        new(T0.AddMinutes(minute), LogEventKind.AcceptedLogin, LogOrigin.Auth, ip, User: user, Port: 40000, Method: "password");

    private static IpReport Only(IEnumerable<LogEvent> events, IntrusionPolicy? policy = null, IGeoLocator? geo = null,
        IReadOnlyList<(string, string, DateTimeOffset)>? bans = null) =>
        Assert.Single(Analyzer(policy, geo).Reports(events.OrderBy(e => e.Time).ToList(), bans ?? []));

    // ---- noise ----

    [Fact]
    public void A_port_scanner_is_noise()
    {
        var events = Enumerable.Range(0, 30).Select(i => Block(i * 0.1, "203.0.113.20", 20 + i)).ToList();

        var r = Only(events);
        Assert.Equal("noise", r.Level);
        var e = Assert.Single(r.Explanation!);
        Assert.Equal(("scan-ports", 30), (e.Code, e.Count));
    }

    [Fact]
    public void Asking_for_dot_env_and_getting_404_is_noise()
    {
        var r = Only([Web(0, "203.0.113.21", "/.env", 404, "env-file")]);

        Assert.Equal("noise", r.Level);
        var e = r.Explanation![0];
        Assert.Equal(("probe-files-not-found", 1, "/.env"), (e.Code, e.Count, e.Path));
    }

    [Fact]
    public void A_few_rejected_exploits_and_a_few_ssh_tries_are_noise()
    {
        var events = new List<LogEvent>
        {
            Web(0, "203.0.113.22", "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php", 404, "phpunit-rce"),
            Web(1, "203.0.113.22", "/index.php?id=1%20union%20select", 403, "sql-injection"),
            Fail(2, "203.0.113.22"), Fail(3, "203.0.113.22"), Fail(4, "203.0.113.22"),
        };

        var r = Only(events);
        Assert.Equal("noise", r.Level);
        Assert.Contains(r.Explanation!, e => e.Code == "exploit-rejected" && e.Count == 2);
    }

    // ---- targeted ----

    [Fact]
    public void Two_hundred_thirteen_rejected_requests_to_wp_login_are_targeted()
    {
        var events = Enumerable.Range(0, 213).Select(i => Web(i * 0.2, "203.0.113.23", "/wp-login.php", 404, "wordpress")).ToList();

        var r = Only(events);
        Assert.Equal("targeted", r.Level);
        var e = r.Explanation![0];
        Assert.Equal(("login-bruteforce-rejected", 213, "/wp-login.php"), (e.Code, e.Count, e.Path));
    }

    [Fact]
    public void Ssh_brute_force_over_the_threshold_is_targeted()
    {
        var r = Only(Enumerable.Range(0, 12).Select(i => Fail(i * 0.5, "203.0.113.24")));

        Assert.Equal("targeted", r.Level);
        var e = r.Explanation![0];
        Assert.Equal(("login-bruteforce-rejected", 12, "ssh"), (e.Code, e.Count, e.Service));
    }

    [Fact]
    public void A_crowdsec_probing_alert_alone_leaves_a_scanner_noise_but_says_so()
    {
        var events = new List<LogEvent>
        {
            Web(0, "203.0.113.25", "/.git/config", 404, "git-repository"),
            new(T0.AddMinutes(1), LogEventKind.CrowdsecAlert, LogOrigin.Crowdsec, "203.0.113.25", Rule: "crowdsecurity/http-probing", Detail: "11 events over 2s"),
        };

        var r = Only(events);
        Assert.Equal("noise", r.Level);
        Assert.Contains(r.Explanation!, e => e.Code == "blacklisted" && e.Source == "crowdsec");
    }

    [Fact]
    public void A_known_malicious_source_from_the_ids_is_blacklisted_but_still_noise()
    {
        var events = new List<LogEvent>
        {
            new(T0, LogEventKind.IdsAlert, LogOrigin.Suricata, "203.0.113.26", Rule: "ET DROP Dshield Block Listed Source", Detail: "Misc Attack", SignatureId: 2402000, Priority: 2),
        };

        var r = Only(events);
        Assert.Equal("noise", r.Level);
        Assert.Contains(r.Explanation!, e => e.Code == "blacklisted" && e.Source == "ids");
    }

    [Fact]
    public void A_banned_address_is_targeted()
    {
        var events = new List<LogEvent>
        {
            Web(0, "203.0.113.27", "/admin/.env", 404, "env-file"),
            new(T0.AddMinutes(1), LogEventKind.Ban, LogOrigin.Fail2ban, "203.0.113.27", Jail: "nginx-botsearch"),
        };

        var r = Only(events);
        Assert.Equal("targeted", r.Level);
        Assert.Contains(r.Explanation!, e => e.Code == "banned" && e.Source == "fail2ban");
    }

    [Fact]
    public void An_address_banned_now_is_targeted_even_if_the_period_holds_little()
    {
        var r = Only([Web(0, "203.0.113.28", "/.env", 404, "env-file")], bans: [("203.0.113.28", "recidive", T0.AddDays(-2))]);

        Assert.Equal("targeted", r.Level);
    }

    [Fact]
    public void An_exploit_against_a_path_that_exists_is_targeted()
    {
        var r = Only([Web(0, "203.0.113.29", "/cgi-bin/../../etc/passwd", 500, "path-traversal")]);

        Assert.Equal("targeted", r.Level);
        var e = r.Explanation![0];
        Assert.Equal(("exploit-path-exists", 500), (e.Code, e.Status));
    }

    [Fact]
    public void Many_requests_make_an_address_targeted_from_the_policy_threshold()
    {
        var events = Enumerable.Range(0, 8).Select(i => Web(i * 0.5, "203.0.113.30", $"/backup{i}.sql", 404, "backup-file")).ToList();

        Assert.Equal("noise", Only(events).Level);
        Assert.Equal("targeted", Only(events, new IntrusionPolicy { TargetedMinRequests = 8 }).Level);
    }

    [Fact]
    public void Requests_repeated_over_more_than_an_hour_are_targeted()
    {
        var spread = Enumerable.Range(0, 6).Select(i => Web(i * 20, "203.0.113.31", "/.env", 404, "env-file")).ToList();
        var burst = Enumerable.Range(0, 6).Select(i => Web(i * 1, "203.0.113.32", "/.env", 404, "env-file")).ToList();

        var r = Only(spread);
        Assert.Equal("targeted", r.Level);
        Assert.Contains(r.Explanation!, e => e.Code == "repeated" && e.Count == 6 && e.Minutes == 100);
        Assert.Equal("noise", Only(burst).Level);
        Assert.Equal("noise", Only(spread, new IntrusionPolicy { TargetedMinSpanMinutes = 120 }).Level);
    }

    [Fact]
    public void Port_scans_spread_over_hours_stay_noise()
    {
        var r = Only(Enumerable.Range(0, 12).Select(i => Block(i * 60, "203.0.113.33", 3380 + i)));

        Assert.Equal("noise", r.Level);
    }

    // ---- dangerous ----

    [Fact]
    public void An_exploit_answered_200_is_dangerous()
    {
        var r = Only([
            Web(0, "203.0.113.40", "/.env", 404, "env-file"),
            Web(1, "203.0.113.40", "/admin?id=1'%20or%20'1'='1", 200, "sql-injection"),
        ]);

        Assert.Equal("dangerous", r.Level);
        var e = r.Explanation![0];
        Assert.Equal(("exploit-succeeded", "/admin?id=1'%20or%20'1'='1", 200), (e.Code, e.Path, e.Status));
    }

    [Fact]
    public void A_sensitive_file_served_is_dangerous_and_a_redirect_only_if_the_policy_says_so()
    {
        var served = Only([Web(0, "203.0.113.41", "/.env", 200, "env-file")]);
        Assert.Equal("dangerous", served.Level);

        var redirected = new[] { Web(0, "203.0.113.42", "/.env", 301, "env-file") };
        // A redirect (port 80 sends everything to HTTPS) says nothing about the path: noise.
        Assert.Equal("noise", Only(redirected).Level);
        Assert.Equal("dangerous", Only(redirected, new IntrusionPolicy { SucceededStatusMax = 399 }).Level);
    }

    [Fact]
    public void A_wordpress_scan_answered_200_is_not_a_success()
    {
        // A WordPress site answers 200 to wp-login.php for everyone: the page exists, nothing got through.
        var r = Only([Web(0, "203.0.113.43", "/wp-login.php", 200, "wordpress")]);

        Assert.NotEqual("dangerous", r.Level);
    }

    [Fact]
    public void A_login_after_failures_is_dangerous()
    {
        var events = Enumerable.Range(0, 5).Select(i => Fail(i, "203.0.113.44", "operatore")).Append(Login(10, "203.0.113.44", "operatore"));

        var r = Only(events);
        Assert.Equal("dangerous", r.Level);
        var e = r.Explanation![0];
        Assert.Equal(("login-after-failures", "operatore", 5), (e.Code, e.User, e.Count));
    }

    [Fact]
    public void A_login_from_an_unexpected_country_is_dangerous()
    {
        var r = Only([Login(0, "203.0.113.45", "deploy")], geo: new FixedGeo("BR"));

        Assert.Equal("dangerous", r.Level);
        var e = r.Explanation![0];
        Assert.Equal(("login-unexpected-country", "deploy", "BR"), (e.Code, e.User, e.Country));
    }

    [Fact]
    public void Activity_inside_the_host_is_dangerous()
    {
        var events = new List<LogEvent>
        {
            Fail(0, "203.0.113.46"),
            new(T0.AddMinutes(5), LogEventKind.HostAlert, LogOrigin.Falco, "203.0.113.46", Rule: "Read sensitive file untrusted", Priority: 2,
                User: "root", Path: "/etc/shadow", Command: "cat /etc/shadow", LinkedBy: "ssh-session"),
        };

        var r = Only(events);
        Assert.Equal("dangerous", r.Level);
        Assert.Equal(("host-activity", 1), (r.Explanation![0].Code, r.Explanation[0].Count));
    }

    [Fact]
    public void The_host_calling_a_controller_is_dangerous()
    {
        var events = new List<LogEvent>
        {
            new(T0, LogEventKind.IdsAlert, LogOrigin.Suricata, "203.0.113.47", Rule: "ET MALWARE Possible Cobalt Strike Beacon", Detail: "A Network Trojan was detected",
                Priority: 1, Outbound: true),
        };

        var r = Only(events);
        Assert.Equal("dangerous", r.Level);
        Assert.Equal("c2", r.Explanation![0].Code);
    }

    [Fact]
    public void At_most_two_explanations_most_important_first()
    {
        var events = Enumerable.Range(0, 30).Select(i => Web(i * 0.1, "203.0.113.48", "/.env", 404, "env-file"))
            .Concat(Enumerable.Range(0, 20).Select(i => Block(i * 0.1, "203.0.113.48", 1000 + i)))
            .Append(Web(5, "203.0.113.48", "/shell.php?cmd=;wget%20x", 200, "command-injection"))
            .Append(new LogEvent(T0.AddMinutes(6), LogEventKind.Ban, LogOrigin.Fail2ban, "203.0.113.48", Jail: "nginx-botsearch"));

        var r = Only(events);
        Assert.Equal("dangerous", r.Level);
        Assert.Equal(2, r.Explanation!.Count);
        Assert.Equal("exploit-succeeded", r.Explanation[0].Code);
    }

    [Fact]
    public void Reports_are_ordered_dangerous_then_targeted_then_noise()
    {
        var events = new List<LogEvent>();
        events.AddRange(Enumerable.Range(0, 40).Select(i => Web(i * 0.1, "203.0.113.60", "/.git/config", 404, "git-repository")));
        events.AddRange(Enumerable.Range(0, 30).Select(i => Block(i * 0.1, "203.0.113.61", 20 + i)));
        events.Add(Web(1, "203.0.113.62", "/.env", 200, "env-file"));

        var levels = Analyzer().Reports(events.OrderBy(e => e.Time).ToList(), []).Select(r => (r.Ip, r.Level)).ToList();
        Assert.Equal([("203.0.113.62", "dangerous"), ("203.0.113.60", "targeted"), ("203.0.113.61", "noise")], levels);
    }

    // ---- summary, map, minLevel ----

    private static IntrusionQueries Queries(IEnumerable<LogEvent> events) =>
        new(new EventListSource(new HostInfo("server-01", false), 7, [], events.OrderBy(e => e.Time).ToList()), new FixedGeo("CN"), new IntrusionPolicy());

    private static List<LogEvent> MixedDay()
    {
        var events = new List<LogEvent>();
        for (var n = 1; n <= 5; n++)
            events.AddRange(Enumerable.Range(0, 10).Select(i => Block(n * 10 + i * 0.1, $"198.51.100.{n}", 20 + i)));
        events.Add(Web(30, "198.51.100.9", "/.env", 404, "env-file"));
        events.AddRange(Enumerable.Range(0, 25).Select(i => Fail(60 + i * 0.2, "203.0.113.70")));
        events.Add(Web(90, "203.0.113.71", "/.env", 200, "env-file"));
        return events;
    }

    [Fact]
    public void The_summary_counts_the_levels_and_sums_up_the_noise()
    {
        var summary = Queries(MixedDay()).Summary(Now, new Period(T0, Now), 100);

        Assert.Equal(new LevelCounts(1, 1, 6), summary.ByLevel);
        Assert.Equal(new NoiseSummary(6, 50, 1, 0), summary.NoiseSummary);
        // Nothing is hidden by default: every level is in the attackers, the map and the totals.
        Assert.Equal(8, summary.TopAttackers.Count);
        Assert.Equal(8, summary.MapPoints.Count);
        Assert.Equal(8, summary.Totals.Addresses);
        Assert.Equal("dangerous", summary.MapPoints[0].Level);
        Assert.Equal("noise", summary.MapPoints[^1].Level);
    }

    [Fact]
    public void MinLevel_leaves_the_noise_out_of_the_attackers_and_the_map_but_not_out_of_the_totals()
    {
        var q = Queries(MixedDay());
        var summary = q.Summary(Now, new Period(T0, Now), 100, ThreatLevel.Targeted);

        Assert.Equal(["203.0.113.71", "203.0.113.70"], summary.TopAttackers.Select(r => r.Ip));
        Assert.Equal(2, summary.MapPoints.Count);
        Assert.Equal(8, summary.Totals.Addresses);
        Assert.Equal(new LevelCounts(1, 1, 6), summary.ByLevel);

        Assert.Equal(["203.0.113.71"], q.Summary(Now, new Period(T0, Now), 100, ThreatLevel.Dangerous).TopAttackers.Select(r => r.Ip));

        var attempts = q.Attempts(Now, new Period(T0, Now), null, null, null, 100, ThreatLevel.Targeted);
        Assert.Equal(2, attempts.Addresses);
        Assert.Equal(new LevelCounts(1, 1, 6), attempts.ByLevel);
        Assert.Equal(8, q.Attempts(Now, new Period(T0, Now), null, null, null, 100).Addresses);
    }

    [Theory]
    [InlineData("noise", ThreatLevel.Noise)]
    [InlineData("Targeted", ThreatLevel.Targeted)]
    [InlineData(" DANGEROUS ", ThreatLevel.Dangerous)]
    public void A_level_is_read_from_its_name(string text, ThreatLevel expected) => Assert.Equal(expected, ThreatLevels.Parse(text));

    [Theory]
    [InlineData("")]
    [InlineData(null)]
    [InlineData("high")]
    public void An_unknown_level_is_not_read(string? text) => Assert.Null(ThreatLevels.Parse(text));

    [Fact]
    public void The_path_of_an_explanation_is_listed_as_the_attackers_text() =>
        Assert.Contains("explanation[].path", UntrustedFields.Attacker.Fields);

    [Fact]
    public void The_rest_summary_keeps_every_level_and_the_tools_default_to_targeted()
    {
        Assert.Equal(ThreatLevel.Noise, Server.RestApi.MinLevel(null));
        Assert.Equal(ThreatLevel.Noise, Server.RestApi.MinLevel(" "));
        Assert.Equal(ThreatLevel.Dangerous, Server.RestApi.MinLevel("dangerous"));
        Assert.Null(Server.RestApi.MinLevel("high"));

        Assert.Equal(ThreatLevel.Targeted, Server.Tools.IntrusionTools.ParseLevel(""));
        Assert.Equal(ThreatLevel.Noise, Server.Tools.IntrusionTools.ParseLevel("noise"));
        Assert.Throws<ModelContextProtocol.McpException>(() => Server.Tools.IntrusionTools.ParseLevel("critical"));

        var rest = Server.RestApi.ForRest(Queries(MixedDay()).Summary(Now, new Period(T0, Now), 100), publicView: true);
        Assert.Equal(new LevelCounts(1, 1, 6), rest.ByLevel);
        Assert.Equal(8, rest.MapPoints.Count);
    }

    // ---- round 1: WAF successes, accepted logins, invariants, codes ----

    private static LogEvent Waf(double minute, string ip, string path, int status, string families, string method = "POST") =>
        new(T0.AddMinutes(minute), LogEventKind.WafAlert, LogOrigin.ModSecurity, ip, Method: method, Path: path, Status: status,
            Rule: "SQL Injection Attack Detected via libinjection", Detail: families, SignatureId: 942100, Score: 10);

    private static LogEvent KeyLogin(double minute, string ip, string user) =>
        new(T0.AddMinutes(minute), LogEventKind.AcceptedLogin, LogOrigin.Auth, ip, User: user, Port: 40000, Method: "publickey");

    [Fact]
    public void A_waf_exploit_answered_200_is_dangerous_and_answered_403_is_not()
    {
        var passed = Only([Waf(0, "203.0.113.80", "/login", 200, "sql-injection")]);
        Assert.Equal("dangerous", passed.Level);
        var e = passed.Explanation![0];
        Assert.Equal(("exploit-succeeded", "/login", 200), (e.Code, e.Path, e.Status));

        Assert.NotEqual("dangerous", Only([Waf(0, "203.0.113.81", "/login", 403, "sql-injection")]).Level);
    }

    [Theory]
    [InlineData("command-injection")]
    [InlineData("path-traversal")]
    [InlineData("java-injection")]
    [InlineData("xss,command-injection")]
    public void Every_exploit_family_the_waf_lets_through_is_dangerous(string families) =>
        Assert.Equal("dangerous", Only([Waf(0, "203.0.113.82", "/api", 200, families)]).Level);

    [Theory]
    [InlineData("scanner-agent")]
    [InlineData("xss")]
    [InlineData("protocol-violation")]
    public void A_waf_hit_that_is_not_an_exploit_answered_200_is_not_dangerous(string families) =>
        Assert.NotEqual("dangerous", Only([Waf(0, "203.0.113.83", "/wp-login.php", 200, families)]).Level);

    [Fact]
    public void A_successful_login_with_hostile_activity_is_never_noise()
    {
        // A key after two failures is not a guessed password, but the address that tried passwords got in.
        var r = Only([Fail(0, "203.0.113.84", "deploy"), Fail(1, "203.0.113.84", "deploy"), Web(2, "203.0.113.84", "/.env", 404, "env-file"),
            KeyLogin(3, "203.0.113.84", "deploy")]);

        Assert.Equal("targeted", r.Level);
        var e = r.Explanation![0];
        Assert.Equal(("login-accepted", "deploy", "publickey"), (e.Code, e.User, e.Method));
    }

    [Fact]
    public void A_successful_login_keeps_a_dangerous_address_dangerous()
    {
        var r = Only([Web(0, "203.0.113.85", "/.env", 200, "env-file"), KeyLogin(3, "203.0.113.85", "deploy")]);

        Assert.Equal("dangerous", r.Level);
        Assert.Contains(r.Explanation!, e => e.Code == "exploit-succeeded");
    }

    /// <summary>Noise of every kind, piled on an address: it must never pull a level down.</summary>
    private static IEnumerable<LogEvent> Background(string ip) =>
        Enumerable.Range(0, 30).Select(i => Block(i * 0.1, ip, 20 + i))
            .Append(Web(4, ip, "/.env", 404, "env-file"))
            .Append(Web(5, ip, "/x?id=1%20union%20select", 403, "sql-injection"));

    [Fact]
    public void An_address_with_a_ban_is_never_noise()
    {
        foreach (var jail in new[] { "sshd", "nginx-botsearch", "recidive" })
            Assert.Equal("targeted", Only(Background("203.0.113.86").Append(new LogEvent(T0.AddMinutes(6), LogEventKind.Ban, LogOrigin.Fail2ban, "203.0.113.86", Jail: jail))).Level);
        Assert.Equal("targeted", Only(Background("203.0.113.87").Append(
            new LogEvent(T0.AddMinutes(6), LogEventKind.CrowdsecDecision, LogOrigin.Crowdsec, "203.0.113.87", Rule: "crowdsecurity/ssh-bf", Detail: "4h ban"))).Level);
    }

    public static TheoryData<string> AlwaysDangerous => new() { "host-activity", "c2", "login-after-failures", "exploit-succeeded", "waf-succeeded" };

    [Theory]
    [MemberData(nameof(AlwaysDangerous))]
    public void What_got_through_is_always_dangerous_whatever_else_happened(string what)
    {
        const string ip = "203.0.113.88";
        var events = Background(ip).Append(new LogEvent(T0.AddMinutes(7), LogEventKind.Ban, LogOrigin.Fail2ban, ip, Jail: "sshd")).ToList();
        events.AddRange(what switch
        {
            "host-activity" => [new LogEvent(T0.AddMinutes(9), LogEventKind.HostAlert, LogOrigin.Falco, ip, Rule: "Drop and execute new binary in container",
                Priority: 1, LinkedBy: "web-exploit")],
            "c2" => [new LogEvent(T0.AddMinutes(9), LogEventKind.IdsAlert, LogOrigin.Suricata, ip, Rule: "ET CNC Known Command and Control", Detail: "A Network Trojan was detected",
                Priority: 1, Outbound: true)],
            "login-after-failures" => Enumerable.Range(0, 4).Select(i => Fail(10 + i, ip, "operatore")).Append(Login(15, ip, "operatore")),
            "exploit-succeeded" => [Web(9, ip, "/shell.php?cmd=;id", 200, "command-injection")],
            _ => [Waf(9, ip, "/search", 200, "sql-injection")],
        });

        var r = Only(events);
        Assert.Equal("dangerous", r.Level);
        Assert.Equal(what == "waf-succeeded" ? "exploit-succeeded" : what, r.Explanation![0].Code);
    }

    [Fact]
    public void Every_code_the_classifier_emits_is_one_the_page_knows()
    {
        IEnumerable<LogEvent>[] scenarios =
        [
            Background("203.0.113.90"),
            Enumerable.Range(0, 213).Select(i => Web(i * 0.2, "203.0.113.91", "/wp-login.php", 404, "wordpress")),
            Enumerable.Range(0, 12).Select(i => Fail(i * 0.5, "203.0.113.92")),
            [Fail(0, "203.0.113.93"), Fail(1, "203.0.113.93")],
            Enumerable.Range(0, 6).Select(i => Web(i * 20, "203.0.113.94", "/.env", 404, "env-file")),
            [Web(0, "203.0.113.95", "/cgi-bin/../../etc/passwd", 500, "path-traversal"), Web(1, "203.0.113.95", "/", 200, "scanner-agent")],
            [Web(0, "203.0.113.96", "/.env", 200, "env-file"), KeyLogin(1, "203.0.113.96", "deploy")],
            [Waf(0, "203.0.113.97", "/a", 403, "sql-injection")],
            [Web(0, "203.0.113.98", "/", 429, "rate-limited"), Web(1, "203.0.113.98", "/x", 404, WebProbeRulesInjection)],
            [new LogEvent(T0, LogEventKind.IdsAlert, LogOrigin.Suricata, "203.0.113.99", Rule: "ET SCAN Nmap", Detail: "Attempted Information Leak", Priority: 2)],
            [new LogEvent(T0, LogEventKind.IdsAlert, LogOrigin.Suricata, "203.0.113.100", Rule: "ET SCADA Modbus write", Protocol: "modbus", Priority: 2)],
            [new LogEvent(T0, LogEventKind.IdsAlert, LogOrigin.Suricata, "203.0.113.101", Rule: "ET DROP Dshield Block Listed Source", Priority: 2)],
            [new LogEvent(T0, LogEventKind.CrowdsecAlert, LogOrigin.Crowdsec, "203.0.113.102", Rule: "crowdsecurity/ssh-bf", Detail: "6 events over 3s"),
             new LogEvent(T0, LogEventKind.Found, LogOrigin.Fail2ban, "203.0.113.102", Jail: "postfix-sasl")],
        ];
        var events = scenarios.SelectMany(x => x)
            .Concat(Enumerable.Range(1, 10).SelectMany(i => new[] { Fail(i * 30, $"192.0.2.{i}", "scada"), Fail(i * 30 + 20, $"192.0.2.{i}", "scada") }))
            .OrderBy(e => e.Time).ToList();

        var emitted = Analyzer(geo: new FixedGeo("BR")).Reports(events, []).SelectMany(r => r.Explanation!).Select(e => e.Code).Distinct().ToList();
        Assert.True(emitted.Count >= 15, string.Join(", ", emitted));
        Assert.All(emitted, code => Assert.Contains(code, ThreatClassifier.Codes));
    }

    private const string WebProbeRulesInjection = Parsing.WebProbeRules.PromptInjectionRule;

    // ---- real data: scans are noise even when CrowdSec bans them, info alerts are not C2, a redirect is not a path ----

    private static LogEvent Crowdsec(double minute, string ip, string scenario, bool decision = false) => decision
        ? new(T0.AddMinutes(minute), LogEventKind.CrowdsecDecision, LogOrigin.Crowdsec, ip, Rule: scenario, Detail: "4h ban")
        : new(T0.AddMinutes(minute), LogEventKind.CrowdsecAlert, LogOrigin.Crowdsec, ip, Rule: scenario, Detail: "11 events over 2s");

    private static LogEvent Outbound(double minute, string ip, string signature, string category) =>
        new(T0.AddMinutes(minute), LogEventKind.IdsAlert, LogOrigin.Suricata, ip, Rule: signature, Detail: category, Priority: 2, Outbound: true, Protocol: "dns");

    [Theory]
    [InlineData("crowdsecurity/http-probing")]
    [InlineData("crowdsecurity/http-crawl-non_statics")]
    [InlineData("crowdsecurity/http-sensitive-files")]
    [InlineData("crowdsecurity/http-open-proxy")]
    [InlineData("crowdsecurity/http-bad-user-agent")]
    [InlineData("crowdsecurity/http-path-traversal-probing")]
    [InlineData("crowdsecurity/http-sqli-probing")]
    public void A_scanner_banned_by_crowdsec_for_a_scan_scenario_is_noise(string scenario)
    {
        var r = Only([
            Web(0, "203.0.113.110", "/.git/config", 404, "git-repository"),
            Web(1, "203.0.113.110", "/.env", 404, "env-file"),
            Crowdsec(2, "203.0.113.110", scenario),
            Crowdsec(2, "203.0.113.110", scenario, decision: true),
        ]);

        Assert.Equal("noise", r.Level);
        Assert.DoesNotContain(r.Explanation!, e => e.Code == "banned");
    }

    [Theory]
    [InlineData("crowdsecurity/ssh-bf")]
    [InlineData("crowdsecurity/ssh-slow-bf")]
    [InlineData("crowdsecurity/http-bf-wordpress_bf")]
    [InlineData("crowdsecurity/http-generic-bf")]
    [InlineData("crowdsecurity/http-cve-2021-41773")]
    [InlineData("crowdsecurity/vpatch-CVE-2023-22515")]
    [InlineData("crowdsecurity/http-backdoors-attempts")]
    public void A_crowdsec_brute_force_or_exploit_scenario_makes_an_address_targeted(string scenario)
    {
        var r = Only([Fail(0, "203.0.113.111"), Fail(1, "203.0.113.111"), Crowdsec(2, "203.0.113.111", scenario), Crowdsec(2, "203.0.113.111", scenario, decision: true)]);

        Assert.Equal("targeted", r.Level);
        Assert.Contains(r.Explanation!, e => e.Code == "banned" && e.Source == "crowdsec");
    }

    [Theory]
    [InlineData("ET INFO External IP Lookup Domain in DNS Lookup (ipwho .is)", "Potentially Bad Traffic")]
    [InlineData("ET INFO External IP Lookup Domain (ipify .org) in DNS Lookup", "Misc activity")]
    [InlineData("ET HUNTING curl User-Agent to Dotted Quad", "Potentially Bad Traffic")]
    [InlineData("ET INFO Suspicious Domain (*.icu) in TLS SNI", "Potentially Bad Traffic")]
    [InlineData("ET POLICY Observed DNS Query to .onion proxy Domain", "A Network Trojan was detected")]
    [InlineData("GPL INFO outbound something", "Misc activity")]
    public void An_outbound_info_alert_is_not_c2_and_not_an_attacker(string signature, string category)
    {
        var alert = Outbound(0, "198.51.100.120", signature, category);

        Assert.NotEqual(AttackType.CommandAndControl, AttackCatalog.FromIdsAlert(alert));
        // The address is where the host went, not someone attacking it: no report at all.
        Assert.Empty(Analyzer().Reports([alert], []));
        var summary = Queries([alert]).Summary(Now, new Period(T0, Now), 100);
        Assert.Equal(new LevelCounts(0, 0, 0), summary.ByLevel);
        Assert.DoesNotContain(summary.TopAttackers, r => r.Explanation!.Any(e => e.Code == "c2"));
    }

    [Fact]
    public void An_outbound_info_alert_does_not_raise_an_attacker_that_did_other_things()
    {
        var r = Only([Web(0, "198.51.100.121", "/.env", 404, "env-file"),
            Outbound(1, "198.51.100.121", "ET INFO External IP Lookup Domain (ipify .org) in DNS Lookup", "Misc activity")]);

        Assert.Equal("noise", r.Level);
        Assert.DoesNotContain(r.Explanation!, e => e.Code == "c2");
    }

    [Theory]
    [InlineData("ET MALWARE Cobalt Strike Beacon Observed", "Malware Command and Control Activity Detected")]
    [InlineData("ET CNC Feodo Tracker Reported CnC Server group 1", "A Network Trojan was detected")]
    [InlineData("ET TROJAN Possible Mirai Variant", "A Network Trojan was detected")]
    [InlineData("ThreatFox Botnet C2 traffic (ip:port)", "Malware Command and Control Activity Detected")]
    [InlineData("ET JA3 Hash - [Abuse.ch] Possible Dridex", "Unknown Traffic")]
    [InlineData("Custom rule", "Malware Command and Control Activity Detected")]
    public void An_outbound_malware_alert_is_c2_and_dangerous(string signature, string category)
    {
        var alert = Outbound(0, "198.51.100.122", signature, category);

        Assert.Equal(AttackType.CommandAndControl, AttackCatalog.FromIdsAlert(alert));
        var r = Only([alert]);
        Assert.Equal("dangerous", r.Level);
        Assert.Equal("c2", r.Explanation![0].Code);
    }

    [Theory]
    [InlineData("/.git/config", 301)]
    [InlineData("/.env", 302)]
    [InlineData("/setup.cgi", 301)]
    [InlineData("/.git/config", 403)]
    [InlineData("/x?id=1%20union%20select", 405)]
    public void A_redirect_or_a_refusal_is_not_a_path_that_exists(string path, int status) =>
        Assert.Equal("noise", Only([Web(0, "203.0.113.112", path, status, path.Contains("union") ? "sql-injection" : path.Contains(".git") ? "git-repository" : path.Contains(".env") ? "env-file" : "path-traversal")]).Level);

    [Theory]
    [InlineData(401)]
    [InlineData(500)]
    [InlineData(502)]
    public void Only_401_and_5xx_say_the_path_exists(int status)
    {
        var r = Only([Web(0, "203.0.113.113", "/.git/config", status, "git-repository")]);

        Assert.Equal("targeted", r.Level);
        Assert.Equal(("exploit-path-exists", status), (r.Explanation![0].Code, r.Explanation[0].Status));
    }

    private sealed class FixedGeo(string country) : IGeoLocator
    {
        public GeoLocation Locate(string ip) => new(GeoLocation.Public, country, country, "City", 10, 20);
        public string? Attribution => null;
    }
}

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
    public void A_blacklisted_address_is_targeted()
    {
        var events = new List<LogEvent>
        {
            Web(0, "203.0.113.25", "/.git/config", 404, "git-repository"),
            new(T0.AddMinutes(1), LogEventKind.CrowdsecAlert, LogOrigin.Crowdsec, "203.0.113.25", Rule: "crowdsecurity/http-probing", Detail: "11 events over 2s"),
        };

        var r = Only(events);
        Assert.Equal("targeted", r.Level);
        Assert.Contains(r.Explanation!, e => e.Code == "blacklisted" && e.Source == "crowdsec");
    }

    [Fact]
    public void A_known_malicious_source_from_the_ids_is_blacklisted()
    {
        var events = new List<LogEvent>
        {
            new(T0, LogEventKind.IdsAlert, LogOrigin.Suricata, "203.0.113.26", Rule: "ET DROP Dshield Block Listed Source", Detail: "Misc Attack", SignatureId: 2402000, Priority: 2),
        };

        var r = Only(events);
        Assert.Equal("targeted", r.Level);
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
        Assert.Equal("dangerous", Only(redirected).Level);
        Assert.Equal("targeted", Only(redirected, new IntrusionPolicy { SucceededStatusMax = 299 }).Level);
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

    private sealed class FixedGeo(string country) : IGeoLocator
    {
        public GeoLocation Locate(string ip) => new(GeoLocation.Public, country, country, "City", 10, 20);
        public string? Attribution => null;
    }
}

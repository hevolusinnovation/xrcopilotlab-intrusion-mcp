using System.Net;
using System.Text.Json;
using XrCopilotLab.Intrusion.Mcp.Core.Analysis;
using XrCopilotLab.Intrusion.Mcp.Core.Crowdsec;
using XrCopilotLab.Intrusion.Mcp.Core.Geo;
using XrCopilotLab.Intrusion.Mcp.Core.Investigation;
using XrCopilotLab.Intrusion.Mcp.Core.Queries;
using XrCopilotLab.Intrusion.Mcp.Core.Simulation;
using XrCopilotLab.Intrusion.Mcp.Core.Sources;
using XrCopilotLab.Intrusion.Mcp.Server.Crowdsec;
using Xunit;

namespace XrCopilotLab.Intrusion.Mcp.Core.Tests;

/// <summary>Who is behind an address: the network's owner, the actors, the dossier and the hand-decided block.</summary>
public class InvestigationTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 2, 18, 0, 0, TimeSpan.Zero);

    // ---- Phase 1: the network's owner ---------------------------------------------------------------------------

    [Fact]
    public void The_asn_file_gives_the_owner_its_kind_and_the_block_that_holds_the_address()
    {
        Assert.True(AsnRangeTable.TryParseDbIpAsnRow("203.0.113.0,203.0.113.255,64500,\"Example Cloud Hosting, Inc.\"", out var hosting));
        Assert.True(AsnRangeTable.TryParseDbIpAsnRow("198.51.100.0,198.51.100.127,15169,Google LLC", out var cloud));
        Assert.False(AsnRangeTable.TryParseDbIpAsnRow("not,a,row", out _));
        var table = new AsnRangeTable([hosting, cloud]);

        var a = table.Owner(IPAddress.Parse("203.0.113.77"))!.Value;
        Assert.Equal((64500, "Example Cloud Hosting, Inc.", NetworkKinds.Hosting, "203.0.113.0/24"), a);
        var b = table.Owner(IPAddress.Parse("198.51.100.5"))!.Value;
        Assert.Equal((NetworkKinds.Cloud, "198.51.100.0/25"), (b.Kind, b.Network));
        Assert.Null(table.Owner(IPAddress.Parse("198.51.100.200")));
    }

    [Theory]
    [InlineData("198.51.100.10", "198.51.100.10", "198.51.100.10/32")]      // one address
    [InlineData("198.51.100.0", "198.51.100.6", "198.51.100.0/30")]         // a range not aligned on its end
    [InlineData("198.51.100.5", "198.51.100.255", "198.51.100.5/32")]       // starts mid-block: only the address
    public void The_block_never_reaches_outside_the_owners_range(string start, string end, string expected)
    {
        var n = IpScope.ToNumber(IPAddress.Parse(start));
        Assert.Equal(expected, AsnRangeTable.Block(n, n, IpScope.ToNumber(IPAddress.Parse(end)), v6: false));
    }

    [Fact]
    public void An_ipv6_owner_gets_an_ipv6_block()
    {
        Assert.True(AsnRangeTable.TryParseDbIpAsnRow("2001:db8::,2001:db8:ffff:ffff:ffff:ffff:ffff:ffff,64501,Example Broadband", out var row));
        var o = new AsnRangeTable([row]).Owner(IPAddress.Parse("2001:db8::42"))!.Value;
        Assert.Equal(("2001:db8::/32", NetworkKinds.Isp), (o.Network, o.Kind));
    }

    [Theory]
    [InlineData(396982, "GOOGLE-CLOUD-PLATFORM", NetworkKinds.Cloud)]
    [InlineData(16509, "AMAZON-02", NetworkKinds.Cloud)]
    [InlineData(680, "Verein zur Foerderung eines Deutschen Forschungsnetzes e.V.", NetworkKinds.Research)]
    [InlineData(398324, "CENSYS-ARIN-01", NetworkKinds.Research)]
    [InlineData(47890, "UNMANAGED LTD", NetworkKinds.Hosting)]
    [InlineData(64999, "TECHOFF SRV LIMITED", NetworkKinds.Hosting)]
    [InlineData(48090, "TECHOFF SRV LIMITED", NetworkKinds.Hosting)]
    [InlineData(197769, "VPS Dedicated LLC", NetworkKinds.Hosting)]
    [InlineData(135089, "CHINANET-Guangzhou-Southbase-IDC", NetworkKinds.Hosting)]
    [InlineData(3269, "Telecom Italia S.p.A.", NetworkKinds.Isp)]
    public void Networks_are_classified_by_number_then_by_name(int asn, string name, string kind) =>
        Assert.Equal(kind, NetworkKinds.Classify(asn, name));

    [Fact]
    public void The_owner_is_added_on_top_of_the_city_and_named_in_the_attribution()
    {
        Assert.True(IpRangeGeoTable.TryParseDbIpCityRow("8.8.8.0,8.8.8.255,NA,US,California,\"Mountain View\",37.4223,-122.085", out var city));
        Assert.True(AsnRangeTable.TryParseDbIpAsnRow("8.8.8.0,8.8.8.255,15169,Google LLC", out var owner));
        var geo = new OwnerAwareGeo(new IpRangeGeoTable([city], "IP Geolocation by DB-IP"), new AsnRangeTable([owner]), "IP Geolocation by DB-IP");

        var l = geo.Locate("8.8.8.8");
        Assert.Equal(("Mountain View", 15169, "Google LLC", NetworkKinds.Cloud, "8.8.8.0/24"), (l.City, l.Asn, l.AsOrganization, l.NetworkKind, l.Network));
        Assert.Equal("IP Geolocation by DB-IP", geo.Attribution);
        Assert.Null(geo.Locate("192.168.1.1").Asn);
    }

    [Fact]
    public void The_lab_addresses_have_documentation_owners()
    {
        var l = new SyntheticGeo().Locate("203.0.113.7");
        Assert.InRange(l.Asn!.Value, 64496, 64511);   // RFC 5398
        Assert.StartsWith("Example ", l.AsOrganization);
        Assert.Equal("203.0.113.0/24", l.Network);
        Assert.NotNull(l.NetworkKind);
    }

    [Fact]
    public void Without_a_configured_path_the_asn_file_next_to_the_city_file_is_used()
    {
        // An upgrade keeps the customer's appsettings.Production.json, written before Geo:DbIpAsnLiteCsv existed.
        var dir = Directory.CreateTempSubdirectory();
        try
        {
            var city = Path.Combine(dir.FullName, "dbip-city-lite.csv.gz");
            var options = new XrCopilotLab.Intrusion.Mcp.Server.Sources.GeoOptions { DbIpCityLiteCsv = city };
            Assert.Null(XrCopilotLab.Intrusion.Mcp.Server.Sources.GeoDatabaseLoader.AsnPath(options));   // not downloaded yet

            var asn = Path.Combine(dir.FullName, "dbip-asn-lite.csv.gz");
            File.WriteAllText(asn, "");
            Assert.Equal(asn, XrCopilotLab.Intrusion.Mcp.Server.Sources.GeoDatabaseLoader.AsnPath(options));

            options.DbIpAsnLiteCsv = "/elsewhere/asn.csv";   // a configured path wins
            Assert.Equal("/elsewhere/asn.csv", XrCopilotLab.Intrusion.Mcp.Server.Sources.GeoDatabaseLoader.AsnPath(options));
            Assert.Null(XrCopilotLab.Intrusion.Mcp.Server.Sources.GeoDatabaseLoader.AsnPath(new()));
        }
        finally { dir.Delete(true); }
    }

    [Fact]
    public void Install_waits_for_a_slow_start_with_the_databases()
    {
        var script = File.ReadAllText(Repo("deploy/linux/install.sh"));
        Assert.Contains("for i in $(seq 1 180); do", script);
        Assert.Contains("waiting up to 3 minutes", script);
    }

    // ---- Phase 2: actors ----------------------------------------------------------------------------------------

    private static GeoLocation Owned(int asn, string org, string kind, string net) =>
        new(GeoLocation.Public, "JP", "Japan", "Tokyo", 35.6, 139.6, net, asn, org, kind);

    private static IpReport Report(string ip, GeoLocation loc, string level, int attempts = 10, string[]? probes = null, string[]? users = null) =>
        new(ip, loc, "High", ["WebVulnerabilityScan"], attempts, 0, false, [], (users ?? []).Select(u => new UserCount(u, 1)).ToList(), 0, 0, [],
            (probes ?? []).Select(p => new WebProbe(p, "WebVulnerabilityScan", 5, "/" + p)).ToList(), [], [], [], [], [],
            Now.AddHours(-3), Now.AddHours(-1), level);

    [Fact]
    public void Addresses_of_one_owner_with_the_same_probes_are_one_actor_with_the_same_tool()
    {
        var cloud = Owned(396982, "Example Cloud", NetworkKinds.Cloud, "203.0.113.0/24");
        var actors = ActorGrouper.Group([
            Report("203.0.113.6", cloud, ThreatLevels.Targeted, 213, ["env-file", "git-repository"]),
            Report("203.0.113.62", cloud, ThreatLevels.Targeted, 213, ["env-file", "git-repository"]),
            Report("198.51.100.9", Owned(64501, "Lone ISP", NetworkKinds.Isp, "198.51.100.0/24"), ThreatLevels.Noise, 1),
        ]);

        var a = Assert.Single(actors);
        Assert.Equal(("AS396982", 2, 426, true), (a.Id, a.Addresses, a.Attempts, a.SameTool));
        Assert.Equal(["web:env-file", "web:git-repository"], a.Traits);
    }

    [Fact]
    public void A_targeted_address_alone_is_an_actor_and_without_an_owner_the_24_groups()
    {
        var noOwner = new GeoLocation(GeoLocation.Public, "DE", "Germany");
        var actors = ActorGrouper.Group([
            Report("192.0.2.10", noOwner, ThreatLevels.Noise),
            Report("192.0.2.11", noOwner, ThreatLevels.Noise),
            Report("198.51.100.20", Owned(64502, "Example Hosting", NetworkKinds.Hosting, "198.51.100.0/24"), ThreatLevels.Dangerous, 3, users: ["root"]),
        ]);

        Assert.Equal(["AS64502", "net:192.0.2.0/24"], actors.Select(a => a.Id));   // dangerous first
        Assert.Equal(["user:root"], actors[0].Traits);
        Assert.False(actors[1].SameTool);
    }

    [Fact]
    public void The_simulated_summary_has_actors_and_says_from_when_it_has_data()
    {
        var q = new IntrusionQueries(new SimulatedLogSource(new SimulationOptions()), new SyntheticGeo(), new IntrusionPolicy());
        var s = q.Summary(Now, q.Resolve(Now, 24, null, null), 100);

        Assert.NotEmpty(s.Actors!);
        Assert.All(s.Actors!, a => Assert.StartsWith("AS", a.Id));
        Assert.NotNull(s.DataFrom);
        Assert.True(s.DataFrom >= s.Period.From);
        var actor = q.ActorOf(Now, q.Resolve(Now, 24, null, null), s.TopAttackers[0].Ip);
        Assert.Contains(s.TopAttackers[0].Ip, actor!.Ips);
    }

    // ---- Phases 3-4: outside answers and the dossier ---------------------------------------------------------

    [Fact]
    public void Rdap_gives_the_network_the_registrant_and_the_nested_abuse_contact()
    {
        const string json = """
        {"handle":"NET-203-0-113-0-1","name":"EXAMPLE-NET","country":"US","startAddress":"203.0.113.0","endAddress":"203.0.113.255",
         "cidr0_cidrs":[{"v4prefix":"203.0.113.0","length":24}],
         "entities":[{"roles":["registrant"],"vcardArray":["vcard",[["version",{},"text","4.0"],["fn",{},"text","Example Hosting\u0007 Ltd"]]],
           "entities":[{"roles":["abuse"],"vcardArray":["vcard",[["fn",{},"text","Abuse"],["email",{},"text","abuse@example.net"],["email",{},"text","not an email"]]]}]}]}
        """;
        var r = OutsideAnswers.Rdap(JsonDocument.Parse(json).RootElement, "RDAP test")!;

        Assert.Equal(("203.0.113.0/24", "EXAMPLE-NET", "US", "Example Hosting  Ltd"), (r.Network, r.Name, r.Country, r.Registrant));
        Assert.Equal(["abuse@example.net"], r.AbuseEmails);
    }

    [Fact]
    public void Reputation_answers_become_one_verdict_each()
    {
        var cti = OutsideAnswers.CrowdsecCti(JsonDocument.Parse("""{"reputation":"malicious","scores":{"overall":{"total":4}},"behaviors":[{"label":"HTTP Scan"}],"history":{"last_seen":"2026-12-01T10:00:00+00:00"}}""").RootElement, "203.0.113.6");
        Assert.Equal((ReputationVerdicts.Malicious, 4, "HTTP Scan"), (cti.Verdict, cti.Score, cti.Labels[0]));

        var abuse = OutsideAnswers.AbuseIpDb(JsonDocument.Parse("""{"data":{"abuseConfidenceScore":12,"totalReports":3,"usageType":"Data Center/Web Hosting/Transit","isWhitelisted":false}}""").RootElement, "203.0.113.6");
        Assert.Equal(ReputationVerdicts.Suspicious, abuse.Verdict);

        var grey = OutsideAnswers.GreyNoise(JsonDocument.Parse("""{"noise":true,"riot":false,"classification":"benign","name":"Censys"}""").RootElement, "203.0.113.6");
        Assert.Equal(ReputationVerdicts.Benign, grey.Verdict);
        Assert.Contains("Censys", grey.Labels);
    }

    private static IpDetailResult Detail(IpReport? report, bool trusted = false) =>
        new("lab-01", false, new Period(Now.AddDays(-7), Now), report, [], 3,
            [new TimelineEntry(Now.AddHours(-1), "WebRequest", "nginx", null, null, null, "GET", 443, "/.env\u001b[31m", 404, "env-file", null),
             new TimelineEntry(Now.AddHours(-2), "FailedLogin", "sshd", null, "root", 51000, null, 22, null, null, null, null)],
            null, trusted);

    private static RegistryInfo Registry => new("203.0.113.0/24", "EXAMPLE-NET", null, "US", "Example Hosting", ["abuse@example.net"], "RDAP test");

    [Fact]
    public void A_hosting_actor_that_keeps_coming_gets_the_abuse_report_and_the_network_block()
    {
        var loc = Owned(64502, "Example Hosting", NetworkKinds.Hosting, "203.0.113.0/24");
        var report = Report("203.0.113.6", loc, ThreatLevels.Targeted, 213, ["env-file"]);
        var actor = ActorGrouper.Group([report, report with { Ip = "203.0.113.62" }])[0];

        var inv = InvestigationBuilder.Build(Detail(report), "203.0.113.6", loc, actor, "host.example.net", Registry, [], ["reputation: none"], Now);

        Assert.Equal("hosting-customer", inv.Verdict.Code);
        Assert.Equal(["report-abuse", "block-network", "keep-evidence", "enable-reputation"], inv.Steps.Select(s => s.Id));
        Assert.Equal("sudo xrc-crowdsec block 203.0.113.0/24 --hours 168 --reason \"xrcopilotlab AS64502 WebVulnerabilityScan\"", inv.Steps[1].Command);
        Assert.Equal(["abuse@example.net"], inv.AbuseReport!.To);
        Assert.Contains("[OUR PUBLIC ADDRESS]", inv.AbuseReport.Body);
        Assert.Contains(inv.Evidence.Sha256, inv.AbuseReport.Body);
    }

    [Theory]
    [InlineData(NetworkKinds.Cloud, ThreatLevels.Targeted, "cloud-customer", "block-address", "--hours 168")]
    [InlineData(NetworkKinds.Isp, ThreatLevels.Targeted, "isp-subscriber", "block-address", "--hours 24")]
    [InlineData(NetworkKinds.Research, ThreatLevels.Targeted, "research-scanner", "nothing", null)]
    [InlineData(NetworkKinds.Hosting, ThreatLevels.Noise, "hosting-customer", "nothing", null)]
    public void The_verdict_and_the_block_depend_on_the_kind_of_network(string kind, string level, string verdict, string step, string? hours)
    {
        var loc = Owned(64500, "Example", kind, "203.0.113.0/24");
        var report = Report("203.0.113.6", loc, level);
        var inv = InvestigationBuilder.Build(Detail(report), "203.0.113.6", loc, null, null, null, [], [], Now);

        Assert.Equal(verdict, inv.Verdict.Code);
        Assert.Equal(step, inv.Steps[0].Id);
        if (hours is not null) Assert.Contains(hours, inv.Steps[0].Command);
        Assert.Null(inv.AbuseReport);   // no registry: no abuse address
    }

    [Fact]
    public void Something_that_got_through_adds_the_complaint_and_a_trusted_address_gets_nothing()
    {
        var loc = Owned(64500, "Example", NetworkKinds.Isp, "203.0.113.0/24");
        var dangerous = InvestigationBuilder.Build(Detail(Report("203.0.113.6", loc, ThreatLevels.Dangerous)), "203.0.113.6", loc, null, null, Registry, [], [], Now);
        Assert.Contains(dangerous.Steps, s => s.Id == "file-complaint");

        var trusted = InvestigationBuilder.Build(Detail(null, trusted: true), "203.0.113.10", loc, null, null, null, [], [], Now);
        Assert.Equal(("trusted", "nothing"), (trusted.Verdict.Code, Assert.Single(trusted.Steps).Id));
    }

    [Fact]
    public void A_benign_reputation_turns_an_unknown_network_into_a_scanner()
    {
        var loc = Owned(64500, "Example", NetworkKinds.Hosting, "203.0.113.0/24");
        var benign = new ReputationEntry("greynoise", ReputationVerdicts.Benign, null, "scans the whole internet", ["Censys"], null, "https://viz.greynoise.io/ip/x");
        var inv = InvestigationBuilder.Build(Detail(Report("203.0.113.6", loc, ThreatLevels.Targeted)), "203.0.113.6", loc, null, null, null, [benign], [], Now);
        Assert.Equal("research-scanner", inv.Verdict.Code);
    }

    [Fact]
    public void The_evidence_is_ordered_cleaned_and_hashed_the_same_way_every_time()
    {
        var a = InvestigationBuilder.BuildEvidence(Detail(null), Now);
        var b = InvestigationBuilder.BuildEvidence(Detail(null), Now.AddHours(1));

        Assert.Equal(a.Sha256, b.Sha256);
        Assert.Equal(64, a.Sha256.Length);
        Assert.StartsWith("2026-12-02T16:00:00Z sshd FailedLogin user=root", a.Lines[0]);   // oldest first, UTC
        Assert.DoesNotContain(a.Lines, l => l.Any(char.IsControl));
    }

    [Fact]
    public void The_reason_on_the_command_line_cannot_carry_shell_text()
    {
        var loc = Owned(64500, "Example", NetworkKinds.Cloud, "203.0.113.0/24");
        var reason = InvestigationBuilder.Reason(loc, Report("203.0.113.6", loc, ThreatLevels.Targeted) with { AttackTypes = ["a\"; rm -rf / #", "$(id)`x`"] });
        Assert.DoesNotContain(reason, c => c is '"' or ';' or '$' or '`' or '/' or '#' or '(');
    }

    // ---- Phase 5: the block a person decides --------------------------------------------------------------------

    private static readonly string[] Trusted = ["127.0.0.0/8", "::1", "203.0.113.10", "10.88.0.0/24", "192.168.10.0/24"];

    [Theory]
    [InlineData("198.51.100.7", null, "198.51.100.7")]
    [InlineData("198.51.100.77/24", null, "198.51.100.0/24")]
    [InlineData("198.0.0.0/15", "too wide", "")]
    [InlineData("203.0.113.0/24", "holds the trusted entry 203.0.113.10", "")]
    [InlineData("203.0.113.10", "holds the trusted entry", "")]
    [InlineData("192.168.10.5", "private", "")]
    [InlineData("10.0.0.0/16", "private", "")]
    [InlineData("not-an-ip", "is not an IPv4", "")]
    [InlineData("2001:db8::/32", null, "2001:db8::/32")]
    [InlineData("2001:db8::/31", "no wider than", "")]
    public void A_block_is_refused_when_too_wide_private_or_holding_a_trusted_address(string target, string? refused, string normalized)
    {
        var why = BlockTarget.Check(target, Trusted, out var n);
        if (refused is null) { Assert.Null(why); Assert.Equal(normalized, n); }
        else Assert.Contains(refused, why);
    }

    [Fact]
    public void The_command_checks_a_block_against_site_env_and_exits_3_when_refused()
    {
        var dir = Directory.CreateTempSubdirectory();
        try
        {
            var site = Path.Combine(dir.FullName, "site.env");
            File.WriteAllLines(site, ["Site__TrustedSources__0=203.0.113.10"]);
            var none = Path.Combine(dir.FullName, "none.env");

            var ok = new StringWriter();
            Assert.Equal(0, CrowdsecCommand.Run(["check-block", "198.51.100.77/24", "--site-env", site, "--vpn-env", none], ok, TextWriter.Null));
            Assert.Equal("198.51.100.0/24", ok.ToString().Trim());

            var error = new StringWriter();
            Assert.Equal(3, CrowdsecCommand.Run(["check-block", "203.0.113.0/24", "--site-env", site, "--vpn-env", none], TextWriter.Null, error));
            Assert.Contains("203.0.113.10", error.ToString());
        }
        finally { dir.Delete(true); }
    }

    [Fact]
    public void The_block_script_checks_the_target_with_the_binary_and_limits_hours_and_reason()
    {
        var script = File.ReadAllText(Repo("deploy/linux/xrc-crowdsec"));
        Assert.Contains("\"$BIN\" crowdsec check-block \"$target\"", script);
        Assert.Contains("(( hours >= 1 && hours <= 720 ))", script);
        Assert.Contains("tr -cd 'A-Za-z0-9 ._-'", script);
        Assert.Contains("--duration \"${hours}h\"", script);
    }

    private static string Repo(string relative)
    {
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir is not null; dir = dir.Parent)
            if (File.Exists(Path.Combine(dir.FullName, relative))) return Path.Combine(dir.FullName, relative);
        throw new FileNotFoundException(relative);
    }
}

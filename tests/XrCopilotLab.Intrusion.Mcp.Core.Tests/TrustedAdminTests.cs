using XrCopilotLab.Intrusion.Mcp.Core.Analysis;
using XrCopilotLab.Intrusion.Mcp.Core.Audit;
using XrCopilotLab.Intrusion.Mcp.Core.Geo;
using XrCopilotLab.Intrusion.Mcp.Core.Guard;
using XrCopilotLab.Intrusion.Mcp.Core.Models;
using XrCopilotLab.Intrusion.Mcp.Core.Queries;
using XrCopilotLab.Intrusion.Mcp.Core.Sources;
using XrCopilotLab.Intrusion.Mcp.Server.Sources;
using Xunit;

namespace XrCopilotLab.Intrusion.Mcp.Core.Tests;

/// <summary>Trusted sources (the office, the administrators' VPN), SSH intrusion only with a password, and the files and
/// maintenance windows of the toolkit's own install.</summary>
public class TrustedAdminTests
{
    private static readonly DateTimeOffset T0 = new(2026, 11, 30, 9, 0, 0, TimeSpan.Zero);
    private static readonly DateTimeOffset Now = T0.AddHours(6);

    private const string Office = "203.0.113.10";
    private const string AdminMac = "192.168.77.20";
    private const string Attacker = "203.0.113.66";

    private static readonly TrustedNetworks Trusted = TrustedNetworks.Parse(["203.0.113.10", "10.88.0.0/24", "192.168.77.0/24"]);

    // ---- Trusted networks ----

    [Theory]
    [InlineData("203.0.113.10", "203.0.113.10", true)]
    [InlineData("203.0.113.10", "203.0.113.11", false)]
    [InlineData("10.88.0.0/24", "10.88.0.200", true)]
    [InlineData("10.88.0.0/24", "10.88.1.1", false)]
    [InlineData("192.168.77.20/24", "192.168.77.5", true)]
    [InlineData("2001:db8:1::/48", "2001:db8:1:ff::7", true)]
    [InlineData("2001:db8:1::/48", "2001:db8:2::7", false)]
    [InlineData("2001:db8::10", "2001:db8::10", true)]
    [InlineData("203.0.113.10", "::ffff:203.0.113.10", true)]
    [InlineData("10.88.0.0/24", "2001:db8::1", false)]
    [InlineData("10.88.0.0/24", "", false)]
    [InlineData("10.88.0.0/24", "not-an-ip", false)]
    [InlineData("10.0.0.0/8", "10.200.1.1", true)]
    [InlineData("2001:db8::/32", "2001:db8:ffff::1", true)]
    [InlineData("::ffff:203.0.113.10", "203.0.113.10", true)]
    public void A_trusted_network_holds_its_addresses_and_no_others(string network, string ip, bool expected) =>
        Assert.Equal(expected, TrustedNetworks.Parse([network]).Contains(ip));

    [Theory]
    [InlineData("203.0.113")]
    [InlineData("10.0.0.0/33")]
    [InlineData("2001:db8::/129")]
    [InlineData("10.0.0.0/-1")]
    [InlineData("10.0.0.0/abc")]
    [InlineData("office")]
    [InlineData("10.0.0.1 10.0.0.2")]
    [InlineData("10.0.0.0/24/8")]
    // Wider than a /8 (IPv4) or a /32 (IPv6): that is not "the office", it is a good part of the internet.
    [InlineData("0.0.0.0/0")]
    [InlineData("10.0.0.0/7")]
    [InlineData("::/0")]
    [InlineData("2001:db8::/31")]
    // An IPv4 address written as IPv6 is taken alone, never with a prefix (install.sh says the same).
    [InlineData("::ffff:203.0.113.10/120")]
    [InlineData("::ffff:cb00:710a/120")]
    [InlineData("::203.0.113.10/120")]
    public void An_entry_that_is_not_an_address_or_a_network_is_refused(string entry)
    {
        Assert.False(TrustedNetworks.TryParseEntry(entry, out _));
        var ex = Assert.Throws<FormatException>(() => TrustedNetworks.Parse(["10.88.0.0/24", entry]));
        Assert.Contains(entry, ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void No_trusted_sources_trust_nobody()
    {
        Assert.True(TrustedNetworks.Parse(null).IsEmpty);
        Assert.True(TrustedNetworks.Parse(["", "  "]).IsEmpty);
        Assert.False(TrustedNetworks.None.Contains(Office));
    }

    // ---- The administrators' day, as a real server saw it ----

    private static LogEvent Ev(int minute, LogEventKind kind, LogOrigin origin, string ip) => new(T0.AddMinutes(minute), kind, origin, ip);

    private static LogEvent Login(int minute, string ip, string user, string method) =>
        new(T0.AddMinutes(minute), LogEventKind.AcceptedLogin, LogOrigin.Auth, ip, User: user, Port: 40000, Method: method);

    private static LogEvent Fail(int minute, string ip, string user) =>
        new(T0.AddMinutes(minute), LogEventKind.FailedLogin, LogOrigin.Auth, ip, User: user, Port: 40000, Method: "password");

    private static LogEvent Block(int minute, string ip, int port) =>
        new(T0.AddMinutes(minute), LogEventKind.FirewallBlock, LogOrigin.Firewall, ip, TargetPort: port, Protocol: "TCP");

    private static LogEvent SshScan(int minute, string ip) =>
        new(T0.AddMinutes(minute), LogEventKind.IdsAlert, LogOrigin.Suricata, ip, Rule: "ET SCAN Potential SSH Scan", Detail: "Attempted Information Leak",
            SignatureId: 2001219, Priority: 2);

    private static LogEvent Web401(int minute, string ip) =>
        new(T0.AddMinutes(minute), LogEventKind.WebRequest, LogOrigin.WebAccess, ip, Method: "GET", Path: "/api/summary", Status: 401, Rule: "auth-failure");

    private static LogEvent Falco(int minute, string rule, string tag, string user, string command, string? path = null, string ip = "", int priority = 2,
        string? linkedBy = null, string? parent = null) =>
        new(T0.AddMinutes(minute), LogEventKind.HostAlert, LogOrigin.Falco, ip, User: user, Rule: rule, Detail: $"host,{tag}", Priority: priority,
            Command: command, Parent: parent, Path: path, LinkedBy: linkedBy, LoginUser: true);

    private static List<LogEvent> AdminDay()
    {
        var events = new List<LogEvent>();
        for (var i = 0; i < 165; i++) events.Add(Login(i, i % 2 == 0 ? Office : AdminMac, "admin", "publickey"));
        for (var p = 0; p < 12; p++) events.Add(Block(170 + p, Office, 8000 + p));
        events.Add(SshScan(171, Office));
        events.Add(SshScan(172, AdminMac));
        for (var i = 0; i < 6; i++) events.Add(Web401(180 + i, AdminMac));
        events.Add(Fail(186, Office, "admin"));
        events.Add(new(T0.AddMinutes(187), LogEventKind.Ban, LogOrigin.Fail2ban, Office, Jail: "nginx-http-auth"));
        events.Add(Falco(190, "XRC Account created or changed", "mitre_persistence", "admin", "useradd --system vpn"));
        // And a real attacker the same day.
        for (var i = 0; i < 8; i++) events.Add(Fail(200 + i, Attacker, "root"));
        for (var p = 0; p < 11; p++) events.Add(Block(210 + p, Attacker, 100 + p));
        return events.OrderBy(e => e.Time).ToList();
    }

    private static IntrusionQueries Queries(IEnumerable<LogEvent> events, TrustedNetworks? trusted = null, IToolkitRecords? records = null) =>
        new(new EventListSource(new HostInfo("server-01", false), 7, [], events.OrderBy(e => e.Time).ToList()), new PlacedGeo(), new IntrusionPolicy(),
            trusted ?? Trusted, records);

    [Fact]
    public void Trusted_sources_are_not_attackers_nor_on_the_map_nor_in_the_totals()
    {
        var summary = Queries(AdminDay()).Summary(Now, new Period(T0, Now), 100);

        var attacker = Assert.Single(summary.TopAttackers);
        Assert.Equal(Attacker, attacker.Ip);
        Assert.Equal([Attacker], summary.MapPoints.Select(p => p.Ip));
        Assert.Equal(1, summary.Totals.Addresses);
        Assert.Equal(attacker.Attempts, summary.Totals.Attempts);
        Assert.Equal(11, summary.Totals.FirewallBlocks);
        Assert.Equal(0, summary.Totals.IdsAlerts);
        Assert.Equal(0, summary.Totals.WebAttackRequests);
        Assert.DoesNotContain(summary.TopTargetedPorts, p => p.Port >= 8000);
        Assert.DoesNotContain(summary.ByAttackType, t => t.Type is nameof(AttackType.WebLoginBruteForce) or nameof(AttackType.Persistence));
        Assert.Empty(summary.SuspiciousLogins);
        // A ban is a ban: fail2ban really keeps the office out, and the page says so.
        Assert.Equal(1, summary.Totals.Bans);
        Assert.Equal(1, summary.Totals.CurrentlyBanned);
    }

    [Fact]
    public void What_trusted_sources_did_is_listed_apart_as_administration()
    {
        var summary = Queries(AdminDay()).Summary(Now, new Period(T0, Now), 100);

        var admin = summary.AdminActivity!.ToDictionary(a => a.Ip);
        Assert.Equal([AdminMac, Office], summary.AdminActivity!.Select(a => a.Ip).Order(StringComparer.Ordinal));
        var office = admin[Office];
        Assert.Equal((83, 1, 12, 1, 0, 0), (office.SshLogins, office.SshFailures, office.FirewallBlocks, office.IdsAlerts, office.WafAlerts, office.WebAuthFailures));
        Assert.Equal(T0.AddMinutes(190), office.LastSeen);
        var mac = admin[AdminMac];
        Assert.Equal((82, 0, 0, 1, 6), (mac.SshLogins, mac.SshFailures, mac.FirewallBlocks, mac.IdsAlerts, mac.WebAuthFailures));
        Assert.Equal(1, office.HostAlerts + mac.HostAlerts);
    }

    [Fact]
    public void Without_trusted_sources_the_administrators_look_like_attackers_as_before()
    {
        var summary = Queries(AdminDay(), TrustedNetworks.None).Summary(Now, new Period(T0, Now), 100);
        Assert.Contains(summary.TopAttackers, r => r.Ip == Office);
        Assert.Empty(summary.AdminActivity!);
    }

    [Fact]
    public void An_alert_in_a_trusted_session_is_an_admin_session_kept_in_the_host_alerts()
    {
        var events = new List<LogEvent>
        {
            Login(0, Office, "admin", "publickey"),
            Falco(5, "Read sensitive file untrusted", "mitre_credential_access", "admin", "cat /etc/sudoers.d/xrcopilotlab-vpn", "/etc/sudoers.d/xrcopilotlab-vpn"),
            // A process of the SSH session already carries the client's address (SSH_CLIENT).
            Falco(6, "XRC Account created or changed", "mitre_persistence", "admin", "usermod -aG vpn-admin admin", ip: AdminMac, linkedBy: "ssh-session"),
        };

        var linked = HostAlertLinker.Link(events, Trusted).Where(e => e.Kind == LogEventKind.HostAlert).ToList();
        Assert.Equal([(Office, "admin-session"), (AdminMac, "admin-session")], linked.Select(e => (e.SourceIp, e.LinkedBy)));

        var summary = Queries(events).Summary(Now, new Period(T0, Now), 100);
        Assert.Equal(2, summary.HostAlerts.Count);
        Assert.All(summary.HostAlerts, a => Assert.Equal("admin-session", a.LinkedBy));
        Assert.Empty(summary.TopAttackers);
        var posture = PostureChecks.Evaluate(Facts(), summary);
        Assert.DoesNotContain(posture, f => f.Id == "incident-ssh-login");
    }

    [Fact]
    public void The_same_session_from_an_untrusted_address_is_still_an_ssh_session()
    {
        var events = new List<LogEvent>
        {
            Login(0, Attacker, "admin", "publickey"),
            Falco(5, "Read sensitive file untrusted", "mitre_credential_access", "admin", "cat /etc/shadow", "/etc/shadow"),
        };
        var alert = HostAlertLinker.Link(events, Trusted).Single(e => e.Kind == LogEventKind.HostAlert);
        Assert.Equal((Attacker, "ssh-session"), (alert.SourceIp, alert.LinkedBy));
        Assert.Contains(PostureChecks.Evaluate(Facts(), Queries(events).Summary(Now, new Period(T0, Now), 100)), f => f.Id == "incident-ssh-login");
    }

    [Fact]
    public void The_detail_of_a_trusted_address_says_it_is_trusted()
    {
        var detail = Queries(AdminDay()).IpDetail(Now, new Period(T0, Now), Office);
        Assert.True(detail.Trusted);
        Assert.Null(detail.Report);
        Assert.NotEmpty(detail.Timeline);
        Assert.False(Queries(AdminDay()).IpDetail(Now, new Period(T0, Now), Attacker).Trusted);
    }

    // ---- SSH intrusion only with a password ----

    [Theory]
    [InlineData("publickey", false)]
    [InlineData("password", true)]
    [InlineData("keyboard-interactive/pam", true)]
    public void A_login_after_failures_is_an_intrusion_only_with_a_password(string method, bool intrusion)
    {
        var events = new List<LogEvent>();
        for (var i = 0; i < 5; i++) events.Add(Fail(i, Attacker, "operatore"));
        events.Add(Login(10, Attacker, "operatore", method));

        var summary = Queries(events, TrustedNetworks.None).Summary(Now, new Period(T0, Now), 100);
        var report = Assert.Single(summary.TopAttackers);
        Assert.Equal(intrusion, report.AttackTypes.Contains(nameof(AttackType.LoginAfterFailures)));
        Assert.Equal(intrusion, summary.SuspiciousLogins.Any(s => s.Reason == "after-failures"));
        Assert.Equal(intrusion, PostureChecks.Evaluate(Facts(), summary).Any(f => f.Id == "incident-ssh-login"));
        // Five failed passwords are brute force in any case.
        Assert.Contains(nameof(AttackType.SshBruteForce), report.AttackTypes);
    }

    // ---- Maintenance windows ----

    [Fact]
    public void A_window_runs_from_start_to_end_with_two_minutes_either_side()
    {
        var windows = MaintenanceWindows.Parse("""
            start 2026-11-30T10:00:00Z 1.4.0
            end 2026-11-30T10:20:00Z 1.4.0
            """);
        Assert.False(windows.Contains(Utc(9, 57)));
        Assert.True(windows.Contains(Utc(9, 58)));
        Assert.True(windows.Contains(Utc(10, 10)));
        Assert.True(windows.Contains(Utc(10, 22)));
        Assert.False(windows.Contains(Utc(10, 23)));
    }

    [Fact]
    public void A_start_with_no_end_lasts_at_most_an_hour()
    {
        var windows = MaintenanceWindows.Parse("start 2026-11-30T10:00:00Z 1.4.0\n");
        Assert.True(windows.Contains(Utc(10, 59)));
        Assert.True(windows.Contains(Utc(11, 2)));
        Assert.False(windows.Contains(Utc(11, 3)));

        // An aborted install followed by another: the first one ends where the second starts, at most.
        var twice = MaintenanceWindows.Parse("start 2026-11-30T10:00:00Z 1.4.0\nstart 2026-11-30T14:00:00Z 1.4.1\nend 2026-11-30T14:10:00Z 1.4.1\n");
        Assert.False(twice.Contains(Utc(12, 0)));
        Assert.True(twice.Contains(Utc(14, 5)));
    }

    [Fact]
    public void Broken_lines_and_ends_without_a_start_open_no_window()
    {
        var windows = MaintenanceWindows.Parse("end 2026-11-30T09:00:00Z 1.4.0\ngarbage\nstart yesterday 1.4.0\nstart\n");
        Assert.False(windows.Contains(Utc(9, 0)));
        Assert.False(windows.Contains(Utc(10, 0)));
        Assert.False(MaintenanceWindows.None.Contains(Utc(10, 0)));
    }

    private static DateTimeOffset Utc(int hour, int minute) => new(2026, 11, 30, hour, minute, 0, TimeSpan.Zero);

    private static readonly IToolkitRecords InstallAt10 = new FixedRecords(
        MaintenanceWindows.Parse("start 2026-11-30T10:00:00Z 1.4.0\nend 2026-11-30T10:20:00Z 1.4.0\n"), ManagedFiles.None);

    [Fact]
    public void Account_sudoers_and_unit_alerts_of_the_installer_in_an_admin_session_are_the_toolkits_maintenance()
    {
        var events = new List<LogEvent>
        {
            Login(55, Office, "admin", "publickey"),
            // No file: an account changed, by useradd started by the installer.
            Falco(65, "XRC Account created or changed", "mitre_persistence", "admin", "useradd --system xrcopilot-intrusion", parent: "install.sh < sudo < bash < sshd"),
            Falco(66, "Read sensitive file untrusted", "mitre_credential_access", "admin", "visudo -cqf /etc/sudoers.d/xrcopilotlab-vpn.tmp",
                "/etc/sudoers.d/xrcopilotlab-vpn.tmp", parent: "install.sh < sudo"),
            Falco(66, "Write below etc", "mitre_persistence", "admin", "install.sh --with audit", "/etc/systemd/system/xrcopilotlab-audit.service",
                parent: "sudo < bash"),
            // Not account, sudoers or persistence: an alert like any other, even during the install.
            Falco(67, "Run shell untrusted", "mitre_execution", "admin", "sh -c id", parent: "install.sh"),
            // The administrator reading the shadow file by hand: not the installer's process.
            Falco(68, "Read sensitive file untrusted", "mitre_credential_access", "admin", "cat /etc/shadow", "/etc/shadow", parent: "sudo < bash"),
            // A key added: not a path the installer writes.
            Falco(69, "XRC SSH authorized keys changed", "mitre_persistence", "admin", "tee -a /root/.ssh/authorized_keys", "/root/.ssh/authorized_keys",
                parent: "install.sh"),
            // After the window: an alert like any other.
            Falco(90, "XRC Account created or changed", "mitre_persistence", "admin", "useradd backdoor", parent: "install.sh"),
        };

        var linked = HostAlertLinker.Link(events, Trusted, InstallAt10.Maintenance()).Where(e => e.Kind == LogEventKind.HostAlert).ToList();
        Assert.All(linked, e => Assert.Equal("admin-session", e.LinkedBy));
        Assert.Equal([true, true, true, false, false, false, false], linked.Select(e => e.Maintenance));

        var summary = Queries(events, Trusted, InstallAt10).Summary(Now, new Period(T0, Now), 100);
        Assert.Equal(7, summary.HostAlerts.Count);
        Assert.Equal(3, summary.HostAlerts.Count(a => a.Maintenance));
    }

    [Fact]
    public void A_web_shell_reading_shadow_during_an_install_is_still_an_intrusion()
    {
        var events = new List<LogEvent>
        {
            new(T0.AddMinutes(60), LogEventKind.WebRequest, LogOrigin.WebAccess, Attacker, Method: "GET", Path: "/cgi-bin/ping?host=;id", Status: 200,
                Rule: "command-injection"),
            Falco(62, "Read sensitive file untrusted", "mitre_credential_access", "www-data", "cat /etc/shadow", "/etc/shadow", priority: 1,
                parent: "sh < php-fpm8.3 < nginx") with { LoginUser = false },
        };
        var alert = HostAlertLinker.Link(events, Trusted, InstallAt10.Maintenance()).Single(e => e.Kind == LogEventKind.HostAlert);
        Assert.Equal(("web-exploit", false), (alert.LinkedBy, alert.Maintenance));

        var summary = Queries(events, Trusted, InstallAt10).Summary(Now, new Period(T0, Now), 100);
        var report = Assert.Single(summary.TopAttackers);
        Assert.Equal(nameof(Severity.Critical), report.Severity);
        Assert.Contains(PostureChecks.Evaluate(Facts(), summary), f => f.Id == "incident-web-exploit");
        // What the page's badge reads: an alert with an address, not maintenance.
        Assert.Contains(summary.HostAlerts, a => a.Ip is not null && !a.Maintenance);
    }

    [Fact]
    public void An_untrusted_session_adding_a_unit_during_an_install_is_not_masked()
    {
        var events = new List<LogEvent>
        {
            Login(55, Attacker, "deploy", "publickey"),
            Falco(65, "XRC Account created or changed", "mitre_persistence", "deploy", "useradd backdoor", parent: "install.sh"),
            Falco(66, "Write below etc", "mitre_persistence", "deploy", "systemctl enable x", "/etc/systemd/system/xrcopilotlab-x.service", parent: "systemctl"),
        };
        var linked = HostAlertLinker.Link(events, Trusted, InstallAt10.Maintenance()).Where(e => e.Kind == LogEventKind.HostAlert).ToList();
        Assert.All(linked, e => Assert.Equal(("ssh-session", false), (e.LinkedBy, e.Maintenance)));

        var summary = Queries(events, Trusted, InstallAt10).Summary(Now, new Period(T0, Now), 100);
        Assert.Contains(nameof(AttackType.Persistence), Assert.Single(summary.TopAttackers).AttackTypes);
        Assert.Contains(PostureChecks.Evaluate(Facts(), summary), f => f.Id == "incident-ssh-login");
    }

    [Fact]
    public void Maintenance_alerts_alone_make_no_incident_and_no_unlinked_alarm()
    {
        var events = new List<LogEvent>
        {
            Login(55, Office, "admin", "publickey"),
            Falco(65, "XRC Account created or changed", "mitre_persistence", "admin", "useradd --system xrcopilot-intrusion", priority: 1, parent: "install.sh"),
            // Unlinked and critical: root from the installer, with no login.
            Falco(66, "XRC Account created or changed", "mitre_persistence", "root", "groupadd vpn-admin", priority: 1, parent: "install.sh") with { LoginUser = false },
        };
        var summary = Queries(events, Trusted, InstallAt10).Summary(Now, new Period(T0, Now), 100);
        Assert.Empty(summary.TopAttackers);
        Assert.All(summary.HostAlerts, a => Assert.True(a.Maintenance));
        var ids = PostureChecks.Evaluate(Facts(), summary).Select(f => f.Id).ToList();
        Assert.DoesNotContain("incident-ssh-login", ids);
        Assert.DoesNotContain("host-alerts-unlinked", ids);

        // The same alerts with no install recorded: the unlinked one is an alarm again.
        var before = Queries(events, Trusted).Summary(Now, new Period(T0, Now), 100);
        Assert.Contains("host-alerts-unlinked", PostureChecks.Evaluate(Facts(), before).Select(f => f.Id));
    }

    [Fact]
    public void A_window_lasts_at_most_an_hour_even_with_a_late_end()
    {
        var windows = MaintenanceWindows.Parse("start 2026-11-30T10:00:00Z 1.4.0\nend 2026-11-30T13:00:00Z 1.4.0\n");
        Assert.True(windows.Contains(Utc(11, 2)));
        Assert.False(windows.Contains(Utc(11, 3)));
        Assert.False(windows.Contains(Utc(12, 30)));
    }

    // ---- What the public map may show ----

    [Fact]
    public void The_rest_summary_never_carries_the_administrators_and_the_public_view_blanks_their_alerts()
    {
        var events = new List<LogEvent>
        {
            Login(55, Office, "admin", "publickey"),
            Falco(65, "XRC Account created or changed", "mitre_persistence", "admin", "useradd --system xrcopilot-intrusion", parent: "install.sh"),
            Falco(100, "Read sensitive file untrusted", "mitre_credential_access", "admin", "cat /etc/shadow", "/etc/shadow", parent: "sudo"),
            Login(110, Attacker, "deploy", "publickey"),
            Falco(115, "Read sensitive file untrusted", "mitre_credential_access", "deploy", "cat /etc/shadow", "/etc/shadow"),
        };
        var summary = Queries(events, Trusted, InstallAt10).Summary(Now, new Period(T0, Now), 100);
        Assert.NotEmpty(summary.AdminActivity!);

        var rest = Server.RestApi.ForRest(summary, publicView: false);
        Assert.Null(rest.AdminActivity);
        var json = System.Text.Json.JsonSerializer.Serialize(rest, new System.Text.Json.JsonSerializerOptions(System.Text.Json.JsonSerializerDefaults.Web));
        Assert.DoesNotContain("adminActivity", json, StringComparison.Ordinal);
        Assert.Contains(Office, json, StringComparison.Ordinal);   // with the key and no public header: as the MCP tool

        var open = Server.RestApi.ForRest(summary, publicView: true);
        Assert.Equal(3, open.HostAlerts.Count);
        Assert.All(open.HostAlerts.Where(a => a.LinkedBy == "admin-session" || a.Maintenance), a =>
        {
            Assert.Null(a.Ip);
            Assert.Null(a.User);
            Assert.Null(a.Command);
        });
        var attacker = Assert.Single(open.HostAlerts, a => a.LinkedBy == "ssh-session");
        Assert.Equal((Attacker, "deploy"), (attacker.Ip, attacker.User));
        Assert.DoesNotContain(Office, System.Text.Json.JsonSerializer.Serialize(open), StringComparison.Ordinal);
    }

    // ---- Files written by the toolkit ----

    private const string Sets = "/etc/systemd/system/multi-user.target.wants/xrcopilotlab-egress-sets.service";
    private const string Boot = "/etc/systemd/system/xrcopilotlab-remediation-boot.service";
    private const string Evil = "/etc/systemd/system/xrcopilotlab-helper.service";

    private static AuditState Installed()
    {
        var baseline = AuditTests.Unchanged(Now).Baseline with
        {
            Persistence = [new("systemd", Boot, "old", Now.AddDays(-30), false, false)],
        };
        var current = baseline with
        {
            Time = Now.AddMinutes(-5),
            Persistence =
            [
                new("systemd", Sets, "a1", Now.AddHours(-1), false, false),
                new("systemd", Boot, "b2", Now.AddHours(-1), false, false),
                new("systemd", Evil, "c3", Now.AddHours(-1), false, false),
            ],
        };
        return new AuditState(current, baseline);
    }

    [Fact]
    public void A_file_the_toolkit_wrote_with_the_same_hash_is_not_new_nor_changed()
    {
        var managed = ManagedFiles.Parse($"{Sets}\ta1\t2026-11-30T10:05:00Z\n{Boot}\tB2\t2026-11-30T10:05:00Z\n");
        var findings = AuditChecks.Evaluate(Installed(), Now, null, managed).ToDictionary(f => f.Id);

        // Only the file nobody recorded: its name says xrcopilotlab, its hash says nothing.
        var added = findings["audit-persistence-new"];
        Assert.Contains(Evil, added.Evidence, StringComparison.Ordinal);
        Assert.DoesNotContain("egress-sets", added.Evidence, StringComparison.Ordinal);
        Assert.False(findings.ContainsKey("audit-persistence-changed"));
    }

    [Fact]
    public void A_file_of_the_toolkit_someone_changed_is_still_reported()
    {
        var managed = ManagedFiles.Parse($"{Sets}\ta1-other\t2026-11-30T10:05:00Z\n{Boot}\tb1\t2026-11-30T10:05:00Z\n{Evil}\tc3\t2026-11-30T10:05:00Z\n");
        var findings = AuditChecks.Evaluate(Installed(), Now, null, managed).ToDictionary(f => f.Id);
        Assert.Contains(Sets, findings["audit-persistence-new"].Evidence, StringComparison.Ordinal);
        Assert.DoesNotContain(Evil, findings["audit-persistence-new"].Evidence, StringComparison.Ordinal);
        Assert.Contains(Boot, findings["audit-persistence-changed"].Evidence, StringComparison.Ordinal);
    }

    [Fact]
    public void Without_a_manifest_the_checks_are_as_before()
    {
        var none = AuditChecks.Evaluate(Installed(), Now, null, ManagedFiles.None).Select(f => (f.Id, f.Evidence)).ToList();
        Assert.Equal(AuditChecks.Evaluate(Installed(), Now).Select(f => (f.Id, f.Evidence)), none);
        Assert.Equal(["audit-persistence-changed", "audit-persistence-new"], none.Select(f => f.Id).Order());
        // Broken lines are skipped, the rest is read.
        Assert.Equal(1, ManagedFiles.Parse($"garbage\n\trelative\tx\n{Sets}\ta1\t2026-11-30T10:05:00Z\nnot/absolute\tx\tt\n").Count);
    }

    [Fact]
    public void The_posture_and_the_audit_view_read_the_manifest_from_the_host_facts()
    {
        var managed = ManagedFiles.Parse($"{Sets}\ta1\tt\n{Boot}\tb2\tt\n");
        var facts = Facts() with { Audit = Installed(), Managed = managed };
        var summary = Queries([], TrustedNetworks.None).Summary(Now, new Period(T0, Now), 100);
        var ids = PostureChecks.Evaluate(facts, summary).Where(f => f.Area == AuditChecks.Area).Select(f => f.Id).ToList();
        Assert.Equal(["audit-persistence-new"], ids);
    }

    [Fact]
    public void The_server_reads_the_toolkits_records_and_shrugs_at_missing_or_unreadable_ones()
    {
        var dir = Directory.CreateTempSubdirectory("xrc-toolkit-");
        try
        {
            var records = new ToolkitRecordFiles(dir.FullName, null, RootOwned(dir.FullName));
            Assert.Equal(0, records.Managed().Count);
            Assert.False(records.Maintenance().Contains(Utc(10, 5)));

            File.WriteAllText(Path.Combine(dir.FullName, ToolkitRecordFiles.ManagedName), $"{Sets}\ta1\t2026-11-30T10:05:00Z\n");
            File.WriteAllText(Path.Combine(dir.FullName, ToolkitRecordFiles.MaintenanceName), "start 2026-11-30T10:00:00Z 1.4.0\nend 2026-11-30T10:20:00Z 1.4.0\n");
            Assert.Equal(1, records.Managed().Count);
            Assert.True(records.Maintenance().Contains(Utc(10, 5)));

            // A directory where the file should be: nothing recognised, as without a manifest.
            var odd = Directory.CreateTempSubdirectory("xrc-toolkit-odd-");
            Directory.CreateDirectory(Path.Combine(odd.FullName, ToolkitRecordFiles.ManagedName));
            Assert.Equal(0, new ToolkitRecordFiles(odd.FullName, null, RootOwned(odd.FullName)).Managed().Count);
            Assert.Equal(0, new ToolkitRecordFiles(odd.FullName).Managed().Count);
            odd.Delete(true);
        }
        finally { dir.Delete(true); }
    }

    [Theory]
    [InlineData(1000u, 0x41ED, 0x81A4)]   // the directory is not root's
    [InlineData(0u, 0x41FF, 0x81A4)]      // the directory is world-writable (0777)
    [InlineData(0u, 0x41FD, 0x81A4)]      // the directory is group-writable (0775)
    [InlineData(0u, 0x41ED, 0x81B6)]      // the file is world-writable (0666)
    [InlineData(0u, 0x41ED, 0xA1FF)]      // the file is a link
    public void Records_anyone_but_root_could_write_are_ignored(uint dirUid, int dirMode, int fileMode)
    {
        var dir = Directory.CreateTempSubdirectory("xrc-toolkit-own-");
        try
        {
            File.WriteAllText(Path.Combine(dir.FullName, ToolkitRecordFiles.ManagedName), $"{Sets}\ta1\tt\n");
            File.WriteAllText(Path.Combine(dir.FullName, ToolkitRecordFiles.MaintenanceName), "start 2026-11-30T10:00:00Z 1.4.0\n");
            ToolkitRecordFiles.Ownership? Stat(string path, uint dUid, int dMode, int fMode) =>
                path == dir.FullName ? new(dUid, dMode) : new(0u, fMode);

            var bad = new ToolkitRecordFiles(dir.FullName, null, p => Stat(p, dirUid, dirMode, fileMode));
            Assert.Equal(0, bad.Managed().Count);
            Assert.False(bad.Maintenance().Contains(Utc(10, 5)));

            var good = new ToolkitRecordFiles(dir.FullName, null, p => Stat(p, 0u, 0x41ED, 0x81A4));   // root, 0755 and 0644
            Assert.Equal(1, good.Managed().Count);
            Assert.True(good.Maintenance().Contains(Utc(10, 5)));
        }
        finally { dir.Delete(true); }
    }

    [Fact]
    public void The_installer_hashes_a_file_and_a_link_as_the_audit_does()
    {
        // The hashes deploy/linux/guardians.sh (managed_hash) printed for this unit and its link, run on Debian:
        // sha256sum of the file; sha256 of "-> <absolute target>" for the link.
        var root = Directory.CreateTempSubdirectory("xrc-managed-").FullName;
        try
        {
            Directory.CreateDirectory(root + "/etc/systemd/system/multi-user.target.wants");
            File.WriteAllText(root + "/etc/systemd/system/xrcopilotlab-a.service", "[Unit]\nDescription=x\n");
            File.CreateSymbolicLink(root + "/etc/systemd/system/multi-user.target.wants/xrcopilotlab-a.service", root + "/etc/systemd/system/xrcopilotlab-a.service");

            var managed = ManagedFiles.Parse(
                "/etc/systemd/system/xrcopilotlab-a.service\t81e91454ee419600fb432ef848b5199e8abfec857e47a8a2cd83a0d601a4ce30\t2026-12-01T19:00:00Z\n" +
                "/etc/systemd/system/multi-user.target.wants/xrcopilotlab-a.service\tefa1a9f0070b0e1e90064b17e4e04508c140c360d46928508ffd53fc6ac2d06a\t2026-12-01T19:00:00Z\n");
            var persistence = Server.Audit.AuditCollector.Collect(root, Now).Persistence;
            Assert.Equal(2, persistence.Count);
            Assert.All(persistence, p => Assert.True(managed.Matches(p), p.Path));
        }
        finally { Directory.Delete(root, recursive: true); }
    }

    // ---- Helpers ----

    /// <summary>The ownership install.sh gives the records (root, 0755 directory, 0644 files), whatever the test machine's.</summary>
    private static Func<string, ToolkitRecordFiles.Ownership?> RootOwned(string dir) =>
        p => p == dir ? new(0u, 0x41ED) : Directory.Exists(p) ? new(0u, 0x41ED) : new(0u, 0x81A4);

    private static HostFacts Facts() => new(Now, [], [], null);

    private sealed class FixedRecords(MaintenanceWindows maintenance, ManagedFiles managed) : IToolkitRecords
    {
        public MaintenanceWindows Maintenance() => maintenance;
        public ManagedFiles Managed() => managed;
    }

    /// <summary>Every address somewhere on the map, so a map point shows who the summary counts as an attacker.</summary>
    private sealed class PlacedGeo : IGeoLocator
    {
        public GeoLocation Locate(string ip) => new(GeoLocation.Public, "IT", "Italy", "Bari", 41.1, 16.9);
        public string? Attribution => null;
    }
}

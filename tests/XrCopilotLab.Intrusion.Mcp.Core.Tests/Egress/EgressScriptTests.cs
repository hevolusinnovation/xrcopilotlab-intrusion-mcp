using System.Text.RegularExpressions;
using Xunit;

namespace XrCopilotLab.Intrusion.Mcp.Core.Tests.Egress;

/// <summary>
/// The server side of the egress filter is bash (xrc-egress, guardians.sh, xrc-vpn): these read the scripts as text and
/// hold the promises the C# side relies on.
/// </summary>
public sealed class EgressScriptTests
{
    private static readonly string Egress = File.ReadAllText(RepoFile("deploy", "linux", "xrc-egress"));
    private static readonly string Guardians = File.ReadAllText(RepoFile("deploy", "linux", "guardians.sh"));
    private static readonly string Vpn = File.ReadAllText(RepoFile("deploy", "linux", "xrc-vpn"));

    [Fact]
    public void Egressfilter_is_a_supported_guardian()
    {
        var line = Guardians.Split('\n').Single(l => l.StartsWith("GUARDIANS_SUPPORTED=", StringComparison.Ordinal));
        Assert.Contains(" egressfilter ", line.Replace('"', ' '));
        Assert.Contains("guardian_egressfilter()", Guardians);
    }

    [Fact]
    public void Xrc_egress_never_writes_a_mode_file()
    {
        // Only xrc-remediate switches blocking on or off: xrc-egress may read the mode files, never write them.
        var code = CodeLines(Egress).Where(l => l.Contains("-mode", StringComparison.Ordinal)).ToList();
        Assert.NotEmpty(code); // it does read them
        foreach (var line in code)
        {
            var noNull = Regex.Replace(line, @"[0-9&]?>\s*/dev/null", "");
            Assert.DoesNotMatch(@">|\btee\b|\bmv\b|\bcp\b|\binstall\b|\bsed\s+-i|\btruncate\b|\bdd\b", noNull);
        }
        Assert.DoesNotContain("'block\\n'", Egress);
        Assert.DoesNotContain("\"block\\n\"", Egress);
    }

    [Fact]
    public void Install_writes_a_mode_file_only_when_missing_and_only_as_observe()
    {
        var writes = CodeLines(Guardians).Where(l => Regex.IsMatch(l, @">>?\s*""?\$EGRESS_CONF/\$m""?")).ToList();
        var write = Assert.Single(writes);
        Assert.Matches(@"\[\[ -f ""\$EGRESS_CONF/\$m"" \]\] \|\| printf 'observe\\n' >", write);
        Assert.Contains("for m in dns-mode ip-mode", Guardians);
        Assert.DoesNotContain("'block\\n'", Guardians);
    }

    [Fact]
    public void Xrc_vpn_calls_the_hook_before_any_accept()
    {
        var start = Vpn.IndexOf("firewall_up() {", StringComparison.Ordinal);
        var end = Vpn.IndexOf("\n}\n", start, StringComparison.Ordinal);
        Assert.True(start >= 0 && end > start, "xrc-vpn has no firewall_up");
        var body = Vpn[start..end];

        var chains = body.IndexOf("chains_up 4", StringComparison.Ordinal);
        var hook = body.IndexOf("xrc-egress firewall-hook", StringComparison.Ordinal);
        var accept = body.IndexOf("-j ACCEPT", StringComparison.Ordinal);
        Assert.True(chains >= 0 && hook > chains, "the hook runs after the chains exist");
        Assert.True(accept > hook, "the hook runs before the first ACCEPT firewall_up appends");
        // Only when the filter is installed, and its failure never stops the VPN.
        Assert.Contains("[[ -x /usr/local/sbin/xrc-egress ]]", body);
        Assert.Matches(@"xrc-egress firewall-hook \|\| echo", body);
    }

    [Fact]
    public void Log_prefixes_match_the_parser()
    {
        Assert.Contains("\"XRC-EGRESS block \"", Egress);
        Assert.Contains("\"XRC-EGRESS observe \"", Egress);
        // The rule that sends listed destinations to the chain goes first in the VPN's chain.
        Assert.Contains("-I \"$FWD_CHAIN\" 1 -i \"$IFACE\" -m set --match-set \"$set\" dst -j \"$CHAIN\"", Egress);
    }

    [Fact]
    public void Apply_unit_is_a_oneshot_not_started_at_boot()
    {
        var unit = UnitText("xrcopilotlab-egress-apply.service");
        Assert.Contains("Type=oneshot", unit);
        Assert.Contains("ExecStart=/usr/local/sbin/xrc-egress apply", unit);
        Assert.DoesNotContain("RemainAfterExit", unit);
        Assert.DoesNotContain("[Install]", unit);
        Assert.DoesNotContain("PrivateNetwork", unit);
    }

    [Fact]
    public void Saved_sets_load_before_the_vpn()
    {
        var unit = UnitText("xrcopilotlab-egress-sets.service");
        Assert.Contains("Before=wg-quick@$VPN_IFACE.service", unit);
        Assert.Contains("ExecStart=/usr/local/sbin/xrc-egress sets", unit);
        Assert.Contains("WantedBy=multi-user.target", unit);
        Assert.Contains("Wants=xrcopilotlab-egress-sets.service", Guardians);
    }

    [Fact]
    public void Guardian_installs_rsyslog_and_refuses_a_foreign_unbound_or_port_53()
    {
        var body = FunctionBody(Guardians, "guardian_egressfilter");
        Assert.Matches(@"apt_install [^\n]*\brsyslog\b", body);
        Assert.Contains("/usr/local/sbin/xrc-egress preflight || return 1", body);
        Assert.Contains("$UNBOUND_MARKER", body);
        // The block page uses the nginx the server already runs: never installed or switched on for it.
        Assert.DoesNotContain("dashboard_nginx", body);
        Assert.DoesNotContain("systemctl enable nginx", Egress);
    }

    [Fact]
    public void Resolver_and_page_are_fenced_off_from_other_interfaces()
    {
        var guard = FunctionBody(Egress, "build_input_guard");
        Assert.Contains("IN_CHAIN=XRCEGRESS-IN", Egress);
        Assert.Contains("-I INPUT 1 -j \"$IN_CHAIN\"", guard);
        Assert.Contains("-i $IFACE -j RETURN", guard);
        Assert.Contains("-i lo -j RETURN", guard); // the host's own live test
        Assert.Contains("--dport 53 -j DROP", guard);
        Assert.Contains("--dports 53,80,443 -j DROP", guard);
        Assert.True(guard.IndexOf("-i lo -j RETURN", StringComparison.Ordinal) < guard.IndexOf("-j DROP", StringComparison.Ordinal));
    }

    [Fact]
    public void Vpn_dns_switches_only_after_a_passed_live_test()
    {
        var setup = FunctionBody(Egress, "cmd_setup");
        Assert.True(setup.IndexOf("do_apply", StringComparison.Ordinal) < setup.IndexOf("set_vpn_dns", StringComparison.Ordinal));
        var dns = FunctionBody(Egress, "set_vpn_dns");
        var check = dns.IndexOf("[[ \"$PROBE_DNS\" != ok ]]", StringComparison.Ordinal);
        Assert.True(check >= 0 && check < dns.IndexOf("WG_DNS=%s", StringComparison.Ordinal));
        Assert.Contains("no fallback resolver", dns);
    }

    [Fact]
    public void Firewall_hook_apply_and_update_take_the_lock()
    {
        Assert.Matches(@"firewall-hook\)\s*\n\s*exec 9>""\$LOCK""\s*\n\s*flock -w", Egress);
        Assert.Matches(@"apply\)\s+lock; do_apply", Egress);
        Assert.Contains("lock\n  build_and_apply \"$tmp\"", FunctionBody(Egress, "cmd_update").Replace("\r", ""));
    }

    // From "name() {" to the closing brace at the start of a line.
    private static string FunctionBody(string script, string name)
    {
        var start = script.IndexOf(name + "() {", StringComparison.Ordinal);
        Assert.True(start >= 0, $"{name} not found");
        var end = script.IndexOf("\n}\n", start, StringComparison.Ordinal);
        return script[start..end];
    }

    // The heredoc that writes one unit file in guardians.sh.
    private static string UnitText(string name)
    {
        var start = Guardians.IndexOf($"/etc/systemd/system/{name} <<", StringComparison.Ordinal);
        Assert.True(start >= 0, $"guardians.sh does not write {name}");
        var end = Guardians.IndexOf("\nUNIT\n", start, StringComparison.Ordinal);
        return Guardians[start..end];
    }

    // Lines of code: comments and the usage text at the top are left out.
    private static IEnumerable<string> CodeLines(string script) =>
        script.Split('\n').Select(l => l.Trim()).Where(l => l.Length > 0 && !l.StartsWith('#'));

    /// <summary>A file of the repository, found walking up from the test binary; fails clearly at the root.</summary>
    private static string RepoFile(params string[] parts)
    {
        for (var dir = AppContext.BaseDirectory; dir is not null; dir = Path.GetDirectoryName(dir))
        {
            var candidate = Path.Combine([dir, .. parts]);
            if (File.Exists(candidate)) return candidate;
        }
        throw new FileNotFoundException($"{Path.Combine(parts)} not found in any parent of {AppContext.BaseDirectory}");
    }
}

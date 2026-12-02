using XrCopilotLab.Intrusion.Mcp.Core.Crowdsec;
using XrCopilotLab.Intrusion.Mcp.Core.Fixes;
using XrCopilotLab.Intrusion.Mcp.Core.Remediation;
using XrCopilotLab.Intrusion.Mcp.Core.Remediation.Actions;
using Xunit;

namespace XrCopilotLab.Intrusion.Mcp.Core.Tests.Remediation;

public class CrowdsecBouncerActionTests
{
    private const string Backup = "/var/lib/xrc-remediate/backups/fix-0123456789ab";
    private const string Mode = "/etc/xrcopilotlab-crowdsec/bouncer-mode";
    private const string State = "/var/lib/xrcopilotlab-crowdsec/state.json";
    private const string Unit = "xrcopilotlab-crowdsec-bouncer-apply.service";
    private const string Local = "/etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml.local";
    private const string Pkg = "dpkg-query -W -f=${Status} crowdsec-firewall-bouncer-iptables";

    private readonly FakeHostSystem _h = new();
    private static IRemediationAction Action => RemediationActions.All["crowdsec-enable-bouncer"];

    private void Ready(params string[] trusted) => Ready(true, trusted);

    private void Ready(bool vpn, params string[] trusted)
    {
        if (vpn) _h.Files[CrowdsecWhitelist.VpnEnv] = "WG_SUBNET=10.88.0.0/24\n";
        else _h.Files.Remove(CrowdsecWhitelist.VpnEnv);
        _h.Commands[Pkg] = new CommandResult(0, "install ok installed");
        _h.Commands["systemctl is-active crowdsec"] = new CommandResult(0, "active\n");
        _h.Commands["systemctl is-active crowdsec-firewall-bouncer"] = new CommandResult(3, "inactive\n");
        _h.Files[Local] = "# Written by xrcopilotlab-intrusion-mcp (install.sh --with crowdsec)\nmode: iptables\n";
        _h.Files[Mode] = "off\n";
        var site = string.Concat(trusted.Select((t, i) => $"Site__TrustedSources__{i}={t}\n"));
        _h.Files[CrowdsecWhitelist.SiteEnv] = "Site__Title=Prova\n" + site;
        _h.Files[CrowdsecWhitelist.FilePath] = CrowdsecWhitelist.Render(trusted, ["10.88.0.0/24"], out _);
    }

    private static string StateJson(string mode, bool active, bool rules, bool? flag = null) =>
        $$$"""{"appliedAt":"2026-12-02T10:00:00Z","mode":"{{{mode}}}","flag":{{{((flag ?? mode == "on") ? "true" : "false")}}},"active":{{{(active ? "true" : "false")}}},"rules":{{{(rules ? "true" : "false")}}},"blocked":3,"detail":"x"}""";

    [Fact]
    public void Precheck_passes_with_package_config_whitelist_and_the_bouncer_off()
    {
        Ready("203.0.113.10", "198.51.100.0/24");
        var r = Action.Precheck(_h);
        Assert.True(r.Ok, r.Detail);
        Assert.Contains("2 indirizzi fidati", r.Detail);
        Assert.DoesNotContain(_h.Events, e => e.StartsWith("write ", StringComparison.Ordinal));
    }

    [Fact]
    public void Precheck_without_trusted_sources_still_needs_the_whitelist_file()
    {
        Ready();
        Assert.True(Action.Precheck(_h).Ok);
        _h.Files.Remove(CrowdsecWhitelist.FilePath);
        Assert.Contains("lista bianca", Action.Precheck(_h).Detail);
    }

    [Fact]
    public void Precheck_refuses_when_nothing_says_where_the_administrators_work_from()
    {
        Ready(vpn: false);
        var r = Action.Precheck(_h);
        Assert.False(r.Ok);
        Assert.Contains("nessun indirizzo fidato", r.Detail);
        Assert.Contains("TRUSTED_SOURCES", r.Detail);

        Ready(false, "203.0.113.10"); // a trusted source alone is enough
        Assert.True(Action.Precheck(_h).Ok);
    }

    [Theory]
    [InlineData("crowdsec-firewall-bouncer-iptables")]
    [InlineData("crowdsec-firewall-bouncer-nftables")]
    public void Precheck_never_takes_over_a_bouncer_the_customer_installed(string package)
    {
        Ready("203.0.113.10");
        _h.Commands[Pkg] = new CommandResult(1, "");
        _h.Commands["dpkg-query -W -f=${Status} " + package] = new CommandResult(0, "install ok installed");
        _h.Files.Remove(Mode); // no mode file of the toolkit's
        var r = Action.Precheck(_h);
        Assert.False(r.Ok);
        Assert.Contains("bouncer gestito dal cliente", r.Detail);
    }

    [Fact]
    public void Precheck_refuses_a_whitelist_missing_a_trusted_source()
    {
        Ready("203.0.113.10");
        _h.Files[CrowdsecWhitelist.SiteEnv] += "Site__TrustedSources__1=192.0.2.0/24\n"; // added after the whitelist was written
        var r = Action.Precheck(_h);
        Assert.False(r.Ok);
        Assert.Contains("192.0.2.0/24", r.Detail);
    }

    [Fact]
    public void Precheck_refuses_each_missing_piece()
    {
        Ready("203.0.113.10");
        _h.Commands[Pkg] = new CommandResult(1, "no packages found");
        Assert.Contains("non è installato", Action.Precheck(_h).Detail);

        Ready("203.0.113.10");
        _h.Files[Local] = "mode: nftables\n"; // the customer's own file
        Assert.Contains("non è quello scritto dal toolkit", Action.Precheck(_h).Detail);

        Ready("203.0.113.10");
        _h.Files.Remove(Mode);
        Assert.False(Action.Precheck(_h).Ok);
        _h.Files[Mode] = "on\n";
        Assert.Contains("già acceso", Action.Precheck(_h).Detail);

        Ready("203.0.113.10");
        _h.Commands["systemctl is-active crowdsec"] = new CommandResult(3, "inactive\n");
        Assert.Contains("CrowdSec non risulta attivo", Action.Precheck(_h).Detail);

        Ready("203.0.113.10");
        _h.Commands["systemctl is-active crowdsec-firewall-bouncer"] = new CommandResult(0, "active\n");
        Assert.Contains("già attivo", Action.Precheck(_h).Detail);
    }

    [Fact]
    public void Apply_writes_on_and_restarts_the_apply_unit()
    {
        Ready("203.0.113.10");
        Assert.True(Action.Apply(_h, Backup).Ok);
        Assert.Equal("on\n", _h.Files[Mode]);
        Assert.Contains("systemctl restart " + Unit, _h.Ran);
        // Never the bouncer itself from the sandbox, nor its consent: the unit outside it does that.
        Assert.DoesNotContain(_h.Ran, c => c.Contains("enable", StringComparison.Ordinal));
        Assert.DoesNotContain(_h.Events, e => e.Contains(CrowdsecBouncerAction.FlagFile, StringComparison.Ordinal));
    }

    [Fact]
    public void Apply_that_fails_puts_off_back_and_restarts_again()
    {
        Ready("203.0.113.10");
        _h.Commands["systemctl restart " + Unit] = new CommandResult(1, "boom");
        var r = Action.Apply(_h, Backup);
        Assert.False(r.Ok);
        Assert.Contains("boom", r.Detail);
        Assert.Equal("off\n", _h.Files[Mode]);
        Assert.Equal(2, _h.Ran.Count(c => c == "systemctl restart " + Unit));
    }

    [Fact]
    public void Verify_trusts_only_what_the_unit_found()
    {
        Assert.False(Action.Verify(_h).Ok); // no state
        _h.Files[State] = "{garbage";
        Assert.False(Action.Verify(_h).Ok);
        _h.Files[State] = StateJson("off", false, false); // stale: never applied
        Assert.Contains("«off»", Action.Verify(_h).Detail);
        _h.Files[State] = StateJson("on", false, false);
        Assert.Contains("non risulta attivo", Action.Verify(_h).Detail);
        _h.Files[State] = StateJson("on", true, false);
        Assert.Contains("regole", Action.Verify(_h).Detail);
        _h.Files[State] = StateJson("on", true, true, flag: false); // running, but nothing would start it again
        Assert.Contains("bouncer-enabled", Action.Verify(_h).Detail);
        _h.Files[State] = StateJson("on", true, true);
        var ok = Action.Verify(_h);
        Assert.True(ok.Ok);
        Assert.Contains("3 indirizzi", ok.Detail);
    }

    [Fact]
    public void Rollback_puts_off_back_and_restarts()
    {
        Ready("203.0.113.10");
        Assert.True(Action.Apply(_h, Backup).Ok);
        _h.Ran.Clear();
        _h.Files[State] = StateJson("off", false, false);
        Assert.True(Action.Rollback(_h, Backup).Ok);
        Assert.Equal("off\n", _h.Files[Mode]);
        Assert.Contains("systemctl restart " + Unit, _h.Ran);
    }

    [Fact]
    public void Rollback_without_a_copy_or_after_a_hand_edit_forces_off()
    {
        _h.Files[State] = StateJson("off", false, false);
        _h.Files[Mode] = "on\n";
        var r = Action.Rollback(_h, Backup);
        Assert.True(r.Ok);
        Assert.Equal("off\n", _h.Files[Mode]);

        Ready("203.0.113.10");
        Assert.True(Action.Apply(_h, Backup).Ok);
        _h.Files[State] = StateJson("off", false, false);
        _h.Files[Mode] = "on # edited\n";
        r = Action.Rollback(_h, Backup);
        Assert.True(r.Ok);
        Assert.Contains("a mano", r.Detail);
        Assert.Equal("off\n", _h.Files[Mode]);
    }

    [Fact]
    public void Rollback_fails_unless_the_unit_found_the_bouncer_stopped_and_its_rules_gone()
    {
        Ready("203.0.113.10");
        Assert.True(Action.Apply(_h, Backup).Ok);
        _h.Files[State] = StateJson("on", true, true); // stale: the unit never ran
        Assert.False(Action.Rollback(_h, Backup).Ok);

        _h.Files[State] = StateJson("off", false, true); // stopped, but its rules are still in the firewall
        var r = Action.Rollback(_h, Backup);
        Assert.False(r.Ok);
        Assert.Contains("ancora nel firewall", r.Detail);

        _h.Files[State] = StateJson("off", false, false, flag: true); // the consent left behind
        Assert.Contains("consenso ancora presente", Action.Rollback(_h, Backup).Detail);

        _h.Files.Remove(State);
        Assert.False(Action.Rollback(_h, Backup).Ok);
        _h.Files[State] = StateJson("off", false, false);
        Assert.True(Action.Rollback(_h, Backup).Ok);
    }

    [Fact]
    public void Rollback_fails_when_the_unit_does_not_restart()
    {
        _h.Commands["systemctl restart " + Unit] = new CommandResult(1, "no");
        Assert.False(Action.Rollback(_h, Backup).Ok);
        Assert.Equal("off\n", _h.Files[Mode]);
    }

    [Fact]
    public void Catalogue_entry_is_a_lockout_fix_of_the_posture_finding()
    {
        var e = FixCatalog.Find("crowdsec-enable-bouncer")!;
        Assert.False(e.ManualOnly);
        Assert.Equal(["crowdsec-no-bouncer"], e.Fixes);
        Assert.Equal((FixRisk.Lockout, "blindato"), (e.Risk, e.Level));
        Assert.Contains(Mode, e.ManualCommands[0]);
        Assert.Contains(Unit, e.ManualCommands[0]);
        Assert.Contains($"echo off | sudo tee {Mode}", e.UndoExplanation);
        Assert.Contains("cscli decisions delete --ip", e.UndoExplanation);
        Assert.Contains("TRUSTED_SOURCES", e.Explanation);
        // What the whitelist really does: old decisions removed, no new ones, the community list left out. Not "never".
        Assert.Contains("vengono tolte, e non ne nascono di nuove", e.Explanation);
        Assert.Contains("La lista della community è esclusa", e.Explanation);
        Assert.DoesNotContain("mai bloccati", e.Explanation);
        Assert.Contains("dall'indirizzo da cui lavori", e.ConfirmInstruction);
        Assert.Contains("console del provider", e.ConfirmInstruction);
        Assert.Contains("sudo xrc-remediate confirm {id}", e.ConfirmInstruction);
    }
}

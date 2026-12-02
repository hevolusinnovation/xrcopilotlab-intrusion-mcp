using System.Text.RegularExpressions;
using XrCopilotLab.Intrusion.Mcp.Core.Audit;
using XrCopilotLab.Intrusion.Mcp.Core.Fixes;
using XrCopilotLab.Intrusion.Mcp.Core.Guard;
using Xunit;

namespace XrCopilotLab.Intrusion.Mcp.Core.Tests;

public class FixCatalogTests
{
    [Fact]
    public void Every_action_fixes_a_known_check()
    {
        // waf-detection-only fires on what the web firewall would have blocked, crowdsec-no-bouncer on the attacks of the
        // period, so no public list holds them.
        var known = PostureChecks.ConfigurationCheckIds
            .Concat(HardeningChecks.VerifiableIds).Concat(AuditChecks.VerifiableIds).Append("waf-detection-only").Append("crowdsec-no-bouncer").ToHashSet();
        foreach (var a in FixCatalog.All)
        {
            Assert.NotEmpty(a.Fixes);
            foreach (var id in a.Fixes) Assert.Contains(id, known);
        }
    }

    [Fact]
    public void Ids_are_unique_and_kebab_case()
    {
        Assert.Equal(9, FixCatalog.All.Count);
        Assert.Equal(FixCatalog.All.Count, FixCatalog.All.Select(a => a.Id).Distinct().Count());
        foreach (var a in FixCatalog.All) Assert.Matches(new Regex("^[a-z0-9]+(-[a-z0-9]+)*$"), a.Id);
    }

    [Fact]
    public void Install_fail2ban_is_manual_only()
    {
        Assert.True(FixCatalog.Find("install-fail2ban")!.ManualOnly);
        Assert.All(FixCatalog.All.Where(a => a.Id != "install-fail2ban"), a => Assert.False(a.ManualOnly));
    }

    [Fact]
    public void Every_action_has_manual_commands()
    {
        foreach (var a in FixCatalog.All)
        {
            Assert.NotEmpty(a.ManualCommands);
            Assert.All(a.ManualCommands, c => Assert.False(string.IsNullOrWhiteSpace(c)));
            Assert.False(string.IsNullOrWhiteSpace(a.Title));
            Assert.False(string.IsNullOrWhiteSpace(a.Explanation));
            Assert.False(string.IsNullOrWhiteSpace(a.UndoExplanation));
            Assert.Contains(a.Level, new[] { "proteggi", "blindato" });
        }
    }

    [Fact]
    public void Find_is_case_sensitive_and_null_safe()
    {
        Assert.NotNull(FixCatalog.Find("enable-auto-updates"));
        Assert.Null(FixCatalog.Find("Enable-Auto-Updates"));
        Assert.Null(FixCatalog.Find(null));
        Assert.Null(FixCatalog.Find("nope"));
    }

    [Fact]
    public void Commands_touch_the_files_the_toolkit_reads()
    {
        Assert.Contains("/etc/modsecurity/xrcopilotlab/main.conf", FixCatalog.Find("waf-enable-blocking")!.ManualCommands[0]);
        Assert.Contains("sed -i.bak", FixCatalog.Find("nginx-modern-tls")!.ManualCommands[0]);
    }

    [Fact]
    public void Lockout_actions_say_how_to_confirm()
    {
        foreach (var a in FixCatalog.All)
        {
            if (a.Risk != FixRisk.Lockout) { Assert.Null(a.ConfirmInstruction); continue; }
            Assert.Contains("sudo xrc-remediate confirm fix-0123456789ab", a.ConfirmFor("fix-0123456789ab"));
            if (a.Id.StartsWith("ssh-", StringComparison.Ordinal)) Assert.Contains("NUOVA sessione SSH", a.ConfirmInstruction);
            else if (a.Id == "crowdsec-enable-bouncer")
            {
                // The bouncer can drop the administrator's own address: both ways in are tried before confirming.
                Assert.Contains("NUOVA sessione SSH", a.ConfirmInstruction);
                Assert.Contains("pagina di monitoraggio", a.ConfirmInstruction);
            }
            else if (a.Id == "egress-dns-blocking") { Assert.Contains("xrc-egress-test.invalid", a.ConfirmInstruction); Assert.DoesNotContain("SSH", a.ConfirmInstruction); }
            else if (a.Id == "egress-ip-blocking")
            {
                Assert.Contains("192.0.2.1", a.ConfirmInstruction);
                Assert.DoesNotContain("xrc-egress-test.invalid", a.ConfirmInstruction);
                Assert.DoesNotContain("SSH", a.ConfirmInstruction);
            }
            else
            {
                Assert.Contains("browser", a.ConfirmInstruction);
                Assert.DoesNotContain("SSH", a.ConfirmInstruction);
            }
        }
    }

    [Theory]
    [InlineData("nginx-modern-tls", "nginx.conf.bak")]
    [InlineData("waf-enable-blocking", "main.conf.bak")]
    public void Undo_text_tells_executor_copies_from_hand_copies(string id, string bak)
    {
        var undo = FixCatalog.Find(id)!.UndoExplanation;
        Assert.Contains("sudo xrc-remediate undo <id>", undo);
        Assert.Contains("/var/lib/xrcopilotlab-remediation/backups/<id>/", undo);
        Assert.Contains("a mano", undo);
        Assert.Contains(bak, undo);
    }
}

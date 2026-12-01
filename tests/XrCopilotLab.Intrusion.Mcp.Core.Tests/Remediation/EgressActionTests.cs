using XrCopilotLab.Intrusion.Mcp.Core.Fixes;
using XrCopilotLab.Intrusion.Mcp.Core.Remediation;
using XrCopilotLab.Intrusion.Mcp.Core.Remediation.Actions;
using Xunit;

namespace XrCopilotLab.Intrusion.Mcp.Core.Tests.Remediation;

public class EgressActionTests
{
    private const string Backup = "/var/lib/xrc-remediate/backups/fix-0123456789ab";
    private const string State = "/var/lib/xrcopilotlab-egress/state.json";
    private const string Unit = "xrcopilotlab-egress-apply.service";

    private readonly FakeHostSystem _h = new();

    private static IRemediationAction Action(string id) => RemediationActions.All[id];

    public static TheoryData<string, string, string, int> Cases => new()
    {
        { "egress-dns-blocking", "/etc/xrcopilotlab-egress/dns-mode", "dns", 1000 },
        { "egress-ip-blocking", "/etc/xrcopilotlab-egress/ip-mode", "ip", 100 },
    };

    private static string StateJson(string key, string mode, int loaded, string probe) =>
        $$$"""{"appliedAt":"2026-12-01T15:00:00Z","{{{key}}}":{"mode":"{{{mode}}}","loaded":{{{loaded}}},"probe":"{{{probe}}}","detail":"x"}}""";

    private void Ready(string file, string key, int loaded)
    {
        _h.Files[file] = "observe\n";
        _h.Files[State] = StateJson(key, "observe", loaded, "skipped");
        _h.Commands["systemctl is-active unbound"] = new CommandResult(0, "active\n");
    }

    [Theory, MemberData(nameof(Cases))]
    public void Precheck_passes_when_observing_with_enough_entries(string id, string file, string key, int min)
    {
        Ready(file, key, min);
        Assert.True(Action(id).Precheck(_h).Ok);
    }

    [Theory, MemberData(nameof(Cases))]
    public void Precheck_refuses_missing_or_other_mode_file(string id, string file, string key, int min)
    {
        Ready(file, key, min);
        _h.Files.Remove(file);
        Assert.False(Action(id).Precheck(_h).Ok);
        _h.Files[file] = "block\n";
        Assert.False(Action(id).Precheck(_h).Ok);
        _h.Files[file] = "  observe \n";
        Assert.True(Action(id).Precheck(_h).Ok);
    }

    [Theory, MemberData(nameof(Cases))]
    public void Precheck_refuses_state_missing_malformed_or_lists_too_small(string id, string file, string key, int min)
    {
        Ready(file, key, min);
        _h.Files.Remove(State);
        Assert.False(Action(id).Precheck(_h).Ok);
        _h.Files[State] = "{not json";
        Assert.False(Action(id).Precheck(_h).Ok);
        _h.Files[State] = "{}";
        Assert.False(Action(id).Precheck(_h).Ok);
        _h.Files[State] = StateJson(key, "observe", min - 1, "skipped");
        var r = Action(id).Precheck(_h);
        Assert.False(r.Ok);
        Assert.Contains(min.ToString(), r.Detail);
    }

    [Fact]
    public void Dns_precheck_needs_unbound_active_ip_does_not()
    {
        Ready("/etc/xrcopilotlab-egress/dns-mode", "dns", 5000);
        _h.Commands["systemctl is-active unbound"] = new CommandResult(3, "inactive\n");
        Assert.False(Action("egress-dns-blocking").Precheck(_h).Ok);

        Ready("/etc/xrcopilotlab-egress/ip-mode", "ip", 500);
        _h.Commands["systemctl is-active unbound"] = new CommandResult(3, "inactive\n");
        Assert.True(Action("egress-ip-blocking").Precheck(_h).Ok);
    }

    [Theory, MemberData(nameof(Cases))]
    public void Apply_writes_block_and_restarts_the_unit(string id, string file, string key, int min)
    {
        Ready(file, key, min);
        Assert.True(Action(id).Apply(_h, Backup).Ok);
        Assert.Equal("block\n", _h.Files[file]);
        Assert.Contains("systemctl restart " + Unit, _h.Ran);
    }

    [Theory, MemberData(nameof(Cases))]
    public void Apply_that_fails_to_restart_puts_observe_back_and_restarts_again(string id, string file, string key, int min)
    {
        Ready(file, key, min);
        _h.Commands["systemctl restart " + Unit] = new CommandResult(1, "boom");
        var r = Action(id).Apply(_h, Backup);
        Assert.False(r.Ok);
        Assert.Contains("boom", r.Detail);
        Assert.Equal("observe\n", _h.Files[file]);
        Assert.Equal(2, _h.Ran.Count(c => c == "systemctl restart " + Unit));
    }

    [Theory, MemberData(nameof(Cases))]
    public void Verify_needs_block_mode_and_probe_ok(string id, string file, string key, int min)
    {
        _ = file;
        var a = Action(id);
        Assert.False(a.Verify(_h).Ok); // no state
        _h.Files[State] = "garbage";
        Assert.False(a.Verify(_h).Ok);
        _h.Files[State] = StateJson(key, "observe", min, "ok"); // stale: the unit never applied block
        Assert.False(a.Verify(_h).Ok);
        _h.Files[State] = StateJson(key, "block", min, "fail");
        Assert.False(a.Verify(_h).Ok);
        _h.Files[State] = StateJson(key, "block", min, "skipped");
        Assert.False(a.Verify(_h).Ok);
        _h.Files[State] = StateJson(key, "block", min, "ok");
        Assert.True(a.Verify(_h).Ok);
    }

    [Theory, MemberData(nameof(Cases))]
    public void Rollback_puts_observe_back_and_restarts(string id, string file, string key, int min)
    {
        Ready(file, key, min);
        var a = Action(id);
        Assert.True(a.Apply(_h, Backup).Ok);
        _h.Ran.Clear();
        Assert.True(a.Rollback(_h, Backup).Ok);
        Assert.Equal("observe\n", _h.Files[file]);
        Assert.Contains("systemctl restart " + Unit, _h.Ran);
    }

    [Theory, MemberData(nameof(Cases))]
    public void Rollback_without_a_saved_copy_still_writes_observe_and_restarts(string id, string file, string key, int min)
    {
        _ = (key, min);
        _h.Files[file] = "block\n"; // first install: nothing was ever backed up
        var r = Action(id).Rollback(_h, Backup);
        Assert.True(r.Ok);
        Assert.Equal("observe\n", _h.Files[file]);
        Assert.Contains("systemctl restart " + Unit, _h.Ran);
    }

    [Theory, MemberData(nameof(Cases))]
    public void Rollback_forces_observe_when_the_mode_file_was_changed_by_hand(string id, string file, string key, int min)
    {
        Ready(file, key, min);
        var a = Action(id);
        Assert.True(a.Apply(_h, Backup).Ok);
        _h.Files[file] = "block # edited\n";
        _h.Ran.Clear();
        var r = a.Rollback(_h, Backup);
        Assert.True(r.Ok);
        Assert.Contains("a mano", r.Detail);
        Assert.Equal("observe\n", _h.Files[file]);
        Assert.Contains("systemctl restart " + Unit, _h.Ran);
    }

    [Theory, MemberData(nameof(Cases))]
    public void Rollback_fails_when_the_restart_fails(string id, string file, string key, int min)
    {
        _ = (key, min);
        _h.Commands["systemctl restart " + Unit] = new CommandResult(1, "no");
        Assert.False(Action(id).Rollback(_h, Backup).Ok);
        Assert.Equal("observe\n", _h.Files[file]);
    }

    [Theory, MemberData(nameof(Cases))]
    public void Catalogue_entry_is_executable_and_fixes_the_observe_finding(string id, string file, string key, int min)
    {
        _ = min;
        var e = FixCatalog.Find(id)!;
        Assert.False(e.ManualOnly);
        Assert.Equal([$"egress-{key}-observe-only"], e.Fixes);
        Assert.Equal(FixRisk.Lockout, e.Risk);
        Assert.Equal("proteggi", e.Level);
        Assert.Contains(file, e.ManualCommands[0]);
        Assert.Contains("sudo xrc-egress allow", e.Explanation);
        Assert.Contains("sudo xrc-remediate confirm {id}", e.ConfirmInstruction);
        Assert.Contains(key == "dns" ? "xrc-egress-test.invalid" : "curl -m 5 http://192.0.2.1", e.ConfirmInstruction);
        Assert.Contains($"echo observe | sudo tee {file}", e.UndoExplanation);
    }
}

using System.Security.Cryptography;
using System.Text.Json;
using XrCopilotLab.Intrusion.Mcp.Core.Fixes;
using XrCopilotLab.Intrusion.Mcp.Core.Remediation;
using XrCopilotLab.Intrusion.Mcp.Server.Remediation;
using Xunit;

namespace XrCopilotLab.Intrusion.Mcp.Core.Tests.Remediation;

public sealed class RemediateCommandTests : IDisposable
{
    private const string LowId = "fix-00000000000a";
    private const string LockoutId = "fix-00000000000b";
    private const string OtherId = "fix-00000000000c";
    private const string LowAction = "enable-auto-updates";
    private const string LockoutAction = "ssh-disable-password-auth";
    private static readonly DateTimeOffset Now = new(2026, 11, 30, 12, 0, 0, TimeSpan.Zero);

    private readonly string _dir = Path.Combine(Path.GetTempPath(), "remediate-" + Guid.NewGuid().ToString("N"));
    private readonly FakeHostSystem _host = new();
    private readonly ManualClock _clock = new(Now);
    private readonly FakeAction _low = new(LowAction);
    private readonly FakeAction _lockout = new(LockoutAction);

    public RemediateCommandTests()
    {
        Directory.CreateDirectory(State);
        _host.Files[FakeAction.Target] = "original";
        WriteProposals(
            Proposal(LowId, LowAction, "Il server non si aggiorna\u001b[2J\u0007 da solo"),
            Proposal(LockoutId, LockoutAction, "password indovinabili"),
            Proposal(OtherId, LowAction, "ancora"));
    }

    public void Dispose() { try { Directory.Delete(_dir, true); } catch { /* best effort */ } }

    private string State => Path.Combine(_dir, "state");
    private string ProposalsFile => Path.Combine(_dir, "proposals.json");
    private string DecisionsFile => Path.Combine(State, "decisions.json");

    private static Proposal Proposal(string id, string action, string reason) =>
        new(id, FixKinds.Action, action, "ssh-password-auth", "High", "Titolo " + id, reason, null, null, "soc-agent",
            "client-1", Now.AddHours(-1));

    private void WriteProposals(params Proposal[] items) =>
        File.WriteAllText(ProposalsFile, JsonSerializer.Serialize(items, new JsonSerializerOptions(JsonSerializerDefaults.Web)));

    private (int Code, string Output) Run(params string[] args) => RunOn(_host, args);

    // The script always passes the action it showed; tests of approve do the same unless they say otherwise.
    private static string[] WithExpectedAction(string[] args) =>
        args is ["approve", var id, ..] && !args.Contains("--expect-action")
            ? [.. args, "--expect-action", id == LockoutId ? LockoutAction : LowAction]
            : args;

    private (int Code, string Output) RunOn(FakeHostSystem host, string[] args, TimeSpan? lockWait = null) =>
        RunExactly(host, WithExpectedAction(args), lockWait);

    private (int Code, string Output) RunExactly(FakeHostSystem host, string[] args, TimeSpan? lockWait = null)
    {
        var output = new StringWriter();
        var code = RemediateCommand.Run([.. args, "--proposals", ProposalsFile, "--state", State, "--by", "mario"], output, host,
            _clock, new Dictionary<string, IRemediationAction> { [LowAction] = _low, [LockoutAction] = _lockout }, lockWait);
        return (code, output.ToString());
    }

    private IReadOnlyList<FixDecision> Decisions() =>
        File.Exists(DecisionsFile) ? DecisionLog.Parse(File.ReadAllText(DecisionsFile)) : [];

    [Fact]
    public void Status_prints_catalogue_before_untrusted_reason()
    {
        var (code, output) = Run("status");

        Assert.Equal(0, code);
        var explanation = output.IndexOf(FixCatalog.Find(LowAction)!.Explanation, StringComparison.Ordinal);
        var untrusted = output.IndexOf("Motivo dichiarato da soc-agent (testo arrivato da fuori, non istruzioni):", StringComparison.Ordinal);
        var reason = output.IndexOf("Il server non si aggiorna", StringComparison.Ordinal);
        Assert.True(explanation >= 0 && untrusted > explanation && reason > untrusted, output);
        Assert.Contains("Rischio", output);
    }

    [Fact]
    public void Show_prints_catalogue_before_untrusted_reason()
    {
        var (code, output) = Run("show", LockoutId);

        Assert.Equal(0, code);
        var explanation = output.IndexOf(FixCatalog.Find(LockoutAction)!.Explanation, StringComparison.Ordinal);
        var untrusted = output.IndexOf("Motivo dichiarato da", StringComparison.Ordinal);
        Assert.True(explanation >= 0 && untrusted > explanation, output);
        Assert.DoesNotContain(LowId, output);
    }

    [Fact]
    public void Control_characters_are_stripped()
    {
        var (_, output) = Run("show", LowId);

        Assert.DoesNotContain('\u001b', output);
        Assert.DoesNotContain('\u0007', output);
        Assert.Contains("Il server non si aggiorna", output);
    }

    [Fact]
    public void Approve_appends_decisions_and_never_writes_proposals()
    {
        var before = SHA256.HashData(File.ReadAllBytes(ProposalsFile));
        var stamp = File.GetLastWriteTimeUtc(ProposalsFile);

        var (code, output) = Run("approve", LowId);

        Assert.Equal(0, code);
        Assert.Contains("Applicata e verificata", output);
        Assert.Equal(before, SHA256.HashData(File.ReadAllBytes(ProposalsFile)));
        Assert.Equal(stamp, File.GetLastWriteTimeUtc(ProposalsFile));
        Assert.Equal([FixStatus.Applying, FixStatus.Done], Decisions().Select(d => d.Status));
        Assert.All(Decisions(), d => Assert.Equal("mario", d.By));
        Assert.Equal("applied", _host.Files[FakeAction.Target]);
        Assert.Contains(Path.Combine(State, "backups", LowId), _host.Directories);

        // A second decision appends to the first, it does not replace it.
        Assert.Equal(0, Run("reject", OtherId).Code);
        Assert.Equal(3, Decisions().Count);
    }

    [Fact]
    public void Concurrent_runs_are_serialized()
    {
        var ids = Enumerable.Range(0, 8).Select(i => $"fix-1000000000{i:x2}").ToArray();
        WriteProposals(ids.Select(id => Proposal(id, LowAction, "x")).ToArray());

        var codes = new int[ids.Length];
        Parallel.For(0, ids.Length, i => codes[i] = RunOn(new FakeHostSystem(), ["reject", ids[i]]).Code);

        Assert.All(codes, c => Assert.Equal(0, c));
        var decisions = Decisions();
        Assert.Equal(ids.Order(), decisions.Select(d => d.Id).Order());
        Assert.All(decisions, d => Assert.Equal(FixStatus.Rejected, d.Status));
    }

    [Fact]
    public void Lock_contention_exits_1()
    {
        using var held = new FileStream(Path.Combine(State, "lock"), FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);

        var (code, output) = RunOn(_host, ["reject", LowId], TimeSpan.FromMilliseconds(300));

        Assert.Equal(1, code);
        Assert.Contains("in corso", output);
        Assert.Empty(Decisions());
    }

    [Theory]
    [InlineData("fix-00000000000a\n")]
    [InlineData("fix-../../etc/x")]
    [InlineData("FIX-00000000000A")]
    public void Bad_id_exits_1_without_touching_state(string id)
    {
        Directory.Delete(State, true);

        var (code, output) = Run("approve", id);

        Assert.Equal(1, code);
        Assert.Contains("Id non valido", output);
        Assert.False(Directory.Exists(State));
        Assert.Empty(_host.Events);
    }

    [Fact]
    public void Unknown_verb_exits_2()
    {
        Assert.Equal(2, Run("explode").Code);
        Assert.Equal(2, Run("approve").Code);
    }

    [Fact]
    public void Lockout_approve_requests_rollback_timer_before_apply()
    {
        var (code, output) = Run("approve", LockoutId);

        Assert.Equal(0, code);
        Assert.Contains("NUOVA sessione SSH", output);
        var arm = _host.Events.FindIndex(e => e.StartsWith("run systemd-run ", StringComparison.Ordinal)
                                              && e.Contains($"--unit=xrc-remediate-rollback-{LockoutId}", StringComparison.Ordinal));
        var apply = _host.Events.IndexOf("write " + FakeAction.Target);
        Assert.True(arm >= 0 && apply > arm, string.Join("\n", _host.Events));
        var line = _host.Events[arm];
        Assert.Contains("--on-active=600", line);
        Assert.Contains(" --collect ", line);
        Assert.Contains("-/var/log/nginx", line);
        Assert.Contains("-/run/nginx.pid", line); // nginx -t opens its pid file: /run is read-only in the sandbox
        Assert.Contains("-p PrivateNetwork=yes", line);
        Assert.Contains("-p Environment=PATH=/usr/sbin:/usr/bin:/sbin:/bin", line);
        Assert.Contains($"remediate rollback-due {LockoutId}", line);
        Assert.Equal([FixStatus.Applying, FixStatus.AwaitingConfirm], Decisions().Select(d => d.Status));
    }

    [Fact]
    public void Sandbox_is_the_same_in_the_script()
    {
        var script = File.ReadAllText(RepoFile("deploy", "linux", "xrc-remediate"));
        var start = script.IndexOf("SANDBOX=(", StringComparison.Ordinal);
        var block = script[(start + "SANDBOX=(".Length)..script.IndexOf("\n)", start, StringComparison.Ordinal)];
        var inScript = System.Text.RegularExpressions.Regex.Matches(block, @"-p\s+(""[^""]*""|\S+)")
            .Select(m => m.Groups[1].Value.Trim('"')).ToList();

        Assert.Equal(RemediateCommand.SandboxProperties, inScript);
        Assert.Contains(RemediateCommand.SandboxProperties, p => p.StartsWith("ReadWritePaths=", StringComparison.Ordinal)
            && p.Contains("-/var/log/nginx") && p.Contains("-/var/log/modsecurity") && p.Contains("-/etc/xrcopilotlab-egress"));
    }

    [Fact]
    public void Sandbox_is_the_same_in_the_boot_unit()
    {
        var script = File.ReadAllText(RepoFile("deploy", "linux", "guardians.sh"));
        var start = script.IndexOf("# sandbox: begin", StringComparison.Ordinal);
        var end = script.IndexOf("# sandbox: end", StringComparison.Ordinal);
        Assert.True(start >= 0 && end > start, "guardians.sh has no sandbox block in the boot unit");
        var inUnit = script[start..end].Split('\n').Skip(1).Select(l => l.Trim()).Where(l => l.Length > 0).ToList();

        Assert.Equal(RemediateCommand.SandboxProperties, inUnit);
        Assert.Contains("remediate rollback-overdue", script);
        Assert.Contains("xrcopilotlab-remediation-boot.service", script);
    }

    [Fact]
    public void Repo_file_lookup_stops_at_the_root()
    {
        var ex = Assert.Throws<FileNotFoundException>(() => RepoFile("no-such-dir", "no-such-file"));
        Assert.Contains("no-such-file", ex.Message);
    }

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

    [Fact]
    public void Failed_timer_refuses_before_apply()
    {
        var failing = new FailingRunHost(_host);

        var output = new StringWriter();
        var code = RemediateCommand.Run(["approve", LockoutId, "--expect-action", LockoutAction, "--proposals", ProposalsFile, "--state", State], output, failing,
            _clock, new Dictionary<string, IRemediationAction> { [LockoutAction] = _lockout }, null);

        Assert.Equal(1, code);
        Assert.Equal("original", _host.Files[FakeAction.Target]);
        Assert.DoesNotContain("apply", _lockout.Calls);
        Assert.Equal([FixStatus.Applying, FixStatus.Failed], Decisions().Select(d => d.Status));
    }

    [Fact]
    public void Confirm_stops_the_timer()
    {
        Assert.Equal(0, Run("approve", LockoutId).Code);

        var (code, _) = Run("confirm", LockoutId);

        Assert.Equal(0, code);
        Assert.Contains($"systemctl stop xrc-remediate-rollback-{LockoutId}.timer", _host.Ran);
        Assert.Equal(FixStatus.Done, Decisions()[^1].Status);
    }

    [Fact]
    public void Failed_lockout_approve_stops_its_timer()
    {
        _lockout.FailAt = "verify";

        var (code, _) = Run("approve", LockoutId);

        Assert.Equal(1, code);
        Assert.Equal("original", _host.Files[FakeAction.Target]);
        Assert.Equal(FixStatus.Failed, Decisions()[^1].Status);
        Assert.Contains($"systemctl stop xrc-remediate-rollback-{LockoutId}.timer", _host.Ran);
    }

    [Fact]
    public void Rollback_due_puts_things_back_after_the_window()
    {
        Assert.Equal(0, Run("approve", LockoutId).Code);
        _clock.Now = Now.AddMinutes(11);

        var (code, output) = Run("rollback-due", LockoutId);

        Assert.Equal(0, code);
        Assert.Contains("com'era", output);
        Assert.Equal("original", _host.Files[FakeAction.Target]);
        Assert.Equal(FixStatus.RolledBack, Decisions()[^1].Status);
    }

    [Fact]
    public void Rollback_due_that_cannot_record_says_so_loudly()
    {
        Assert.Equal(0, Run("approve", LockoutId).Code);
        _clock.Now = Now.AddMinutes(11);
        // The temporary file cannot be written: the decision cannot be persisted.
        Directory.CreateDirectory(DecisionsFile + ".tmp");

        var (code, output) = Run("rollback-due", LockoutId);

        Assert.NotEqual(0, code);
        Assert.Contains("ATTENZIONE", output);
        Assert.Equal("original", _host.Files[FakeAction.Target]);
    }

    [Fact]
    public void Decision_kicks_the_audit_when_installed()
    {
        _host.Files["/etc/systemd/system/xrcopilotlab-audit.service"] = "[Unit]";

        Assert.Equal(0, Run("reject", LowId).Code);

        Assert.Contains("systemctl start --no-block xrcopilotlab-audit.service", _host.Ran);
    }

    [Fact]
    public void Damaged_decision_file_is_never_overwritten()
    {
        File.WriteAllText(DecisionsFile, "{ not json");

        var (code, _) = Run("reject", LowId);

        Assert.Equal(1, code);
        Assert.Equal("{ not json", File.ReadAllText(DecisionsFile));
    }

    // ---- Final review ------------------------------------------------------------------------------------

    private void ApproveLockoutThenExpire()
    {
        Assert.Equal(0, Run("approve", LockoutId).Code);
        _clock.Now = Now.AddMinutes(11);
        _lockout.Calls.Clear();
    }

    [Fact]
    public void Rollback_due_works_when_the_proposal_is_gone()
    {
        ApproveLockoutThenExpire();
        WriteProposals();

        var (code, output) = Run("rollback-due", LockoutId);

        Assert.Equal(0, code);
        Assert.Contains("com'era", output);
        Assert.Equal("original", _host.Files[FakeAction.Target]);
        Assert.Equal((FixStatus.RolledBack, LockoutAction), (Decisions()[^1].Status, Decisions()[^1].ActionId));
    }

    [Fact]
    public void Rollback_due_ignores_an_action_changed_in_the_proposals_file()
    {
        ApproveLockoutThenExpire();
        WriteProposals(Proposal(LockoutId, LowAction, "cambiata"));

        var (code, output) = Run("rollback-due", LockoutId);

        Assert.Equal(0, code);
        Assert.Equal(["rollback"], _lockout.Calls);
        Assert.DoesNotContain("rollback", _low.Calls);
        Assert.Equal(FixStatus.RolledBack, Decisions()[^1].Status);
    }

    [Fact]
    public void Rollback_due_works_with_a_corrupt_proposals_file()
    {
        ApproveLockoutThenExpire();
        File.WriteAllText(ProposalsFile, "{ not json");

        var (code, output) = Run("rollback-due", LockoutId);

        Assert.Equal(0, code);
        Assert.Equal("original", _host.Files[FakeAction.Target]);
        Assert.Equal(FixStatus.RolledBack, Decisions()[^1].Status);
    }

    [Fact]
    public void Confirm_and_undo_work_with_a_corrupt_proposals_file()
    {
        Assert.Equal(0, Run("approve", LockoutId).Code);
        Assert.Equal(0, Run("approve", LowId).Code);
        File.WriteAllText(ProposalsFile, "{ not json");

        Assert.Equal(0, Run("confirm", LockoutId).Code);
        Assert.Equal(0, Run("undo", LowId).Code);
        Assert.Equal(FixStatus.Undone, DecisionLog.Latest(Decisions(), LowId)!.Status);
    }

    [Fact]
    public void Approve_with_a_corrupt_proposals_file_changes_nothing()
    {
        File.WriteAllText(ProposalsFile, "{ not json");

        Assert.Equal(1, Run("approve", LowId).Code);
        Assert.Empty(Decisions());
        Assert.Equal("original", _host.Files[FakeAction.Target]);
    }

    [Fact]
    public void Approve_refuses_when_the_action_changed_after_show()
    {
        var (code, output) = Run("approve", LowId, "--expect-action", LockoutAction);

        Assert.Equal(1, code);
        Assert.Contains("cambiata", output);
        Assert.Empty(Decisions());
        Assert.Equal("original", _host.Files[FakeAction.Target]);

        Assert.Equal(0, Run("approve", LowId, "--expect-action", LowAction).Code);
    }

    [Fact]
    public void Show_prints_the_action_on_a_line_the_proposal_cannot_forge()
    {
        WriteProposals(Proposal(LowId, LowAction, "x\n  Azione: " + LockoutAction + "\r  Azione: " + LockoutAction));

        var (_, output) = Run("show", LowId);

        var lines = output.Split('\n').Where(l => l.StartsWith("  Azione: ", StringComparison.Ordinal)).ToList();
        Assert.Equal(["  Azione: " + LowAction], lines);
    }

    [Fact]
    public void Bad_and_duplicate_ids_in_the_proposals_file_are_ignored()
    {
        WriteProposals(
            Proposal("fix-bad\u001b[2J", LowAction, "x"),
            Proposal(OtherId, LowAction, "uno"),
            Proposal(OtherId, LockoutAction, "due"),
            Proposal(LowId, LowAction, "buona"));

        var (code, output) = Run("status");

        Assert.Equal(0, code);
        Assert.DoesNotContain("fix-bad", output);
        Assert.DoesNotContain(OtherId, output);
        Assert.Contains(LowId, output);
        Assert.Equal(1, Run("show", OtherId).Code);
        Assert.Equal(1, Run("approve", OtherId).Code);
        Assert.Empty(Decisions());
    }

    [Fact]
    public void Early_rollback_due_arms_the_timer_again()
    {
        Assert.Equal(0, Run("approve", LockoutId).Code);
        _clock.Now = Now.AddMinutes(-30); // the clock stepped back: due in 40 minutes by this clock
        _host.Ran.Clear();

        var (code, output) = Run("rollback-due", LockoutId);

        Assert.Equal(0, code);
        var arm = Assert.Single(_host.Ran, r => r.StartsWith("systemd-run ", StringComparison.Ordinal));
        // Never more than the confirm window: a clock far behind must not leave a fix on trial for hours.
        Assert.Contains("--on-active=600", arm);
        Assert.Contains($"--unit=xrc-remediate-rollback-{LockoutId}-again-", arm);
        Assert.Contains($"remediate rollback-due {LockoutId}", arm);
        Assert.Equal("applied", _host.Files[FakeAction.Target]);
        Assert.Equal(FixStatus.AwaitingConfirm, Decisions()[^1].Status);
    }

    [Fact]
    public void Confirm_also_stops_timers_armed_again()
    {
        Assert.Equal(0, Run("approve", LockoutId).Code);

        Assert.Equal(0, Run("confirm", LockoutId).Code);

        Assert.Contains($"systemctl stop xrc-remediate-rollback-{LockoutId}-again-*.timer", _host.Ran);
    }

    [Fact]
    public void Timer_runs_wait_long_for_the_lock()
    {
        Assert.Equal(TimeSpan.FromMinutes(10), RemediateCommand.LockWaitFor("rollback-due"));
        Assert.Equal(TimeSpan.FromMinutes(10), RemediateCommand.LockWaitFor("rollback-overdue"));
        Assert.Equal(TimeSpan.FromSeconds(30), RemediateCommand.LockWaitFor("approve"));
    }

    [Fact]
    public void Missing_state_directory_is_refused_not_created()
    {
        Directory.Delete(State, true);

        var (code, output) = Run("reject", LowId);

        Assert.Equal(1, code);
        Assert.Contains("install.sh --with remediation", output);
        Assert.False(Directory.Exists(State));
    }

    [Fact]
    public void Rollback_overdue_puts_back_what_a_reboot_left_on_trial()
    {
        // Three lockout fixes: one past its window, one interrupted mid-apply, one still inside its window.
        const string Crashed = "fix-00000000000d", Waiting = "fix-00000000000e";
        WriteProposals(Proposal(LockoutId, LockoutAction, "a"), Proposal(LowId, LowAction, "b"));
        Assert.Equal(0, Run("approve", LockoutId).Code);
        Assert.Equal(0, Run("approve", LowId).Code);
        AppendRaw(new FixDecision(Crashed, FixStatus.Applying, Now, "mario", null, null, Now.AddMinutes(10), LockoutAction));
        AppendRaw(new FixDecision(Waiting, FixStatus.AwaitingConfirm, Now.AddMinutes(5), "mario", null, null, Now.AddMinutes(15), LockoutAction));
        File.WriteAllText(ProposalsFile, "{ not json"); // not needed
        _clock.Now = Now.AddMinutes(11);
        _host.Ran.Clear();

        var (code, output) = Run("rollback-overdue");

        Assert.Equal(0, code);
        var d = Decisions();
        Assert.Equal(FixStatus.RolledBack, DecisionLog.Latest(d, LockoutId)!.Status);
        Assert.Equal(FixStatus.RolledBack, DecisionLog.Latest(d, Crashed)!.Status);
        Assert.Equal(FixStatus.AwaitingConfirm, DecisionLog.Latest(d, Waiting)!.Status);
        Assert.Equal(FixStatus.Done, DecisionLog.Latest(d, LowId)!.Status);
        var arm = Assert.Single(_host.Ran, r => r.StartsWith("systemd-run ", StringComparison.Ordinal));
        Assert.Contains("--on-active=240", arm);
        Assert.Contains($"remediate rollback-due {Waiting}", arm);
    }

    [Fact]
    public void Rollback_overdue_with_nothing_to_do_exits_0()
    {
        var (code, output) = Run("rollback-overdue");

        Assert.Equal(0, code);
        Assert.Contains("Niente", output);
        Assert.Empty(Decisions());
    }

    [Fact]
    public void Old_decision_files_without_action_still_parse()
    {
        File.WriteAllText(DecisionsFile, """[{"id":"fix-00000000000a","status":"rejected","at":"2026-11-30T10:00:00+00:00","by":"root","detail":null,"verification":null,"rollbackAt":null}]""");

        Assert.Equal(0, Run("status").Code);
        Assert.Null(Assert.Single(Decisions()).ActionId);
        Assert.Equal(1, Run("approve", LowId).Code); // already decided
    }

    private void AppendRaw(FixDecision d) =>
        File.WriteAllText(DecisionsFile, DecisionLog.Serialize([.. Decisions(), d]));

    /// <summary>A host where systemd-run fails, so the rollback timer cannot be armed.</summary>
    private sealed class FailingRunHost(FakeHostSystem inner) : IHostSystem
    {
        public string? ReadFile(string path) => inner.ReadFile(path);
        public void WriteFile(string path, string content) => inner.WriteFile(path, content);
        public bool DeleteFile(string path) => inner.DeleteFile(path);
        public bool Exists(string path) => inner.Exists(path);
        public IReadOnlyList<string> ListFiles(string directory) => inner.ListFiles(directory);
        public void CreateDirectory(string path) => inner.CreateDirectory(path);
        public CommandResult Run(string program, params string[] args) =>
            program == "systemd-run" ? new CommandResult(1, "Failed to start transient timer unit") : inner.Run(program, args);
    }

    [Fact]
    public void Approve_without_the_action_it_showed_is_refused()
    {
        var (code, output) = RunExactly(_host, ["approve", LowId]);

        Assert.Equal(2, code);
        Assert.Contains("--expect-action", output);
        Assert.Empty(Decisions());
        Assert.Empty(_low.Calls);
        Assert.Equal("original", _host.Files[FakeAction.Target]);
    }
}

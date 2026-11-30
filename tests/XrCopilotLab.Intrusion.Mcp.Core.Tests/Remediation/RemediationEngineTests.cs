using XrCopilotLab.Intrusion.Mcp.Core.Fixes;
using XrCopilotLab.Intrusion.Mcp.Core.Remediation;
using Xunit;

namespace XrCopilotLab.Intrusion.Mcp.Core.Tests.Remediation;

public class RemediationEngineTests
{
    private const string Id = "fix-0123456789ab";
    private const string LowAction = "enable-auto-updates";
    private const string LockoutAction = "ssh-disable-password-auth";
    private const string Backups = "/var/lib/xrc-remediate/backups";
    private static readonly DateTimeOffset Now = new(2026, 11, 30, 12, 0, 0, TimeSpan.Zero);
    private static readonly TimeSpan Window = TimeSpan.FromMinutes(10);

    private readonly FakeHostSystem _host = new();
    private readonly ManualClock _clock = new(Now);
    private readonly FakeAction _low = new(LowAction);
    private readonly FakeAction _lockout = new(LockoutAction);
    private readonly List<FixDecision> _persisted = [];
    private readonly List<(string Id, DateTimeOffset At, string[] StepsBefore, int PersistedBefore)> _armed = [];
    private string? _persistFailsOn;
    private bool _armThrows;

    public RemediationEngineTests() => _host.Files[FakeAction.Target] = "original";

    private RemediationEngine Engine() => new(_host,
        new Dictionary<string, IRemediationAction> { [LowAction] = _low, [LockoutAction] = _lockout },
        Backups, _clock, Window, Persist, Arm);

    private void Persist(FixDecision d)
    {
        if (d.Status == _persistFailsOn) throw new IOException("disco pieno");
        _persisted.Add(d);
    }

    private void Arm(string id, DateTimeOffset at)
    {
        _armed.Add((id, at, [.. _lockout.Calls], _persisted.Count));
        if (_armThrows) throw new InvalidOperationException("systemd-run non disponibile");
    }

    private static Proposal Action(string actionId = LowAction, string id = Id, DateTimeOffset? at = null) =>
        new(id, FixKinds.Action, actionId, "finding", "high", "Titolo", "perche", null, null, "mcp", "client", at ?? Now.AddHours(-1));

    private static Proposal AdviceProposal(string id = Id) =>
        new(id, FixKinds.Advice, null, "ssh-root-login", "high", "Consiglio", null, "fai a mano", "rm -rf /", "mcp", "client", Now.AddHours(-1));

    private static FixDecision D(string status, int minutesAgo = 5, DateTimeOffset? rollbackAt = null) =>
        new(Id, status, Now.AddMinutes(-minutesAgo), "root", null, null, rollbackAt);

    private void AssertRefused(EngineResult r)
    {
        Assert.False(r.Ok);
        Assert.Empty(r.NewDecisions);
        Assert.Empty(_persisted);
        Assert.False(r.CancelRollback);
        Assert.False(string.IsNullOrWhiteSpace(r.Message));
    }

    private void AssertHostUntouched()
    {
        Assert.Equal("original", _host.Files[FakeAction.Target]);
        Assert.Empty(_low.Calls);
        Assert.Empty(_lockout.Calls);
        Assert.Empty(_host.Ran);
        Assert.Empty(_armed);
    }

    private static IReadOnlyList<FixDecision> After(IReadOnlyList<FixDecision> history, EngineResult r) => [.. history, .. r.NewDecisions];

    // ---- Approve: refusals -------------------------------------------------------------------------------

    [Theory]
    [InlineData("fix-1; rm -rf /")]
    [InlineData("fix-0123456789AB")]
    [InlineData("fix-0123456789ab\n")]
    [InlineData("../../etc/passwd")]
    [InlineData("")]
    public void Bad_id_is_refused_before_anything(string id)
    {
        var e = Engine();
        // Even a proposal "matching" the bad id must not get further than the id check.
        var p = Action(id: id);
        foreach (var r in new[] { e.Approve(p, id, [], "root"), e.Reject(p, id, [], "root"), e.Done(AdviceProposal(id), id, [], "root"),
                     e.Confirm(id, [D(FixStatus.AwaitingConfirm) with { Id = id }], "root"),
                     e.RollbackDue(p, id, [D(FixStatus.AwaitingConfirm) with { Id = id }]), e.Undo(p, id, [D(FixStatus.Done) with { Id = id }], "root") })
        {
            AssertRefused(r);
            Assert.Contains("Id non valido", r.Message);
        }
        AssertHostUntouched();
        Assert.Empty(_host.Directories);
    }

    [Fact]
    public void Missing_or_mismatched_proposal_is_refused()
    {
        var e = Engine();
        AssertRefused(e.Approve(null, Id, [], "root"));
        AssertRefused(e.Approve(Action(id: "fix-ffffffffffff"), Id, [], "root"));
        AssertHostUntouched();
    }

    [Fact]
    public void Expired_is_refused()
    {
        var r = Engine().Approve(Action(at: Now - ProposalLimits.Expiry - TimeSpan.FromMinutes(1)), Id, [], "root");
        AssertRefused(r);
        Assert.Contains("scaduta", r.Message);
        AssertHostUntouched();
    }

    [Theory]
    [InlineData(FixStatus.Rejected)]
    [InlineData(FixStatus.Done)]
    [InlineData(FixStatus.Failed)]
    [InlineData(FixStatus.AwaitingConfirm)]
    [InlineData(FixStatus.RolledBack)]
    [InlineData(FixStatus.Undone)]
    public void Already_decided_is_refused(string status)
    {
        var r = Engine().Approve(Action(), Id, [D(status)], "root");
        AssertRefused(r);
        Assert.Contains(status, r.Message);
        AssertHostUntouched();
    }

    [Fact]
    public void Applying_left_by_a_crash_is_refused_with_undo_hint()
    {
        var r = Engine().Approve(Action(), Id, [D(FixStatus.Applying)], "root");
        AssertRefused(r);
        Assert.Contains($"xrc-remediate undo {Id}", r.Message);
        AssertHostUntouched();
    }

    [Fact]
    public void Manual_only_is_refused_with_commands_hint()
    {
        var r = Engine().Approve(Action("install-fail2ban"), Id, [], "root");
        AssertRefused(r);
        Assert.Contains(string.Join("\n", FixCatalog.Find("install-fail2ban")!.ManualCommands), r.Message);
        AssertHostUntouched();
    }

    [Fact]
    public void Unknown_or_unimplemented_action_is_refused()
    {
        var e = Engine();
        AssertRefused(e.Approve(Action("rm-rf-everything"), Id, [], "root"));
        var r = e.Approve(Action("nginx-modern-tls"), Id, [], "root"); // in the catalogue, no code behind it here
        AssertRefused(r);
        Assert.Contains(FixCatalog.Find("nginx-modern-tls")!.ManualCommands[0], r.Message);
        AssertHostUntouched();
    }

    [Fact]
    public void Advice_kind_cannot_be_approved_only_done()
    {
        var e = Engine();
        var r = e.Approve(AdviceProposal(), Id, [], "root");
        AssertRefused(r);
        Assert.DoesNotContain("rm -rf", r.Message); // received text is never echoed as something to run
        AssertHostUntouched();

        var done = e.Done(AdviceProposal(), Id, [], "mario");
        Assert.True(done.Ok);
        var d = Assert.Single(done.NewDecisions);
        Assert.Equal((Id, FixStatus.Done, "mario", Now), (d.Id, d.Status, d.By, d.At));
        Assert.Null(d.Verification);
        AssertHostUntouched();

        // Done is for advice only, and only once.
        _persisted.Clear();
        AssertRefused(e.Done(Action(), Id, [], "root"));
        AssertRefused(e.Done(AdviceProposal(), Id, [d], "root"));
    }

    [Fact]
    public void Failed_precheck_changes_nothing()
    {
        _low.FailAt = "precheck";
        var r = Engine().Approve(Action(), Id, [], "root");
        AssertRefused(r);
        Assert.Contains("precheck fallito", r.Message);
        Assert.Equal(["precheck"], _low.Calls);
        Assert.Equal("original", _host.Files[FakeAction.Target]);
        Assert.Empty(_host.Directories);
    }

    [Fact]
    public void Throwing_precheck_changes_nothing()
    {
        _low.ThrowAt = "precheck";
        var r = Engine().Approve(Action(), Id, [], "root");
        AssertRefused(r);
        Assert.Contains("precheck esploso", r.Message);
        Assert.Equal("original", _host.Files[FakeAction.Target]);
    }

    // ---- Approve: apply, verify, rollback ----------------------------------------------------------------

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Failed_apply_rolls_back(bool throws)
    {
        if (throws) _low.ThrowAt = "apply"; else _low.FailAt = "apply";
        var r = Engine().Approve(Action(), Id, [], "root");

        Assert.False(r.Ok);
        Assert.Equal(["precheck", "apply", "rollback"], _low.Calls);
        Assert.Equal("original", _host.Files[FakeAction.Target]);
        Assert.Equal([FixStatus.Applying, FixStatus.Failed], r.NewDecisions.Select(d => d.Status));
        Assert.Contains(throws ? "apply esploso" : "apply fallito", r.NewDecisions[1].Detail);
        Assert.Equal(DecisionLog.Latest(r.NewDecisions, Id), r.NewDecisions[1]);
    }

    [Fact]
    public void Failed_verify_rolls_back()
    {
        _low.FailAt = "verify";
        var r = Engine().Approve(Action(), Id, [], "root");

        Assert.False(r.Ok);
        Assert.Equal(["precheck", "apply", "verify", "rollback"], _low.Calls);
        Assert.Equal("original", _host.Files[FakeAction.Target]);
        Assert.Equal([FixStatus.Applying, FixStatus.Failed], r.NewDecisions.Select(d => d.Status));
        Assert.Contains("verify fallito", r.NewDecisions[1].Detail);
        Assert.NotEqual("verified", r.NewDecisions[1].Verification);
    }

    [Fact]
    public void Failed_verify_on_lockout_rolls_back_at_once_without_waiting()
    {
        _lockout.FailAt = "verify";
        var r = Engine().Approve(Action(LockoutAction), Id, [], "root");

        Assert.Equal(["precheck", "apply", "verify", "rollback"], _lockout.Calls);
        Assert.Equal(FixStatus.Failed, r.NewDecisions[^1].Status);
        Assert.Null(r.NewDecisions[^1].RollbackAt);
    }

    [Fact]
    public void Failed_rollback_is_said_loudly()
    {
        _low.FailAt = "verify";
        _low.ThrowAt = "rollback";
        var r = Engine().Approve(Action(), Id, [], "root");

        Assert.False(r.Ok);
        Assert.Equal(FixStatus.Failed, r.NewDecisions[^1].Status);
        Assert.Contains("rollback esploso", r.NewDecisions[^1].Detail);
        Assert.Contains("ripristino non riuscito", r.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Low_risk_is_done_verified()
    {
        var r = Engine().Approve(Action(), Id, [], "mario rossi <root>");

        Assert.True(r.Ok);
        Assert.Equal(["precheck", "apply", "verify"], _low.Calls);
        Assert.Equal("applied", _host.Files[FakeAction.Target]);
        Assert.Equal([FixStatus.Applying, FixStatus.Done], r.NewDecisions.Select(d => d.Status));
        Assert.All(r.NewDecisions, d => Assert.Equal("mario rossi <root>", d.By));
        Assert.All(r.NewDecisions, d => Assert.Equal(Id, d.Id));
        Assert.Equal("verified", r.NewDecisions[1].Verification);
        Assert.Null(r.NewDecisions[1].RollbackAt);
        Assert.False(r.CancelRollback);
        Assert.Empty(_armed); // low risk arms no timer
        Assert.Equal(r.NewDecisions[1], DecisionLog.Latest(r.NewDecisions, Id));
    }

    [Fact]
    public void Backups_go_in_their_own_directory_created_before_apply()
    {
        Engine().Approve(Action(), Id, [], "root");
        var dir = Path.Combine(Backups, Id);
        Assert.Equal(dir, _low.LastBackupDir);
        Assert.Contains(dir, _host.Directories);
    }

    [Fact]
    public void Applying_is_handed_over_before_apply_runs()
    {
        var seenAtApply = -1;
        var spy = new SpyAction(LowAction, () => seenAtApply = _persisted.Count);
        var e = new RemediationEngine(_host, new Dictionary<string, IRemediationAction> { [LowAction] = spy },
            Backups, _clock, Window, d => _persisted.Add(d));

        var r = e.Approve(Action(), Id, [], "root");

        Assert.Equal(1, seenAtApply);
        Assert.Equal(FixStatus.Applying, _persisted[0].Status);
        Assert.Equal(r.NewDecisions, _persisted);
    }

    [Fact]
    public void Lockout_waits_for_confirm_with_rollback_time()
    {
        var r = Engine().Approve(Action(LockoutAction), Id, [], "root");

        Assert.True(r.Ok);
        Assert.False(r.CancelRollback);
        Assert.Equal([FixStatus.Applying, FixStatus.AwaitingConfirm], r.NewDecisions.Select(d => d.Status));
        Assert.Equal(Now + Window, r.NewDecisions[0].RollbackAt);
        Assert.Equal(Now + Window, r.NewDecisions[1].RollbackAt);
        // The timer is armed after `applying` is on disk and before Apply touches the host.
        var arm = Assert.Single(_armed);
        Assert.Equal((Id, Now + Window), (arm.Id, arm.At));
        Assert.Equal(["precheck"], arm.StepsBefore);
        Assert.Equal(1, arm.PersistedBefore);
        Assert.Equal("applied", _host.Files[FakeAction.Target]);
        Assert.Contains($"xrc-remediate confirm {Id}", r.Message);
        Assert.Contains("10 minuti", r.Message);
        Assert.DoesNotContain("rollback", _lockout.Calls);
    }

    // ---- Confirm / RollbackDue -------------------------------------------------------------------------

    [Fact]
    public void Confirm_turns_awaiting_into_done_and_cancels_the_timer()
    {
        var history = After([], Engine().Approve(Action(LockoutAction), Id, [], "root"));
        _clock.Now = Now.AddMinutes(3);
        var r = Engine().Confirm(Id, history, "mario");

        Assert.True(r.Ok);
        Assert.True(r.CancelRollback);
        var d = Assert.Single(r.NewDecisions);
        Assert.Equal((FixStatus.Done, "verified", "mario", Now.AddMinutes(3)), (d.Status, d.Verification, d.By, d.At));
        Assert.Equal("applied", _host.Files[FakeAction.Target]);
    }

    [Fact]
    public void Confirm_after_rollback_is_noop()
    {
        var history = After([], Engine().Approve(Action(LockoutAction), Id, [], "root"));
        _clock.Now = Now.AddMinutes(10);
        history = After(history, Engine().RollbackDue(Action(LockoutAction), Id, history));
        Assert.Equal(FixStatus.RolledBack, DecisionLog.Latest(history, Id)!.Status);
        _persisted.Clear();
        _lockout.Calls.Clear();

        var r = Engine().Confirm(Id, history, "mario");
        AssertRefused(r);
        Assert.Contains(FixStatus.RolledBack, r.Message);
        Assert.Empty(_lockout.Calls);
        Assert.Equal("original", _host.Files[FakeAction.Target]);
    }

    [Fact]
    public void Rollback_after_confirm_is_noop()
    {
        var history = After([], Engine().Approve(Action(LockoutAction), Id, [], "root"));
        history = After(history, Engine().Confirm(Id, history, "mario"));
        _persisted.Clear();
        _lockout.Calls.Clear();
        _clock.Now = Now.AddMinutes(10);

        var r = Engine().RollbackDue(Action(LockoutAction), Id, history);
        AssertRefused(r);
        Assert.Empty(_lockout.Calls);
        Assert.Equal("applied", _host.Files[FakeAction.Target]);
    }

    [Fact]
    public void Rollback_due_puts_things_back()
    {
        var history = After([], Engine().Approve(Action(LockoutAction), Id, [], "root"));
        _clock.Now = Now.AddMinutes(10);
        var r = Engine().RollbackDue(Action(LockoutAction), Id, history);

        Assert.True(r.Ok);
        var d = Assert.Single(r.NewDecisions);
        Assert.Equal(FixStatus.RolledBack, d.Status);
        Assert.Equal("original", _host.Files[FakeAction.Target]);
        Assert.Equal(Path.Combine(Backups, Id), _lockout.LastBackupDir);
    }

    [Fact]
    public void Failed_rollback_due_is_recorded_as_failed()
    {
        var history = After([], Engine().Approve(Action(LockoutAction), Id, [], "root"));
        _lockout.FailAt = "rollback";
        _clock.Now = Now + Window;
        var r = Engine().RollbackDue(Action(LockoutAction), Id, history);

        Assert.False(r.Ok);
        Assert.Equal(FixStatus.Failed, Assert.Single(r.NewDecisions).Status);
        Assert.Contains("rollback fallito", r.NewDecisions[0].Detail);
    }

    // ---- Reject / Undo ---------------------------------------------------------------------------------

    [Fact]
    public void Reject_only_from_proposed()
    {
        var e = Engine();
        var r = e.Reject(Action(), Id, [], "mario");
        Assert.True(r.Ok);
        var d = Assert.Single(r.NewDecisions);
        Assert.Equal((FixStatus.Rejected, "mario"), (d.Status, d.By));
        AssertHostUntouched();

        _persisted.Clear();
        AssertRefused(e.Reject(Action(), Id, [d], "mario"));
        AssertRefused(e.Reject(Action(), Id, [D(FixStatus.AwaitingConfirm)], "mario"));
        AssertRefused(e.Reject(Action(at: Now.AddDays(-8)), Id, [], "mario"));
        AssertRefused(e.Reject(null, Id, [], "mario"));
    }

    [Fact]
    public void Undo_only_after_done()
    {
        var e = Engine();
        foreach (var status in new[] { FixStatus.Rejected, FixStatus.AwaitingConfirm, FixStatus.Failed, FixStatus.RolledBack, FixStatus.Undone })
            AssertRefused(e.Undo(Action(), Id, [D(status)], "root"));
        AssertRefused(e.Undo(Action(), Id, [], "root"));
        AssertRefused(e.Undo(AdviceProposal(), Id, [D(FixStatus.Done)], "root"));
        AssertHostUntouched();

        var history = After([], e.Approve(Action(), Id, [], "root"));
        _persisted.Clear();
        _clock.Now = Now.AddDays(1);
        var r = e.Undo(Action(), Id, history, "mario");

        Assert.True(r.Ok);
        var d = Assert.Single(r.NewDecisions);
        Assert.Equal((FixStatus.Undone, "mario"), (d.Status, d.By));
        Assert.Equal("original", _host.Files[FakeAction.Target]);
        Assert.Equal("rollback", _low.Calls[^1]);
    }

    [Fact]
    public void Undo_after_a_crash_mid_apply_rolls_back()
    {
        _host.Files[FakeAction.Target] = "half-applied";
        _host.Files[Path.Combine(Backups, Id) + "/fix.conf"] = "original";
        var r = Engine().Undo(Action(), Id, [D(FixStatus.Applying)], "root");

        Assert.True(r.Ok);
        Assert.Equal(FixStatus.Undone, Assert.Single(r.NewDecisions).Status);
        Assert.Equal("original", _host.Files[FakeAction.Target]);
    }

    [Fact]
    public void Failed_undo_leaves_the_state_to_retry()
    {
        var history = After([], Engine().Approve(Action(), Id, [], "root"));
        _persisted.Clear();
        _low.FailAt = "rollback";
        var r = Engine().Undo(Action(), Id, history, "root");

        AssertRefused(r);
        Assert.Contains("rollback fallito", r.Message);
    }

    // ---- Fix round 1: safety net armed before Apply, persist failures, crash recovery, clock ---------------

    [Fact]
    public void Arm_failing_changes_nothing()
    {
        _armThrows = true;
        var r = Engine().Approve(Action(LockoutAction), Id, [], "root");

        Assert.False(r.Ok);
        Assert.Equal(["precheck"], _lockout.Calls);
        Assert.Equal("original", _host.Files[FakeAction.Target]);
        Assert.Equal([FixStatus.Applying, FixStatus.Failed], r.NewDecisions.Select(d => d.Status));
        Assert.Contains("impossibile programmare il ritorno automatico: nulla è stato cambiato", r.NewDecisions[1].Detail);
        Assert.Equal(r.NewDecisions, _persisted);
    }

    [Fact]
    public void Lockout_without_a_timer_is_not_applied()
    {
        var e = new RemediationEngine(_host, new Dictionary<string, IRemediationAction> { [LockoutAction] = _lockout },
            Backups, _clock, Window, Persist);
        var r = e.Approve(Action(LockoutAction), Id, [], "root");

        Assert.False(r.Ok);
        Assert.Equal(["precheck"], _lockout.Calls);
        Assert.Equal("original", _host.Files[FakeAction.Target]);
        Assert.Equal(FixStatus.Failed, r.NewDecisions[^1].Status);
    }

    [Fact]
    public void Persist_failing_before_apply_changes_nothing()
    {
        _persistFailsOn = FixStatus.Applying;
        var r = Engine().Approve(Action(LockoutAction), Id, [], "root");

        AssertRefused(r);
        Assert.Equal(["precheck"], _lockout.Calls);
        Assert.Equal("original", _host.Files[FakeAction.Target]);
        Assert.Empty(_armed);
    }

    [Theory]
    [InlineData(LowAction, FixStatus.Done)]
    [InlineData(LockoutAction, FixStatus.AwaitingConfirm)]
    public void Persist_failing_after_apply_rolls_back(string actionId, string failingStatus)
    {
        _persistFailsOn = failingStatus;
        var action = actionId == LowAction ? _low : _lockout;
        var r = Engine().Approve(Action(actionId), Id, [], "root");

        Assert.False(r.Ok);
        Assert.Equal(["precheck", "apply", "verify", "rollback"], action.Calls);
        Assert.Equal("original", _host.Files[FakeAction.Target]);
        Assert.Contains("non registrat", r.Message);
        Assert.Equal(FixStatus.Failed, r.NewDecisions[^1].Status);
        Assert.Equal(FixStatus.Failed, _persisted[^1].Status);
    }

    [Fact]
    public void Rollback_due_from_lockout_applying_rolls_back()
    {
        _host.Files[FakeAction.Target] = "half-applied";
        _host.Files[Path.Combine(Backups, Id) + "/fix.conf"] = "original";
        // A crash right after Apply: `applying` is the last line, its RollbackAt not reached yet.
        var r = Engine().RollbackDue(Action(LockoutAction), Id, [D(FixStatus.Applying, 1, Now.AddMinutes(9))]);

        Assert.True(r.Ok);
        Assert.Equal(FixStatus.RolledBack, Assert.Single(r.NewDecisions).Status);
        Assert.Equal("original", _host.Files[FakeAction.Target]);
    }

    [Fact]
    public void Rollback_due_from_low_risk_applying_is_noop()
    {
        AssertRefused(Engine().RollbackDue(Action(), Id, [D(FixStatus.Applying)]));
        AssertHostUntouched();
    }

    [Fact]
    public void Early_rollback_due_is_noop()
    {
        var history = After([], Engine().Approve(Action(LockoutAction), Id, [], "root"));
        _persisted.Clear();
        _lockout.Calls.Clear();
        _clock.Now = Now + Window - TimeSpan.FromSeconds(1);

        AssertRefused(Engine().RollbackDue(Action(LockoutAction), Id, history));
        Assert.Empty(_lockout.Calls);
        Assert.Equal("applied", _host.Files[FakeAction.Target]);
    }

    [Fact]
    public void Rollback_due_refuses_advice()
    {
        AssertRefused(Engine().RollbackDue(AdviceProposal(), Id, [D(FixStatus.AwaitingConfirm, 20, Now.AddMinutes(-10))]));
        AssertHostUntouched();
    }

    [Fact]
    public void Clock_going_backwards_keeps_order()
    {
        var history = After([], Engine().Approve(Action(LockoutAction), Id, [], "root"));
        _clock.Now = Now.AddHours(-1);
        var r = Engine().Confirm(Id, history, "mario");

        var d = Assert.Single(r.NewDecisions);
        Assert.True(d.At >= history[^1].At);
        Assert.Equal(FixStatus.Done, DecisionLog.Latest(After(history, r), Id)!.Status);
    }

    // ---- Final review: the action comes from the executor's own history -----------------------------------

    [Fact]
    public void Approve_records_the_action_on_every_decision()
    {
        var r = Engine().Approve(Action(LockoutAction), Id, [], "root");

        Assert.All(r.NewDecisions, d => Assert.Equal(LockoutAction, d.ActionId));
        var history = After([], r);
        Assert.Equal(LockoutAction, Assert.Single(Engine().Confirm(Id, history, "mario").NewDecisions).ActionId);
    }

    [Fact]
    public void Rollback_due_works_without_the_proposal()
    {
        var history = After([], Engine().Approve(Action(LockoutAction), Id, [], "root"));
        _clock.Now = Now + Window;

        var r = Engine().RollbackDue(null, Id, history);

        Assert.True(r.Ok, r.Message);
        Assert.Equal(FixStatus.RolledBack, Assert.Single(r.NewDecisions).Status);
        Assert.Equal(LockoutAction, r.NewDecisions[0].ActionId);
        Assert.Equal("original", _host.Files[FakeAction.Target]);
    }

    [Fact]
    public void Rollback_due_ignores_an_action_changed_in_the_proposal()
    {
        var history = After([], Engine().Approve(Action(LockoutAction), Id, [], "root"));
        _clock.Now = Now + Window;
        _lockout.Calls.Clear();

        // The web side now says the proposal was a low-risk action: the timer still undoes what was applied.
        var r = Engine().RollbackDue(Action(LowAction), Id, history);

        Assert.True(r.Ok, r.Message);
        Assert.Equal(["rollback"], _lockout.Calls);
        Assert.Empty(_low.Calls);
    }

    [Fact]
    public void Old_decisions_without_action_and_without_proposal_refuse_loudly()
    {
        // A decision file from before ActionId existed: the lines have no action.
        var r = Engine().RollbackDue(null, Id, [D(FixStatus.Applying, 21, Now.AddMinutes(-10)), D(FixStatus.AwaitingConfirm, 20, Now.AddMinutes(-10))]);

        AssertRefused(r);
        Assert.Contains("ATTENZIONE", r.Message);
        Assert.Contains("a mano", r.Message);
        AssertHostUntouched();
    }

    [Fact]
    public void Old_decisions_without_action_fall_back_to_the_proposal()
    {
        var r = Engine().RollbackDue(Action(LockoutAction), Id,
            [D(FixStatus.Applying, 21, Now.AddMinutes(-10)), D(FixStatus.AwaitingConfirm, 20, Now.AddMinutes(-10))]);

        Assert.True(r.Ok, r.Message);
        Assert.Equal(["rollback"], _lockout.Calls);
    }

    [Fact]
    public void Undo_works_without_the_proposal()
    {
        var history = After([], Engine().Approve(Action(), Id, [], "root"));

        var r = Engine().Undo(null, Id, history, "mario");

        Assert.True(r.Ok, r.Message);
        Assert.Equal((FixStatus.Undone, LowAction), (r.NewDecisions[0].Status, r.NewDecisions[0].ActionId));
        Assert.Equal("original", _host.Files[FakeAction.Target]);
    }

    [Fact]
    public void Approve_refuses_when_the_action_is_not_the_one_shown()
    {
        var r = Engine().Approve(Action(LockoutAction), Id, [], "root", expectedActionId: LowAction);

        AssertRefused(r);
        Assert.Contains("cambiata", r.Message);
        AssertHostUntouched();

        Assert.True(Engine().Approve(Action(LowAction), Id, [], "root", expectedActionId: LowAction).Ok);
    }

    [Fact]
    public void Early_rollback_due_says_when_it_is_due()
    {
        var history = After([], Engine().Approve(Action(LockoutAction), Id, [], "root"));
        _clock.Now = Now.AddMinutes(-30); // the clock stepped back

        var r = Engine().RollbackDue(null, Id, history);

        Assert.False(r.Ok);
        Assert.Equal(Now + Window, r.NotBefore);
    }

    [Theory]
    [InlineData("ssh-disable-root-login", "NUOVA sessione SSH", "browser")]
    [InlineData("nginx-modern-tls", "browser", "SSH")]
    [InlineData("waf-enable-blocking", "browser", "SSH")]
    public void Confirm_instruction_depends_on_the_action(string actionId, string expected, string absent)
    {
        var action = new FakeAction(actionId);
        var e = new RemediationEngine(_host, new Dictionary<string, IRemediationAction> { [actionId] = action },
            Backups, _clock, Window, Persist, Arm);

        var r = e.Approve(Action(actionId), Id, [], "root");

        Assert.True(r.Ok, r.Message);
        Assert.Contains(expected, r.Message);
        Assert.DoesNotContain(absent, r.Message);
        Assert.Contains($"xrc-remediate confirm {Id}", r.Message);
    }

    private sealed class SpyAction(string id, System.Action onApply) : IRemediationAction
    {
        public string Id { get; } = id;
        public StepResult Precheck(IHostSystem h) => new(true, "");
        public StepResult Apply(IHostSystem h, string backupDir) { onApply(); return new(true, ""); }
        public StepResult Verify(IHostSystem h) => new(true, "");
        public StepResult Rollback(IHostSystem h, string backupDir) => new(true, "");
    }
}

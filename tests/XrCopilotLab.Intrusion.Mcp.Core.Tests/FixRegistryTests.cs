using XrCopilotLab.Intrusion.Mcp.Core.Advice;
using XrCopilotLab.Intrusion.Mcp.Core.Fixes;
using XrCopilotLab.Intrusion.Mcp.Core.Guard;
using Xunit;

namespace XrCopilotLab.Intrusion.Mcp.Core.Tests;

public class FixRegistryTests
{
    private static readonly DateTimeOffset Now = new(2026, 11, 30, 12, 0, 0, TimeSpan.Zero);

    private static Proposal Action(string id = "fix-000000000001", string actionId = "enable-auto-updates", DateTimeOffset? at = null) =>
        new(id, FixKinds.Action, actionId, "updates-auto-off", "medium", "Titolo", "perche", "fai", null, "mcp", "client", at ?? Now.AddHours(-1));

    private static Proposal AdviceProposal(string id = "fix-000000000002") =>
        new(id, FixKinds.Advice, null, "ssh-root-login", "high", "Consiglio", null, "fai a mano", "echo ciao", "mcp", "client", Now.AddHours(-2));

    private static FixDecision D(string id, string status, int minutesAgo, string? verification = null, DateTimeOffset? rollback = null) =>
        new(id, status, Now.AddMinutes(-minutesAgo), "root", null, verification, rollback);

    private static FixesResult Merge(IReadOnlyList<Proposal> p, IReadOnlyList<FixDecision>? d = null, IReadOnlyList<AdviceView>? soc = null,
        IReadOnlyList<PostureFinding>? f = null) =>
        FixRegistry.Merge(p, d ?? [], soc ?? [], f ?? [], true, Now);

    [Fact]
    public void No_decision_is_proposed()
    {
        var item = Assert.Single(Merge([Action()]).Items);
        Assert.Equal(FixStatus.Proposed, item.Status);
        Assert.Equal("sudo xrc-remediate approve fix-000000000001", item.DecideCommand);
        Assert.Equal("low", item.Risk);
        Assert.False(item.ManualOnly);
    }

    [Fact]
    public void Eight_days_old_is_expired()
    {
        var item = Assert.Single(Merge([Action(at: Now.AddDays(-8))]).Items);
        Assert.Equal(FixStatus.Expired, item.Status);
        Assert.Null(item.DecideCommand);
        Assert.True(FixStatus.IsClosed(item.Status));
    }

    [Fact]
    public void Latest_decision_wins()
    {
        var id = "fix-000000000001";
        var item = Assert.Single(Merge([Action()], [D(id, FixStatus.Applying, 30), D(id, FixStatus.Done, 10, "verified"), D(id, FixStatus.AwaitingConfirm, 20)]).Items);
        Assert.Equal(FixStatus.Done, item.Status);
        Assert.Equal("verified", item.Verification);
        Assert.Null(item.DecideCommand);
    }

    [Fact]
    public void Awaiting_confirm_shows_confirm_command_and_rollback_time()
    {
        var id = "fix-000000000001";
        var at = Now.AddMinutes(5);
        var item = Assert.Single(Merge([Action(actionId: "ssh-disable-root-login")], [D(id, FixStatus.AwaitingConfirm, 1, null, at)]).Items);
        Assert.Equal("sudo xrc-remediate confirm fix-000000000001", item.DecideCommand);
        Assert.Equal(at, item.RollbackAt);
        Assert.Equal("lockout", item.Risk);
    }

    [Fact]
    public void Manual_only_has_no_decide_command()
    {
        var item = Assert.Single(Merge([Action(actionId: "install-fail2ban")]).Items);
        Assert.True(item.ManualOnly);
        Assert.Null(item.DecideCommand);
        Assert.NotEmpty(item.ManualCommands);
    }

    [Fact]
    public void Soc_advice_is_included_as_advice_kind()
    {
        var soc = new AdviceView("adv-1", "ssh-root-login", null, "high", "Dal SOC", "chiudi", null, "soc", Now.AddDays(-1), "soc", Now.AddDays(-1),
            "received", null, "open", "evidenza");
        var r = Merge([], soc: [soc]);
        var item = Assert.Single(r.Items);
        Assert.Equal(FixKinds.Advice, item.Kind);
        Assert.Equal("received", item.Status);
        Assert.Equal("open", item.Verification);
        Assert.Equal("evidenza", item.Evidence);
        Assert.Contains("title", r.Untrusted.Fields);
    }

    [Fact]
    public void Untrusted_fields_cover_everything_the_proposer_wrote()
    {
        foreach (var field in new[] { "title", "reason", "recommendation", "command", "findingId", "source", "proposedBy" })
            Assert.Contains(field, FixRegistry.ClientText.Fields);
    }

    [Fact]
    public void Advice_proposal_gets_done_command_and_verification()
    {
        var item = Assert.Single(Merge([AdviceProposal()]).Items);
        Assert.Equal("sudo xrc-remediate done fix-000000000002", item.DecideCommand);
        Assert.Equal(AdviceVerifier.Fixed, item.Verification);
    }

    [Fact]
    public void Orphan_decision_is_ignored()
    {
        Assert.Empty(Merge([], [D("fix-0000000000ff", FixStatus.Done, 1)]).Items);
    }

    [Fact]
    public void Items_are_newest_first()
    {
        var items = Merge([Action("fix-000000000001", at: Now.AddHours(-5)), Action("fix-000000000003", at: Now.AddHours(-1))]).Items;
        Assert.Equal(["fix-000000000003", "fix-000000000001"], items.Select(i => i.Id).ToArray());
    }

    [Fact]
    public void Corrupt_decisions_file_parses_to_empty()
    {
        Assert.Empty(DecisionLog.Parse("{oops"));
        Assert.Empty(DecisionLog.Parse(""));
    }

    [Fact]
    public void Decisions_round_trip()
    {
        var list = new[] { D("fix-000000000001", FixStatus.Done, 3, "verified") };
        var back = DecisionLog.Parse(DecisionLog.Serialize(list));
        Assert.Equal(list[0], Assert.Single(back));
        Assert.Equal(FixStatus.Done, DecisionLog.Latest(back, "fix-000000000001")!.Status);
    }

    [Fact]
    public void Advice_verifier_check_unchanged()
    {
        Assert.Equal((AdviceVerifier.Unknown, (string?)null), AdviceVerifier.Check(null, []));
        var f = new PostureFinding("ssh-root-login", "high", "ssh", "t", "ev", "r", null);
        var (v, e) = AdviceVerifier.Check("ssh-root-login", [f]);
        Assert.Equal(PostureChecks.ReadsConfiguration("ssh-root-login") ? AdviceVerifier.Open : AdviceVerifier.Unknown, v);
        if (v == AdviceVerifier.Open) Assert.Equal("ev", e);
    }
}

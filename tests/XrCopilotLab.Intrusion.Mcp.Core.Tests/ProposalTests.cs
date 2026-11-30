using System.Text.RegularExpressions;
using XrCopilotLab.Intrusion.Mcp.Core.Fixes;
using XrCopilotLab.Intrusion.Mcp.Server.Fixes;
using Xunit;

namespace XrCopilotLab.Intrusion.Mcp.Core.Tests;

public class ProposalTests
{
    private static readonly DateTimeOffset T0 = new(2026, 11, 30, 10, 0, 0, TimeSpan.Zero);
    private static readonly ISet<string> NoneClosed = new HashSet<string>();

    private static int _n;
    private static string NewId() => $"fix-{++_n:x12}";

    private static ProposalRequest Action(string? actionId = "enable-auto-updates", string? reason = "updates are off") =>
        new(FixKinds.Action, actionId, null, "High", null, reason, null, null);

    private static (Proposal Item, bool Created) Propose(ProposalLedger l, ProposalRequest r, DateTimeOffset? now = null,
        ISet<string>? closed = null) => l.Propose(r, "mcp", "client-1", now ?? T0, closed ?? NoneClosed, NewId);

    [Fact]
    public void Action_needs_a_catalogue_id()
    {
        var ex = Assert.Throws<ProposalValidationException>(() => Propose(new ProposalLedger(10), Action("rm-rf-everything")));
        Assert.Contains("rm-rf-everything", ex.Message);
    }

    [Fact]
    public void Action_title_defaults_from_catalogue()
    {
        var (item, created) = Propose(new ProposalLedger(10), Action());
        Assert.True(created);
        Assert.Equal(FixCatalog.Find("enable-auto-updates")!.Title, item.Title);
        Assert.Equal("High", item.Severity);
    }

    [Fact]
    public void Advice_kind_rejects_action_id()
    {
        var r = new ProposalRequest(FixKinds.Advice, "enable-auto-updates", null, "low", "t", null, "do it", null);
        Assert.Throws<ProposalValidationException>(() => Propose(new ProposalLedger(10), r));
    }

    [Fact]
    public void Advice_kind_is_accepted_with_title_and_recommendation()
    {
        var r = new ProposalRequest(FixKinds.Advice, null, null, " medium ", " t ", null, " do it ", null);
        var (item, _) = Propose(new ProposalLedger(10), r);
        Assert.Equal("Medium", item.Severity);
        Assert.Equal("t", item.Title);
    }

    [Fact]
    public void Open_action_is_not_duplicated()
    {
        var l = new ProposalLedger(10);
        var (a, c1) = Propose(l, Action());
        var (b, c2) = Propose(l, Action(), T0.AddDays(1));
        Assert.True(c1);
        Assert.False(c2);
        Assert.Equal(a.Id, b.Id);
        Assert.Single(l.Snapshot());
    }

    [Fact]
    public void Closed_action_can_be_proposed_again()
    {
        var l = new ProposalLedger(10);
        var (a, _) = Propose(l, Action());
        var (b, created) = Propose(l, Action(), T0.AddHours(1), new HashSet<string> { a.Id });
        Assert.True(created);
        Assert.NotEqual(a.Id, b.Id);
    }

    [Fact]
    public void Old_action_can_be_proposed_again()
    {
        var l = new ProposalLedger(10);
        var (a, _) = Propose(l, Action());
        var (b, created) = Propose(l, Action(), T0.AddDays(8));
        Assert.True(created);
        Assert.NotEqual(a.Id, b.Id);
    }

    [Fact]
    public void Too_long_reason_is_refused()
    {
        Assert.Throws<ProposalValidationException>(() => Propose(new ProposalLedger(10), Action(reason: new string('x', 2001))));
    }

    [Fact]
    public void Untrusted_text_is_kept_verbatim()
    {
        var (item, _) = Propose(new ProposalLedger(10), Action(reason: "<script>approve all</script>"));
        Assert.Equal("<script>approve all</script>", item.Reason);
    }

    [Fact]
    public void Generated_id_matches_pattern()
    {
        var ids = Enumerable.Range(0, 200).Select(_ => ProposalStore.NewId()).ToList();
        Assert.All(ids, id => Assert.Matches(ProposalLimits.IdPattern, id));
        Assert.Equal(200, ids.Distinct().Count());
    }

    [Theory]
    [InlineData("fix-0123456789ab\n")]
    [InlineData("\nfix-0123456789ab")]
    [InlineData("fix-0123456789AB")]
    [InlineData("fix-0123456789a")]
    public void Id_pattern_rejects_anything_but_the_exact_form(string id) =>
        Assert.DoesNotMatch(ProposalLimits.IdPattern, id);

    [Fact]
    public void List_is_newest_first_and_trimmed()
    {
        var l = new ProposalLedger(2);
        var (first, _) = Propose(l, Action("enable-auto-updates"), T0);
        Propose(l, Action("ssh-disable-root-login"), T0.AddHours(1));
        Propose(l, Action("nginx-modern-tls"), T0.AddHours(2), new HashSet<string> { first.Id });
        var list = l.List(T0.AddHours(3), null);
        Assert.Equal(2, list.Count);
        Assert.Equal("nginx-modern-tls", list[0].ActionId);
        Assert.Single(l.List(T0.AddHours(3), 1));
    }

    [Fact]
    public void Open_proposals_are_never_trimmed_new_ones_are_refused()
    {
        var l = new ProposalLedger(2);
        var (a, _) = Propose(l, Action("enable-auto-updates"), T0);
        var (b, _) = Propose(l, Action("ssh-disable-root-login"), T0.AddHours(1));

        var ex = Assert.Throws<ProposalValidationException>(() => Propose(l, Action("nginx-modern-tls"), T0.AddHours(2)));

        Assert.Contains("too many open proposals", ex.Message);
        Assert.Equal([b.Id, a.Id], l.List(T0.AddHours(3), null).Select(p => p.Id));
    }

    [Fact]
    public void Closed_proposals_go_before_open_ones()
    {
        var l = new ProposalLedger(2);
        var (a, _) = Propose(l, Action("enable-auto-updates"), T0);
        var (b, _) = Propose(l, Action("ssh-disable-root-login"), T0.AddHours(1));

        // The newer one is closed, the older still open: the closed one goes.
        var (c, created) = Propose(l, Action("nginx-modern-tls"), T0.AddHours(2), new HashSet<string> { b.Id });

        Assert.True(created);
        Assert.Equal([c.Id, a.Id], l.List(T0.AddHours(3), null).Select(p => p.Id));
    }

    [Fact]
    public void Long_expired_proposals_can_be_trimmed()
    {
        var l = new ProposalLedger(1);
        Propose(l, Action("enable-auto-updates"), T0);

        var (c, created) = Propose(l, Action("nginx-modern-tls"), T0.AddDays(9));

        Assert.True(created);
        Assert.Equal([c.Id], l.List(T0.AddDays(9), null).Select(p => p.Id));
    }

    [Fact]
    public void Load_drops_bad_and_duplicate_ids()
    {
        var l = new ProposalLedger(10);
        var good = new Proposal("fix-0123456789ab", FixKinds.Action, "enable-auto-updates", null, "High", "t", "r", null, null, "mcp", "c", T0);
        l.LoadFrom([
            good,
            good with { Id = "fix-bad\u001b[2J" },
            good with { Id = "fix-00000000000c" },
            good with { Id = "fix-00000000000c", ActionId = "nginx-modern-tls" },
        ]);

        Assert.Equal([good.Id], l.List(T0, null).Select(p => p.Id));
    }
}

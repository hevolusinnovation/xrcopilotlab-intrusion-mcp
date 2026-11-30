using System.Security.Claims;
using XrCopilotLab.Intrusion.Mcp.Core.Advice;
using XrCopilotLab.Intrusion.Mcp.Core.Fixes;
using XrCopilotLab.Intrusion.Mcp.Core.Guard;
using XrCopilotLab.Intrusion.Mcp.Server.Advice;
using XrCopilotLab.Intrusion.Mcp.Server.Authentication;

namespace XrCopilotLab.Intrusion.Mcp.Server.Fixes;

/// <summary>
/// The one list of fixes (proposals, the root executor's decisions, the SOC's advice) and the one way to propose.
/// It only reads decisions.json: nothing here applies anything.
/// </summary>
public sealed class FixQueries(ProposalStore proposals, RemediationOptions options, AdviceStore advice,
    Func<DateTimeOffset, IReadOnlyList<PostureFinding>> findings, ILogger<FixQueries>? log = null)
{
    private bool _warned;

    /// <summary>The longest look-back, as for the other endpoints (30 days).</summary>
    public const int MaxHours = 720;

    public bool ExecutorInstalled => File.Exists(options.ExecutorPath);

    public FixesResult Fixes(DateTimeOffset now, int? hours)
    {
        var result = Merge(now, proposals.List(now, null), advice.List(now, null));
        if (hours is not > 0) return result;
        // Clamped like the other endpoints: a huge value is "everything", never an overflow.
        var since = now.AddHours(-Math.Min(hours.Value, MaxHours));
        return result with { Items = result.Items.Where(i => i.ProposedAt >= since).ToList() };
    }

    public FixView? Find(string id, DateTimeOffset now) => Fixes(now, null).Items.FirstOrDefault(i => i.Id == id.Trim());

    public (FixView View, bool Created) Propose(ProposalRequest request, ClaimsPrincipal user, string channel, DateTimeOffset now)
    {
        if (!user.HasClaim(KeyClaims.Role, KeyRoles.Propose))
            throw new UnauthorizedAccessException("this key can only read: ask for a key with the propose role");
        var agent = user.FindFirst(KeyClaims.AgentId)?.Value ?? "unknown";
        var (item, created) = proposals.Propose(request, $"{channel}:{agent}", agent, now, ClosedIds(now));
        var view = Merge(now, [item], []).Items.Single();
        return (view, created);
    }

    private FixesResult Merge(DateTimeOffset now, IReadOnlyList<Proposal> items, IReadOnlyList<AdviceItem> soc)
    {
        var found = findings(now);
        return FixRegistry.Merge(items, Decisions(), AdviceVerifier.Verify(soc, found), found, ExecutorInstalled, now);
    }

    private IReadOnlyList<FixDecision> Decisions()
    {
        try { return File.Exists(options.DecisionsPath) ? DecisionLog.Parse(File.ReadAllText(options.DecisionsPath)) : []; }
        catch (Exception ex)
        {
            if (!_warned) { _warned = true; log?.LogWarning("Cannot read the decisions file {Path}: {Error}", options.DecisionsPath, ex.Message); }
            return [];
        }
    }

    /// <summary>The ids nothing more can happen to: closed by a decision, or expired (no decision, older than 7 days).</summary>
    private HashSet<string> ClosedIds(DateTimeOffset now)
    {
        var all = Decisions();
        var closed = all.Select(d => d.Id).Distinct()
            .Where(id => DecisionLog.Latest(all, id) is { } d && FixStatus.IsClosed(d.Status)).ToHashSet();
        var decided = all.Select(d => d.Id).ToHashSet();
        foreach (var p in proposals.List(now, null))
            if (!decided.Contains(p.Id) && now - p.ProposedAt > ProposalLimits.Expiry) closed.Add(p.Id);
        return closed;
    }
}

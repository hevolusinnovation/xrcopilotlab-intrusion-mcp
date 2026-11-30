using XrCopilotLab.Intrusion.Mcp.Core.Advice;

namespace XrCopilotLab.Intrusion.Mcp.Core.Fixes;

/// <summary>
/// The in-memory ledger of proposed fixes: validate, de-duplicate open catalogue actions, keep at most N. Only closed
/// proposals (or ones long past their expiry) make room: an open one is never dropped, so a flood of proposals cannot
/// push a fix in progress out of the file; when N are open, new proposals are refused. It does not know decisions:
/// the caller passes the ids already closed. No I/O. Thread-safe.
/// </summary>
public sealed class ProposalLedger(int maxItems)
{
    private readonly object _gate = new();
    private readonly List<Proposal> _items = []; // oldest first
    private readonly int _max = maxItems > 0 ? maxItems : ProposalLimits.DefaultMaxItems;

    /// <summary>
    /// Replaces the content with what was saved. An id that is not the server's own form, or that appears more than
    /// once, is dropped: such an entry was not written by this server.
    /// </summary>
    public void LoadFrom(IEnumerable<Proposal> items)
    {
        var valid = items.Where(p => p is not null && p.Id is not null && ProposalLimits.IdPattern.IsMatch(p.Id)).ToList();
        var twice = valid.GroupBy(p => p.Id, StringComparer.Ordinal).Where(g => g.Count() > 1).Select(g => g.Key).ToHashSet(StringComparer.Ordinal);
        lock (_gate)
        {
            _items.Clear();
            _items.AddRange(valid.Where(p => !twice.Contains(p.Id)));
        }
    }

    /// <summary>Add a proposal, or return the open one for the same catalogue action (Created=false).</summary>
    public (Proposal Item, bool Created) Propose(ProposalRequest r, string source, string proposedBy,
        DateTimeOffset now, ISet<string> closedIds, Func<string> newId)
    {
        var v = Validate(r);
        lock (_gate)
        {
            if (v.Kind == FixKinds.Action)
            {
                var open = _items.LastOrDefault(x => x.Kind == FixKinds.Action && x.ActionId == v.ActionId
                    && now - x.ProposedAt < ProposalLimits.Expiry && !closedIds.Contains(x.Id));
                if (open is not null) return (open, false);
            }

            MakeRoom(now, closedIds);
            if (_items.Count >= _max)
                throw new ProposalValidationException(
                    $"too many open proposals ({_items.Count}): a person must decide some on the server (xrc-remediate) before new ones are accepted");

            var item = v with { Id = newId(), Source = source, ProposedBy = proposedBy, ProposedAt = now };
            _items.Add(item);
            return (item, true);
        }
    }

    /// <summary>Newest first, optionally only those proposed in the last <paramref name="hours"/>.</summary>
    public IReadOnlyList<Proposal> List(DateTimeOffset now, int? hours)
    {
        lock (_gate)
        {
            IEnumerable<Proposal> q = _items;
            if (hours is int h && h > 0)
            {
                var since = now - TimeSpan.FromHours(h);
                q = q.Where(x => x.ProposedAt >= since);
            }
            return q.Reverse().ToList();
        }
    }

    public Proposal? Find(string id)
    {
        lock (_gate) return _items.FirstOrDefault(x => x.Id == id);
    }

    /// <summary>A copy of everything kept, oldest first (for saving).</summary>
    public IReadOnlyList<Proposal> Snapshot()
    {
        lock (_gate) return _items.ToList();
    }

    /// <summary>
    /// Drops, oldest first, closed proposals and then those a day past their expiry (open by the ledger's knowledge,
    /// but long dead), until there is room for one more. Open proposals stay.
    /// </summary>
    private void MakeRoom(DateTimeOffset now, ISet<string> closedIds)
    {
        foreach (var removable in new Func<Proposal, bool>[]
                 {
                     x => closedIds.Contains(x.Id),
                     x => now - x.ProposedAt > ProposalLimits.Expiry + TimeSpan.FromDays(1),
                 })
        {
            for (var i = 0; i < _items.Count && _items.Count >= _max;)
            {
                if (removable(_items[i])) _items.RemoveAt(i);
                else i++;
            }
        }
    }

    private static Proposal Validate(ProposalRequest r)
    {
        var errors = new List<string>();
        var kind = r.Kind?.Trim().ToLowerInvariant();
        var actionId = Clean(r.ActionId);
        var title = Optional(r.Title, "title", AdviceLimits.MaxTitle, errors);
        var reason = Optional(r.Reason, "reason", ProposalLimits.MaxReason, errors);
        var recommendation = Optional(r.Recommendation, "recommendation", AdviceLimits.MaxRecommendation, errors);
        var command = Optional(r.Command, "command", AdviceLimits.MaxCommand, errors);
        var findingId = Optional(r.FindingId, "findingId", AdviceLimits.MaxField, errors);

        var severity = Canon(r.Severity);
        if (severity is null) errors.Add($"severity must be one of {string.Join(", ", AdviceLimits.Severities)}");

        if (kind == FixKinds.Action)
        {
            var info = FixCatalog.Find(actionId);
            if (actionId is null) errors.Add("actionId is required for kind=action");
            else if (info is null) errors.Add($"actionId '{actionId}' is not in the catalogue");
            if (reason is null) errors.Add("reason is required for kind=action");
            if (recommendation is not null) errors.Add("recommendation must be empty for kind=action");
            if (command is not null) errors.Add("command must be empty for kind=action");
            title ??= info?.Title;
        }
        else if (kind == FixKinds.Advice)
        {
            if (actionId is not null) errors.Add("actionId must be empty for kind=advice");
            if (title is null) errors.Add("title is required for kind=advice");
            if (recommendation is null) errors.Add("recommendation is required for kind=advice");
        }
        else errors.Add($"kind must be '{FixKinds.Action}' or '{FixKinds.Advice}'");

        if (errors.Count > 0) throw new ProposalValidationException(string.Join("; ", errors));

        return new Proposal("", kind!, actionId, findingId, severity!, title!, reason, recommendation, command,
            "", "", default);
    }

    private static string? Clean(string? v) => string.IsNullOrWhiteSpace(v) ? null : v.Trim();

    private static string? Optional(string? value, string name, int max, List<string> errors)
    {
        var v = Clean(value);
        if (v is null) return null;
        if (v.Length > max) { errors.Add($"{name} is longer than {max} characters"); return v[..max]; }
        return v;
    }

    private static string? Canon(string? severity) => severity?.Trim().ToLowerInvariant() switch
    {
        "low" => "Low",
        "medium" => "Medium",
        "high" => "High",
        "critical" => "Critical",
        _ => null,
    };
}

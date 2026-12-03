namespace XrCopilotLab.Intrusion.Mcp.Core.Actions;

/// <summary>What the web service keeps (actions.json): the actions it accepted and the events it recorded itself.</summary>
public sealed record ActionFile(IReadOnlyList<AgentAction> Actions, IReadOnlyList<ActionEvent> Events)
{
    public static readonly ActionFile Empty = new([], []);
}

public sealed record ActionAccepted(AgentAction Action, bool Created);

/// <summary>
/// The accepted actions, in memory, thread-safe. A request repeated with the same request id by the same key returns
/// the action it created; a request for an action and target that is still open returns that one; past the hourly cap of
/// a key nothing new is accepted. The oldest closed actions go first beyond <see cref="MaxItems"/>.
/// </summary>
public sealed class ActionLedger(int maxItems = ActionLedger.DefaultMaxItems)
{
    public const int DefaultMaxItems = 2000;
    private readonly object _gate = new();
    private readonly List<AgentAction> _actions = [];
    private readonly List<ActionEvent> _events = [];

    public int MaxItems { get; } = Math.Max(10, maxItems);

    public void LoadFrom(ActionFile file)
    {
        lock (_gate)
        {
            _actions.Clear();
            _actions.AddRange(file.Actions.Where(a => ActionPolicy.IdPattern.IsMatch(a.Id)));
            _events.Clear();
            _events.AddRange(file.Events);
        }
    }

    public ActionFile Snapshot()
    {
        lock (_gate) return new ActionFile([.. _actions], [.. _events]);
    }

    /// <summary>
    /// Accepts <paramref name="candidate"/> unless one of the rules above returns an existing action. Throws
    /// <see cref="ActionLimitException"/> past the hourly cap. <paramref name="outcomes"/>: the executor's events, to tell
    /// whether an earlier action is still open.
    /// </summary>
    public ActionAccepted Accept(AgentAction candidate, int maxPerHour, IReadOnlyList<ActionEvent> outcomes, DateTimeOffset now)
    {
        lock (_gate)
        {
            var same = _actions.FirstOrDefault(a => a.RequestedBy == candidate.RequestedBy && a.RequestId == candidate.RequestId);
            if (same is not null) return new(same, false);

            var all = outcomes.Concat(_events).ToList();
            var open = _actions.LastOrDefault(a => a.Action == candidate.Action && a.BlockTarget == candidate.BlockTarget
                && ActionStatuses.IsOpen(ActionView.Of(a, all, now).Status));
            if (open is not null) return new(open, false);

            var lastHour = _actions.Count(a => a.RequestedBy == candidate.RequestedBy && now - a.RequestedAt < TimeSpan.FromHours(1));
            if (lastHour >= Math.Max(1, maxPerHour))
                throw new ActionLimitException($"at most {maxPerHour} actions an hour for this key (AGENT_ACTIONS_MAX_PER_HOUR): try later");

            _actions.Add(candidate);
            Trim(all, now);
            return new(candidate, true);
        }
    }

    public void Record(ActionEvent e)
    {
        lock (_gate) _events.Add(e);
    }

    public AgentAction? Find(string id)
    {
        lock (_gate) return _actions.FirstOrDefault(a => a.Id == id);
    }

    public IReadOnlyList<AgentAction> All()
    {
        lock (_gate) return [.. _actions];
    }

    public IReadOnlyList<ActionEvent> Events()
    {
        lock (_gate) return [.. _events];
    }

    private void Trim(List<ActionEvent> all, DateTimeOffset now)
    {
        while (_actions.Count > MaxItems)
        {
            var oldest = _actions.FirstOrDefault(a => !ActionStatuses.IsOpen(ActionView.Of(a, all, now).Status)) ?? _actions[0];
            _actions.Remove(oldest);
            _events.RemoveAll(e => e.Id == oldest.Id);
        }
    }
}

public sealed class ActionLimitException(string message) : Exception(message);

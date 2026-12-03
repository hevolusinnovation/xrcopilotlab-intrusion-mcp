using System.Globalization;
using System.Net;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using XrCopilotLab.Intrusion.Mcp.Core.Analysis;
using XrCopilotLab.Intrusion.Mcp.Core.Geo;

namespace XrCopilotLab.Intrusion.Mcp.Core.Actions;

/// <summary>
/// The actions an external agent (MCP, REST, A2A) may ask for after an investigation. Each one is bounded: the agent
/// chooses only <em>whether</em> to act on an address the toolkit itself counts as an attacker; the target's network, the
/// abuse desk, every text and the duration limits come from the toolkit.
/// </summary>
public static class ActionIds
{
    public const string KeepEvidence = "keep-evidence";
    public const string BlockAddress = "block-address";
    public const string Unblock = "unblock";
    public const string BlockNetwork = "block-network";
    public const string ReportAbuse = "report-abuse";
    public const string ReportAbuseIpDb = "report-abuseipdb";

    public static readonly IReadOnlyList<string> All = [KeepEvidence, BlockAddress, Unblock, BlockNetwork, ReportAbuse, ReportAbuseIpDb];

    /// <summary>The bans: what <c>xrc-crowdsec block</c> applies and <c>unblock</c> removes.</summary>
    public static bool IsBlock(string action) => action is BlockAddress or BlockNetwork;
}

/// <summary>How far agents may go alone: always <c>Block</c> on a host, <c>Off</c> only after a person's <c>xrc-actions off</c>. <c>Evidence</c> is kept for the rules' completeness.</summary>
public enum ActionLevel { Off = 0, Evidence = 1, Block = 2 }

public static class ActionLevels
{
    public static ActionLevel? Parse(string? text) => (text ?? "").Trim().ToLowerInvariant() switch
    {
        "" or "off" => ActionLevel.Off,
        "evidence" => ActionLevel.Evidence,
        "block" => ActionLevel.Block,
        _ => null,
    };

    public static string Name(ActionLevel level) => level.ToString().ToLowerInvariant();
}

public static class ActionDeciders
{
    public const string Agent = "agent";
    public const string Person = "person";
}

/// <summary>
/// The life of an action. Written by the web service: <c>awaiting-approval</c> (a person decides), <c>queued</c> (the
/// agent decided, the executor applies it), <c>sent</c> (the abuse report the agent sent). Written by the root executor:
/// <c>approved</c>, <c>rejected</c>, <c>applied</c>, <c>refused</c>, <c>failed</c>, <c>undone</c>, <c>expired</c>.
/// </summary>
public static class ActionStatuses
{
    public const string Queued = "queued";
    public const string AwaitingApproval = "awaiting-approval";
    public const string Approved = "approved";
    public const string Rejected = "rejected";
    public const string Applied = "applied";
    public const string Refused = "refused";
    public const string Failed = "failed";
    public const string Undone = "undone";
    public const string Expired = "expired";
    public const string Sent = "sent";

    /// <summary>Still going: a repeated request for the same action and target returns it instead of a new one.</summary>
    public static bool IsOpen(string status) => status is Queued or AwaitingApproval or Approved or Applied;
}

/// <summary>What an agent sends. <c>Reason</c> is its own words: kept for the record as untrusted text, never used in a command.</summary>
public sealed record ActionRequest(string? Action, string? Target, int? Hours = null, string? RequestId = null, string? Reason = null);

/// <summary>
/// One action as the web service accepted it. <c>Target</c> is the attacker's address; <c>Network</c> the block of
/// <c>block-network</c>, taken from the toolkit's own owner database (never from the request). <c>Reason</c> is the
/// toolkit's (letters, digits, spaces, . _ -), safe on a command line; <c>AgentNote</c> the agent's words.
/// </summary>
public sealed record AgentAction(
    string Id,
    string Action,
    string Target,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? Network,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] int? Hours,
    string DecidedBy,
    string Level,
    string RequestedBy,
    string Source,
    string RequestId,
    string Reason,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? AgentNote,
    DateTimeOffset RequestedAt)
{
    /// <summary>What a ban applies to: the network for block-network, the address otherwise.</summary>
    [JsonIgnore]
    public string BlockTarget => Action == ActionIds.BlockNetwork ? Network ?? Target : Target;
}

/// <summary>A step in an action's life, appended by the root executor (decisions) or by the web service (sent, a report filed).</summary>
public sealed record ActionEvent(
    string Id,
    string Status,
    string By,
    DateTimeOffset At,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? Detail = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] DateTimeOffset? ExpiresAt = null);

/// <summary>What the toolkit knows about the target, from its own logs and owner database (and RDAP for the abuse desk).</summary>
public sealed record TargetFacts(
    bool Trusted,
    string Scope,
    ThreatLevel? Level,
    DateTimeOffset? LastSeen,
    string? NetworkKind,
    string? Network,
    int ActorAddresses,
    bool HasAbuseDesk,
    bool AbuseIpDbKey,
    bool ConnectionEvidence = true);

/// <summary>The bounds of the agents: the level (see <see cref="ActionLevel"/>), the hourly cap, the longest ban.</summary>
public sealed record ActionLimits(ActionLevel Level, int MaxPerHour = 20, int MaxHours = 168)
{
    public const int CeilingHours = 168;
    public int Hours => Math.Clamp(MaxHours, 1, CeilingHours);
}

/// <summary>The answer to a request: accepted (with who decides) or refused with a code and a reason a person can read.</summary>
public sealed record ActionCheck(bool Accepted, string? DecidedBy, string? Code, string? Reason, string? Network = null, int? Hours = null)
{
    public static ActionCheck Refuse(string code, string reason) => new(false, null, code, reason);
}

public static class ActionRefusals
{
    public const string Unknown = "unknown-action";
    public const string Off = "actions-off";
    public const string Target = "target-refused";
    public const string Limit = "rate-limit";
}

/// <summary>
/// The rules, pure: the web service checks every request with them, the root executor checks again what it applies.
/// </summary>
public static class ActionPolicy
{
    public static readonly TimeSpan RecentForBlock = TimeSpan.FromHours(24);
    public static readonly TimeSpan RecentForOthers = TimeSpan.FromDays(7);
    public const int MaxAgentNote = 300;

    /// <summary>Who decides this action at this level: the agent alone, or a person.</summary>
    public static string DecidedBy(string action, ActionLevel level) => action switch
    {
        ActionIds.KeepEvidence when level >= ActionLevel.Evidence => ActionDeciders.Agent,
        ActionIds.BlockAddress or ActionIds.Unblock when level >= ActionLevel.Block => ActionDeciders.Agent,
        _ => ActionDeciders.Person,
    };

    public static (string Risk, bool Reversible) Risk(string action) => action switch
    {
        ActionIds.KeepEvidence => ("none", true),
        ActionIds.BlockAddress or ActionIds.Unblock => ("low", true),
        ActionIds.BlockNetwork => ("medium", true),
        _ => ("cannot be withdrawn", false),
    };

    /// <summary>Hours of a ban: the request's within 1..max, else a day for a subscriber line and a week otherwise.</summary>
    public static int BanHours(int? requested, string? networkKind, ActionLimits limits) =>
        Math.Clamp(requested ?? (networkKind == NetworkKinds.Isp ? 24 : 168), 1, limits.Hours);

    /// <summary>
    /// Checks one request against the toolkit's facts. <paramref name="activeBlock"/>: a ban an action put on this
    /// address and nobody removed yet (only unblock needs it). The trusted entries of the VPN and the width of a network
    /// are checked once more by <c>xrc-crowdsec block</c> (<c>crowdsec check-block</c>) when the ban is applied.
    /// </summary>
    public static ActionCheck Check(string action, string target, int? hours, TargetFacts facts, ActionLimits limits, DateTimeOffset now,
        bool activeBlock = false)
    {
        if (!ActionIds.All.Contains(action))
            return ActionCheck.Refuse(ActionRefusals.Unknown, $"'{Short(action)}' is not an action: {string.Join(", ", ActionIds.All)}");
        if (limits.Level == ActionLevel.Off)
            return ActionCheck.Refuse(ActionRefusals.Off, "agent actions were switched off on this server by a person (xrc-actions off): propose the step to a person");
        if (!IPAddress.TryParse(target, out var ip) || target.Contains('/'))
            return ActionCheck.Refuse(ActionRefusals.Target, "the target must be one IPv4 or IPv6 address: the toolkit picks the network itself");

        var decidedBy = DecidedBy(action, limits.Level);
        if (action == ActionIds.Unblock)
            return activeBlock
                ? new ActionCheck(true, decidedBy, null, null)
                : ActionCheck.Refuse(ActionRefusals.Target, "no ban put by an action is active on this address");

        if (facts.Trusted)
            return ActionCheck.Refuse(ActionRefusals.Target, "one of the administrators' own addresses (Site:TrustedSources): never a target");
        // Documentation addresses (RFC 5737) are the Docker lab's attackers: the lab must be able to show an action end to end.
        if (facts.Scope is not (GeoLocation.Public or GeoLocation.Documentation))
            return ActionCheck.Refuse(ActionRefusals.Target, $"a {facts.Scope} address: not from the internet");
        if (facts.Level is not { } level || level < ThreatLevel.Targeted)
            return ActionCheck.Refuse(ActionRefusals.Target,
                facts.Level is null ? "the toolkit has seen nothing from this address in the last 7 days" : "background noise (level noise): not worth an action");
        var recent = action == ActionIds.BlockAddress || action == ActionIds.BlockNetwork ? RecentForBlock : RecentForOthers;
        if (facts.LastSeen is not { } seen || now - seen > recent)
            return ActionCheck.Refuse(ActionRefusals.Target, $"last seen more than {(int)recent.TotalHours} hours ago");

        switch (action)
        {
            case ActionIds.BlockAddress:
                // Seen only in packets (firewall, IDS) that can carry a forged source: someone could make an innocent
                // address look like an attacker. Then a person decides, even at the highest level.
                if (decidedBy == ActionDeciders.Agent && !facts.ConnectionEvidence)
                    return new ActionCheck(true, ActionDeciders.Person, null,
                        "seen only in firewall or IDS packets, whose source can be forged: a person decides the ban",
                        Hours: BanHours(hours, facts.NetworkKind, limits));
                return new ActionCheck(true, decidedBy, null, null, Hours: BanHours(hours, facts.NetworkKind, limits));
            case ActionIds.BlockNetwork:
                if (facts.NetworkKind != NetworkKinds.Hosting)
                    return ActionCheck.Refuse(ActionRefusals.Target, "only a hosting provider's network is blocked whole: block the address instead");
                if (facts.ActorAddresses < 2)
                    return ActionCheck.Refuse(ActionRefusals.Target, "a single address of that network attacked: block the address instead");
                if (facts.Network is not { } network || !WideEnoughNetwork(network, ip))
                    return ActionCheck.Refuse(ActionRefusals.Target, "the owner's network is unknown or wider than /16 (IPv6 /32)");
                return new ActionCheck(true, decidedBy, null, null, Network: network, Hours: BanHours(hours ?? 168, facts.NetworkKind, limits));
            case ActionIds.ReportAbuse:
                return facts.HasAbuseDesk
                    ? new ActionCheck(true, decidedBy, null, null)
                    : ActionCheck.Refuse(ActionRefusals.Target, "the registry gives no abuse address for this network (or RDAP is off)");
            case ActionIds.ReportAbuseIpDb:
                return facts.AbuseIpDbKey
                    ? new ActionCheck(true, decidedBy, null, null)
                    : ActionCheck.Refuse(ActionRefusals.Target, "no AbuseIPDB key on this server (INVESTIGATION_ABUSEIPDB_KEY)");
            default:
                return new ActionCheck(true, decidedBy, null, null);
        }
    }

    private static bool WideEnoughNetwork(string network, IPAddress ip)
    {
        var slash = network.LastIndexOf('/');
        if (slash <= 0 || !int.TryParse(network[(slash + 1)..], NumberStyles.None, CultureInfo.InvariantCulture, out var prefix)) return false;
        if (!IPAddress.TryParse(network[..slash], out var start) || start.AddressFamily != ip.AddressFamily) return false;
        return prefix >= (ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 ? 32 : 16);
    }

    /// <summary>
    /// True when the address did something only a real connection can do, so its source cannot be forged: accounts tried
    /// or a login over SSH, web requests (nginx, the WAF), activity inside the host. Closed ports probed, IDS signatures
    /// and CrowdSec scenarios alone are not enough: a single packet with someone else's address can make them.
    /// </summary>
    public static bool ConnectionEvidence(Queries.IpReport? report) =>
        report is not null && (report.UsersTried.Count > 0 || report.SuccessfulLogins > 0 || report.WebProbes.Count > 0
            || report.WafFindings.Count > 0 || report.HostActivity.Count > 0);

    /// <summary>The agent's own words, for the record: one line, no control characters, at most 300 characters.</summary>
    public static string? Note(string? text)
    {
        if (string.IsNullOrWhiteSpace(text)) return null;
        var clean = new string(text.Select(c => char.IsControl(c) ? ' ' : c).ToArray()).Trim();
        return clean.Length > MaxAgentNote ? clean[..MaxAgentNote] : clean;
    }

    /// <summary>A request id: 1-64 letters, digits, . _ - : (the agent's, for idempotency). Missing: a new one.</summary>
    public static readonly Regex RequestIdPattern = new("^[A-Za-z0-9._:-]{1,64}$", RegexOptions.CultureInvariant);

    /// <summary>The ids the web service gives: act- and 12 lowercase hex digits.</summary>
    public static readonly Regex IdPattern = new("^act-[0-9a-f]{12}$", RegexOptions.CultureInvariant);

    private static string Short(string text) => text.Length > 40 ? text[..40] : text;
}

/// <summary>An option of an investigation: what an agent could ask for this address, and whether it would be accepted.</summary>
public sealed record ActionOption(
    string Id,
    string Target,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? Network,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] int? Hours,
    string Risk,
    bool Reversible,
    string DecidedBy,
    bool Possible,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? Why,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? ExistingId,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? Status);

/// <summary>
/// The state of one action from what was asked and what happened since: the last event wins, a ban past its end is
/// expired, an approved abuse report the agent recorded is sent.
/// </summary>
public sealed record ActionView(
    string Id,
    string Action,
    string Target,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? Network,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] int? Hours,
    string DecidedBy,
    string Status,
    string RequestedBy,
    string Source,
    string RequestId,
    DateTimeOffset RequestedAt,
    string Reason,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? AgentNote,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? Detail,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? ApprovedBy,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] DateTimeOffset? ExpiresAt,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? Undo,
    IReadOnlyList<ActionEvent> History)
{
    public static ActionView Of(AgentAction a, IEnumerable<ActionEvent> events, DateTimeOffset now)
    {
        var history = events.Where(e => e.Id == a.Id).OrderBy(e => e.At).ToList();
        var status = a.DecidedBy == ActionDeciders.Agent ? ActionStatuses.Queued : ActionStatuses.AwaitingApproval;
        string? detail = null, approvedBy = null;
        DateTimeOffset? expires = null;
        foreach (var e in history)
        {
            status = e.Status;
            detail = e.Detail ?? detail;
            expires = e.ExpiresAt ?? expires;
            if (e.Status == ActionStatuses.Approved) approvedBy = e.By;
        }
        if (status == ActionStatuses.Applied && expires is { } end && end <= now) status = ActionStatuses.Expired;
        var undo = status == ActionStatuses.Applied && ActionIds.IsBlock(a.Action) ? $"sudo xrc-actions undo {a.Id}" : null;
        return new ActionView(a.Id, a.Action, a.Target, a.Network, a.Hours, a.DecidedBy, status, a.RequestedBy, a.Source, a.RequestId,
            a.RequestedAt, a.Reason, a.AgentNote, detail, approvedBy, expires, undo, history);
    }
}

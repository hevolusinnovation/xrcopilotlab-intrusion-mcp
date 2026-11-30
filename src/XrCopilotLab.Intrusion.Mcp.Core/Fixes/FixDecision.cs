using System.Text.Json;

namespace XrCopilotLab.Intrusion.Mcp.Core.Fixes;

/// <summary>The states a fix goes through. Only the root executor writes them (decisions.json); the web server reads.</summary>
public static class FixStatus
{
    public const string Proposed = "proposed";
    public const string Expired = "expired";
    public const string Rejected = "rejected";
    public const string Applying = "applying";
    public const string AwaitingConfirm = "awaiting-confirm";
    public const string Done = "done";
    public const string Failed = "failed";
    public const string RolledBack = "rolled-back";
    public const string Undone = "undone";
    /// <summary>SOC advice stored and not yet marked done.</summary>
    public const string Received = "received";

    /// <summary>True when nothing more can happen to the fix (a closed id may be proposed again).</summary>
    public static bool IsClosed(string status) => status is Rejected or Expired or Done or Failed or RolledBack or Undone;
}

/// <param name="Verification">"verified", "unverified" or null (not checked).</param>
/// <param name="ActionId">
/// The catalogue action the executor applied, written on the <c>applying</c> decision and carried on the later ones of
/// the same id. Rollback, undo and confirm read the action from here, never from proposals.json (which the web side
/// writes). Missing in decision files written before it existed.
/// </param>
public sealed record FixDecision(string Id, string Status, DateTimeOffset At, string By, string? Detail, string? Verification,
    DateTimeOffset? RollbackAt, string? ActionId = null);

/// <summary>Reads and writes the decision file. A damaged file reads as empty: it never takes the page down.</summary>
public static class DecisionLog
{
    public static IReadOnlyList<FixDecision> Parse(string json)
    {
        try
        {
            return JsonSerializer.Deserialize<List<FixDecision>>(json, JsonSerializerOptions.Web)?.Where(d => d is not null && d.Id is not null && d.Status is not null).ToList() ?? [];
        }
        catch (JsonException)
        {
            return [];
        }
    }

    public static string Serialize(IReadOnlyList<FixDecision> decisions) => JsonSerializer.Serialize(decisions, JsonSerializerOptions.Web);

    /// <summary>The most recent decision for an id (latest <c>At</c>; the later line wins a tie).</summary>
    public static FixDecision? Latest(IReadOnlyList<FixDecision> decisions, string id)
    {
        FixDecision? best = null;
        foreach (var d in decisions)
            if (d.Id == id && (best is null || d.At >= best.At)) best = d;
        return best;
    }
}

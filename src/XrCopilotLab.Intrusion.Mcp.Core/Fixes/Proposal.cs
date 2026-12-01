using System.Text.RegularExpressions;
using XrCopilotLab.Intrusion.Mcp.Core.Advice;

namespace XrCopilotLab.Intrusion.Mcp.Core.Fixes;

/// <summary>What a client sends to propose a fix. Every field is untrusted text.</summary>
public sealed record ProposalRequest(string? Kind, string? ActionId, string? FindingId, string? Severity,
    string? Title, string? Reason, string? Recommendation, string? Command);

/// <summary>A proposed fix waiting for a person to approve it (the executor reads this file).</summary>
public sealed record Proposal(string Id, string Kind, string? ActionId, string? FindingId, string Severity,
    string Title, string? Reason, string? Recommendation, string? Command, string Source, string ProposedBy,
    DateTimeOffset ProposedAt);

public static class FixKinds
{
    public const string Action = "action";
    public const string Advice = "advice";
}

public static class ProposalLimits
{
    public static readonly TimeSpan Expiry = TimeSpan.FromDays(7);
    public const int DefaultMaxItems = 500;
    // \A and \z, not ^ and $: '$' also matches before a final newline. The id ends up in a systemd unit name and a path.
    public static readonly Regex IdPattern = new(@"\Afix-[0-9a-f]{12}\z", RegexOptions.Compiled);
    public const int MaxReason = 2000;
}

public sealed class ProposalValidationException(string message) : Exception(message);

/// <summary>The proposals cannot be saved (the file is unreadable, or kept read-only so it is not overwritten): a new
/// proposal would be lost, and the executor would never see it. The HTTP layer turns it into a 503.</summary>
public sealed class ProposalStoreUnavailableException(string message) : Exception(message);

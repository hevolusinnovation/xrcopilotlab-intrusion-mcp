namespace XrCopilotLab.Intrusion.Mcp.Core.Analysis;

/// <summary>
/// What an address actually achieved, from the facts in the logs (not from what it tried):
/// <see cref="Noise"/> automatic scans that were refused or found nothing, <see cref="Targeted"/> it really worked on
/// this server (brute force over the threshold, exploits against paths that exist, hours of requests, a blacklist, a
/// ban), <see cref="Dangerous"/> something got through (an attack answered 2xx/3xx, a suspicious login, activity inside
/// the host, the host calling a controller). Ordered: a higher value is worse. The JSON carries the lowercase name.
/// </summary>
public enum ThreatLevel
{
    Noise,
    Targeted,
    Dangerous,
}

public static class ThreatLevels
{
    public const string Noise = "noise";
    public const string Targeted = "targeted";
    public const string Dangerous = "dangerous";

    /// <summary>The name in the answers: <c>noise</c>, <c>targeted</c>, <c>dangerous</c>.</summary>
    public static string Name(ThreatLevel level) => level switch
    {
        ThreatLevel.Dangerous => Dangerous,
        ThreatLevel.Targeted => Targeted,
        _ => Noise,
    };

    /// <summary>The level named by <paramref name="text"/> (any case, spaces ignored), or null.</summary>
    public static ThreatLevel? Parse(string? text) => text?.Trim().ToLowerInvariant() switch
    {
        Noise => ThreatLevel.Noise,
        Targeted => ThreatLevel.Targeted,
        Dangerous => ThreatLevel.Dangerous,
        _ => null,
    };

    /// <summary>The level of a name this server wrote (an unknown one is noise).</summary>
    public static ThreatLevel Of(string? name) => Parse(name) ?? ThreatLevel.Noise;
}

using System.Net;
using XrCopilotLab.Intrusion.Mcp.Core.Analysis;
using XrCopilotLab.Intrusion.Mcp.Core.Geo;

namespace XrCopilotLab.Intrusion.Mcp.Core.Crowdsec;

/// <summary>
/// Checks what a person asks CrowdSec to block by hand (<c>xrc-crowdsec block</c>, the step of an investigation): one
/// public address or a network no wider than /16 (IPv4) or /32 (IPv6), that holds none of the trusted entries (the
/// administrators, the VPN and the networks behind its routers, the addresses its peers connect from, loopback). A
/// typo must not block the office or half of the internet. Pure.
/// </summary>
public static class BlockTarget
{
    public const int MinPrefixV4 = 16;
    public const int MinPrefixV6 = 32;

    /// <summary>Null when <paramref name="text"/> may be blocked (then <paramref name="normalized"/> is the address or
    /// the CIDR to give cscli), otherwise why not.</summary>
    public static string? Check(string? text, IEnumerable<string> trustedEntries, out string normalized)
    {
        normalized = "";
        if (!TrustedNetworks.TryParseEntry(text, out var target))
            return $"'{text}' is not an IPv4 or IPv6 address or a network no wider than /{MinPrefixV4} (IPv4) or /{MinPrefixV6} (IPv6)";
        var v4 = target.BaseAddress.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork;
        if (target.PrefixLength < (v4 ? MinPrefixV4 : MinPrefixV6))
            return $"{target} is too wide: at most /{(v4 ? MinPrefixV4 : MinPrefixV6)} ({(v4 ? "IPv4" : "IPv6")})";
        var scope = IpScope.Classify(target.BaseAddress);
        if (scope is not (GeoLocation.Public or GeoLocation.Documentation))
            return $"{target} is a {scope} network: blocking is for addresses of the internet";
        foreach (var entry in trustedEntries)
        {
            if (!TrustedNetworks.TryParseEntry(entry, out var trusted) || trusted.BaseAddress.AddressFamily != target.BaseAddress.AddressFamily) continue;
            if (target.Contains(trusted.BaseAddress) || trusted.Contains(target.BaseAddress))
                return $"{target} holds the trusted entry {CrowdsecWhitelist.EntryText(trusted)}: not blocked";
        }
        normalized = CrowdsecWhitelist.EntryText(target);
        return null;
    }

    /// <summary>True for a single address (cscli --ip), false for a network (cscli --range).</summary>
    public static bool IsSingle(string normalized) => !normalized.Contains('/');
}

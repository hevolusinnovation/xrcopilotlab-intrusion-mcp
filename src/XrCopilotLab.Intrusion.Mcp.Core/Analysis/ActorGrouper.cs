using System.Net;
using System.Net.Sockets;
using XrCopilotLab.Intrusion.Mcp.Core.Geo;
using XrCopilotLab.Intrusion.Mcp.Core.Queries;

namespace XrCopilotLab.Intrusion.Mcp.Core.Analysis;

/// <summary>
/// The addresses of a period grouped by who is behind them, as far as the logs can tell: the same network owner (AS),
/// or without an owner database the same /24 (IPv4) or /48 (IPv6). One actor is "a customer of Google Cloud in Tokyo
/// scanning for .env files from two addresses", not a person: the person is known only to the owner, and only an
/// authority can ask. Pure.
/// </summary>
public static class ActorGrouper
{
    public const int MaxActors = 50;
    private const int MaxIps = 10;
    private const int MaxTraits = 8;

    /// <summary>
    /// The actors, worst first (level, then attempts, then addresses): every group of two or more addresses, and every
    /// address alone that is at least targeted. A single address of noise is not an actor, it is background.
    /// </summary>
    public static IReadOnlyList<Actor> Group(IEnumerable<IpReport> reports, int top = MaxActors)
    {
        var actors = new List<Actor>();
        foreach (var g in reports.Where(r => r.Location.Scope is GeoLocation.Public).GroupBy(Key))
        {
            var members = g.OrderByDescending(r => r.Attempts + r.FirewallBlocks).ThenBy(r => r.Ip, StringComparer.Ordinal).ToList();
            var level = members.Max(r => ThreatLevels.Of(r.Level));
            if (members.Count < 2 && level == ThreatLevel.Noise) continue;
            var first = members[0].Location;
            var traits = Traits(members);
            actors.Add(new Actor(
                g.Key,
                first.Asn,
                first.AsOrganization,
                first.NetworkKind,
                members.Select(r => r.Location.Network ?? Fallback(r.Ip)).OfType<string>().Distinct().Order(StringComparer.Ordinal).Take(MaxTraits).ToList(),
                members.Select(r => r.Location.CountryCode).OfType<string>().Distinct().Order(StringComparer.Ordinal).ToList(),
                members.Count,
                members.Take(MaxIps).Select(r => r.Ip).ToList(),
                members.Sum(r => r.Attempts),
                members.Sum(r => r.FirewallBlocks),
                ThreatLevels.Name(level),
                members.SelectMany(r => r.AttackTypes).GroupBy(t => t).OrderByDescending(t => t.Count()).ThenBy(t => t.Key, StringComparer.Ordinal)
                    .Select(t => t.Key).ToList(),
                traits,
                SameTool(members),
                members.Min(r => r.FirstSeen),
                members.Max(r => r.LastSeen)));
        }
        return actors
            .OrderByDescending(a => ThreatLevels.Of(a.Level))
            .ThenByDescending(a => a.Attempts)
            .ThenByDescending(a => a.Addresses)
            .ThenBy(a => a.Id, StringComparer.Ordinal)
            .Take(Math.Clamp(top, 1, MaxActors))
            .ToList();
    }

    /// <summary>The actor an address belongs to: <c>AS15169</c>, or <c>net:203.0.113.0/24</c> without an owner.</summary>
    public static string Key(IpReport r) => r.Location.Asn is { } asn ? $"AS{asn}" : $"net:{Fallback(r.Ip) ?? r.Ip}";

    /// <summary>The /24 (IPv4) or /48 (IPv6) of an address: the neighbourhood when the owner is unknown.</summary>
    public static string? Fallback(string ip)
    {
        if (!IPAddress.TryParse(ip, out var a)) return null;
        if (a.IsIPv4MappedToIPv6) a = a.MapToIPv4();
        var bytes = a.GetAddressBytes();
        if (a.AddressFamily == AddressFamily.InterNetwork) { bytes[3] = 0; return $"{new IPAddress(bytes)}/24"; }
        for (var i = 6; i < 16; i++) bytes[i] = 0;
        return $"{new IPAddress(bytes)}/48";
    }

    /// <summary>
    /// What the members did alike: the web paths they probed (by rule), the accounts they tried, the ports they knocked
    /// on, the CrowdSec scenarios. Shared by two or more members when there are several; an address alone gives its own.
    /// </summary>
    public static IReadOnlyList<string> Traits(IReadOnlyList<IpReport> members)
    {
        var min = members.Count >= 2 ? 2 : 1;
        IEnumerable<string> Of(IpReport r) =>
            r.WebProbes.Select(p => $"web:{p.Rule}")
                .Concat(r.UsersTried.Select(u => $"user:{u.User}"))
                .Concat(r.PortsProbed.Select(p => $"port:{p.Port}"))
                .Concat(r.CrowdsecScenarios.Select(s => $"crowdsec:{s}"))
                .Distinct();
        return members.SelectMany(Of)
            .GroupBy(t => t)
            .Where(t => t.Count() >= min)
            .OrderByDescending(t => t.Count()).ThenBy(t => t.Key, StringComparer.Ordinal)
            .Take(MaxTraits)
            .Select(t => t.Key)
            .ToList();
    }

    /// <summary>True when two or more members probed exactly the same set of web paths (a set of at least two rules):
    /// the same scanning kit run from several addresses.</summary>
    public static bool SameTool(IReadOnlyList<IpReport> members) =>
        members.Count >= 2 && members
            .Select(r => string.Join('|', r.WebProbes.Select(p => p.Rule).Distinct().Order(StringComparer.Ordinal)))
            .Where(k => k.Contains('|'))
            .GroupBy(k => k)
            .Any(k => k.Count() >= 2);
}

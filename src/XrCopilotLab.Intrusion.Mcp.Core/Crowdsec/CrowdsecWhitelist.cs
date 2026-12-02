using System.Net;
using System.Text;
using XrCopilotLab.Intrusion.Mcp.Core.Analysis;

namespace XrCopilotLab.Intrusion.Mcp.Core.Crowdsec;

/// <summary>
/// CrowdSec's whitelist of the addresses the administrators work from: a parser of stage <c>s02-enrich</c>
/// (<see cref="FilePath"/>) that drops their events before any scenario sees them, so neither CrowdSec nor its firewall
/// bouncer can ever decide against them. Built from the trusted sources the service uses (<c>Site__TrustedSources__N</c>
/// in site.env, the same rules as <see cref="TrustedNetworks"/>), the VPN's own networks (vpn.env) and loopback. Pure.
/// </summary>
public static class CrowdsecWhitelist
{
    public const string FilePath = "/etc/crowdsec/parsers/s02-enrich/xrcopilotlab-trusted.yaml";
    public const string Name = "xrcopilotlab/trusted";
    public const string SiteEnv = "/etc/xrcopilotlab-intrusion-mcp/site.env";
    public const string VpnEnv = "/etc/xrcopilotlab-vpn/vpn.env";
    /// <summary>The VPN's IPv4 network when vpn.env does not set WG_SUBNET (xrc-vpn's default).</summary>
    public const string DefaultVpnSubnet = "10.88.0.0/24";

    /// <summary>Always there, whatever was configured: the host itself.</summary>
    public static readonly IReadOnlyList<string> Loopback = ["127.0.0.0/8", "::1"];

    /// <summary>The trusted sources written in a site.env, in order (<c>Site__TrustedSources__N=value</c>).</summary>
    public static IReadOnlyList<string> TrustedFromSiteEnv(IEnumerable<string> lines) =>
        lines.Select(l => l.Trim())
            .Where(l => l.StartsWith("Site__TrustedSources__", StringComparison.Ordinal) && l.Contains('='))
            .Select(l => l[(l.IndexOf('=') + 1)..].Trim())
            .Where(v => v.Length > 0)
            .ToList();

    /// <summary>The VPN's networks from a vpn.env: WG_SUBNET (default 10.88.0.0/24) and WG_SUBNET6 unless "off".</summary>
    public static IReadOnlyList<string> VpnFromEnv(IEnumerable<string> lines)
    {
        string? v4 = null, v6 = null;
        foreach (var raw in lines)
        {
            var l = raw.Trim();
            if (l.StartsWith("WG_SUBNET=", StringComparison.Ordinal)) v4 = l["WG_SUBNET=".Length..].Trim();
            else if (l.StartsWith("WG_SUBNET6=", StringComparison.Ordinal)) v6 = l["WG_SUBNET6=".Length..].Trim();
        }
        var result = new List<string> { string.IsNullOrEmpty(v4) ? DefaultVpnSubnet : v4 };
        if (!string.IsNullOrEmpty(v6) && !v6.Equals("off", StringComparison.OrdinalIgnoreCase)) result.Add(v6);
        return result;
    }

    /// <summary>The internal networks behind the VPN's routers: the <c>LAN=</c> lines of xrc-vpn's peer files
    /// (comma or space separated; empty for a phone or a laptop).</summary>
    public static IReadOnlyList<string> PeersLan(IEnumerable<string> peerFileLines) =>
        peerFileLines.Select(l => l.Trim())
            .Where(l => l.StartsWith("LAN=", StringComparison.Ordinal))
            .SelectMany(l => l[4..].Split([',', ' '], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            .ToList();

    /// <summary>
    /// The addresses the VPN's peers connect from right now, from <c>wg show wgxrc endpoints</c> (<c>key TAB
    /// 203.0.113.7:51820</c>, <c>key TAB [2001:db8::7]:51820</c>, <c>key TAB (none)</c>): the office's public IP, a
    /// phone's current one. Without the port.
    /// </summary>
    public static IReadOnlyList<string> Endpoints(IEnumerable<string> wgShowLines)
    {
        var result = new List<string>();
        foreach (var line in wgShowLines)
        {
            var parts = line.Split(['\t', ' '], StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length < 2) continue;
            var endpoint = parts[^1];
            if (endpoint.StartsWith('['))
            {
                var close = endpoint.IndexOf(']');
                if (close > 1) result.Add(endpoint[1..close]);
            }
            else if (endpoint.LastIndexOf(':') is var colon and > 0 && endpoint.Count(c => c == ':') == 1)
                result.Add(endpoint[..colon]);
        }
        return result;
    }

    /// <summary>
    /// The entries as one text each (an address alone, a network as CIDR), loopback first, checked and without
    /// duplicates: what the whitelist holds, for CrowdSec's allowlist and for removing old decisions against them.
    /// </summary>
    public static IReadOnlyList<string> Entries(IEnumerable<string> trusted, IEnumerable<string> vpn, out IReadOnlyList<string> skipped)
    {
        var bad = new List<string>();
        var networks = new List<IPNetwork>();
        foreach (var entry in Loopback.Concat(trusted).Concat(vpn))
        {
            if (TrustedNetworks.TryParseEntry(entry, out var n)) { if (!networks.Contains(n)) networks.Add(n); }
            else bad.Add(entry);
        }
        skipped = bad;
        return networks.Select(EntryText).ToList();
    }

    /// <summary>How an entry is written in the file: a single address as itself, a network as CIDR.</summary>
    public static string EntryText(IPNetwork network) =>
        network.PrefixLength == (network.BaseAddress.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork ? 32 : 128)
            ? network.BaseAddress.ToString()
            : network.ToString();

    /// <summary>True for a single address (written under <c>ip:</c>), false for a network (<c>cidr:</c>).</summary>
    private static bool IsSingle(IPNetwork network) =>
        network.PrefixLength == (network.BaseAddress.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork ? 32 : 128);

    /// <summary>
    /// The parser file. Every entry is checked with <see cref="TrustedNetworks.TryParseEntry"/>: one that fails is left
    /// out and returned in <paramref name="skipped"/>, never written (a typo must not whitelist half the internet, and a
    /// wrong line must not stop CrowdSec from loading its parsers). Duplicates are written once.
    /// </summary>
    public static string Render(IEnumerable<string> trusted, IEnumerable<string> vpn, out IReadOnlyList<string> skipped)
    {
        var bad = new List<string>();
        var networks = new List<IPNetwork>();
        foreach (var entry in Loopback.Concat(trusted).Concat(vpn))
        {
            if (TrustedNetworks.TryParseEntry(entry, out var n)) { if (!networks.Contains(n)) networks.Add(n); }
            else bad.Add(entry);
        }
        skipped = bad;

        var sb = new StringBuilder();
        sb.Append("# Written by xrcopilotlab-intrusion-mcp (install.sh): the administrators' addresses (TRUSTED_SOURCES), the VPN\n");
        sb.Append("# and loopback. CrowdSec drops their events here, so neither it nor its firewall bouncer decides against them.\n");
        sb.Append("# Rewritten at every install: change TRUSTED_SOURCES, not this file.\n");
        sb.Append($"name: {Name}\n");
        sb.Append("description: \"Trusted sources of the XRCopilotLab toolkit\"\n");
        sb.Append("whitelist:\n");
        sb.Append("  reason: \"trusted source (TRUSTED_SOURCES, VPN, loopback)\"\n");
        var ips = networks.Where(IsSingle).ToList();
        var cidrs = networks.Where(n => !IsSingle(n)).ToList();
        if (ips.Count > 0)
        {
            sb.Append("  ip:\n");
            foreach (var n in ips) sb.Append($"    - \"{EntryText(n)}\"\n");
        }
        if (cidrs.Count > 0)
        {
            sb.Append("  cidr:\n");
            foreach (var n in cidrs) sb.Append($"    - \"{EntryText(n)}\"\n");
        }
        return sb.ToString();
    }

    /// <summary>
    /// The trusted sources of <paramref name="siteEnvLines"/> that a whitelist file does not hold (checked by their
    /// written form, quoted). Empty when every one is there. Entries that do not parse are not counted: the service
    /// itself refuses to start with them.
    /// </summary>
    public static IReadOnlyList<string> Missing(IEnumerable<string> siteEnvLines, string whitelist) =>
        TrustedFromSiteEnv(siteEnvLines)
            .Where(e => TrustedNetworks.TryParseEntry(e, out var n) && !whitelist.Contains($"\"{EntryText(n)}\"", StringComparison.Ordinal))
            .ToList();
}

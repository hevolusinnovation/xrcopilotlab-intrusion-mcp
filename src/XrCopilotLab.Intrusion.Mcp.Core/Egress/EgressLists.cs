using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace XrCopilotLab.Intrusion.Mcp.Core.Egress;

/// <summary>
/// Pure parsing and rendering of the egress block lists (domains for the Unbound RPZ zone, networks for ipset).
/// No I/O and no network: every line that comes from a downloaded list is treated as hostile, validated strictly and
/// dropped when it does not match, so nothing odd can ever be copied into a zone file or an ipset restore script.
/// </summary>
public static class EgressLists
{
    /// <summary>Always blocked: lets the operator prove the filter works without touching a real threat.</summary>
    public const string TestDomain = "xrc-egress-test.invalid";

    /// <summary>TEST-NET-1, always in the IPv4 set for the same reason.</summary>
    public const string TestNet = "192.0.2.1/32";

    private static readonly Regex DomainPattern = new(
        @"^[a-z0-9_]([a-z0-9_-]{0,62}[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]{0,62}[a-z0-9_])?)+\z", RegexOptions.CultureInvariant);

    private static readonly string[] ReservedV4 =
        ["0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/3"];

    private static readonly string[] ReservedV6 = ["::/8", "fc00::/7", "fe80::/10", "ff00::/8"];

    private static readonly Regex SetNamePattern = new(@"^[A-Za-z0-9_-]{1,31}\z", RegexOptions.CultureInvariant);

    /// <summary>The operator's allow list: domains (and everything below them) and networks never blocked.</summary>
    public sealed record Allow(IReadOnlyList<string> Domains, IReadOnlyList<string> Nets);

    /// <summary>Lowercases and validates a hostname; null when it is not a plain ASCII domain.</summary>
    public static string? NormalizeDomain(string? name)
    {
        if (string.IsNullOrEmpty(name)) return null;
        // Printable ASCII only: no control characters, spaces or non-ASCII ever reach the zone file.
        foreach (var c in name) if (c < 0x21 || c > 0x7e) return null;
        // Exactly one trailing dot (the FQDN form) is accepted; "a.com.." is not a domain.
        var d = name.ToLowerInvariant();
        if (d.EndsWith('.')) d = d[..^1];
        return d.Length <= 253 && DomainPattern.IsMatch(d) ? d : null;
    }

    /// <summary>Reads RPZ lines of the form <c>d CNAME .</c> and <c>*.d CNAME .</c>.</summary>
    public static IReadOnlyList<string> ParseRpzDomains(IEnumerable<string> lines)
    {
        var set = new HashSet<string>(StringComparer.Ordinal);
        foreach (var raw in lines)
        {
            var t = raw.Split([' ', '\t'], StringSplitOptions.RemoveEmptyEntries);
            if (t.Length < 3 || !t[1].Equals("CNAME", StringComparison.OrdinalIgnoreCase) || t[2] != ".") continue;
            var name = t[0].StartsWith("*.", StringComparison.Ordinal) ? t[0][2..] : t[0];
            var d = NormalizeDomain(name);
            if (d is not null) set.Add(d);
        }
        return [.. set.OrderBy(x => x, StringComparer.Ordinal)];
    }

    /// <summary>Reads plain text (one IP or CIDR per line, <c>#</c> comments) and Spamhaus NDJSON lines.</summary>
    public static IReadOnlyList<string> ParseNetworks(IEnumerable<string> lines)
    {
        var set = new HashSet<string>(StringComparer.Ordinal);
        foreach (var raw in lines)
        {
            var line = raw.Trim();
            if (line.Length == 0 || line[0] == '#') continue;
            string? candidate;
            if (line[0] == '{')
            {
                candidate = null;
                try
                {
                    using var doc = JsonDocument.Parse(line);
                    if (doc.RootElement.ValueKind == JsonValueKind.Object
                        && doc.RootElement.TryGetProperty("cidr", out var c) && c.ValueKind == JsonValueKind.String)
                        candidate = c.GetString();
                }
                catch (JsonException) { }
            }
            else candidate = line.Split([' ', '\t', ';', ','], 2)[0];

            var net = Net.TryParse(candidate);
            if (net is not null) set.Add(net.ToString());
        }
        return [.. set.OrderBy(x => x, StringComparer.Ordinal)];
    }

    /// <summary>One entry per line: a domain or a network, <c>#</c> starts a comment. Anything else is skipped.</summary>
    public static Allow ParseAllow(IEnumerable<string> lines)
    {
        var domains = new HashSet<string>(StringComparer.Ordinal);
        var nets = new HashSet<string>(StringComparer.Ordinal);
        foreach (var raw in lines)
        {
            var hash = raw.IndexOf('#');
            var line = (hash >= 0 ? raw[..hash] : raw).Trim();
            if (line.Length == 0) continue;
            var net = Net.TryParse(line);
            if (net is not null) { nets.Add(net.ToString()); continue; }
            var d = NormalizeDomain(line);
            if (d is not null) domains.Add(d);
        }
        return new Allow([.. domains.OrderBy(x => x, StringComparer.Ordinal)], [.. nets.OrderBy(x => x, StringComparer.Ordinal)]);
    }

    /// <summary>Valid, unique domains not covered by the allow list (equal to, or a subdomain of, an allowed one).</summary>
    public static IReadOnlyList<string> FilterDomains(IEnumerable<string> domains, Allow allow)
    {
        var result = new SortedSet<string>(StringComparer.Ordinal);
        foreach (var raw in domains)
        {
            var d = NormalizeDomain(raw);
            if (d is null || d == TestDomain) continue;
            if (allow.Domains.Any(a => d == a || d.EndsWith("." + a, StringComparison.Ordinal))) continue;
            result.Add(d);
        }
        return [.. result];
    }

    /// <summary>Valid, unique networks of one family, minus those fully inside an allowed network of that family.</summary>
    /// <remarks>
    /// Blocklist hygiene: prefixes shorter than /8 (v4) or /16 (v6), anything overlapping private, loopback, link-local,
    /// CGNAT, multicast or reserved space, and any network containing <paramref name="protect"/> (the block-page address)
    /// are dropped: a hostile or broken list must never blackhole the VPN's own traffic, DNS included.
    /// </remarks>
    public static IReadOnlyList<string> FilterNets(IEnumerable<string> nets, Allow allow, bool v6, string? protect = null)
    {
        var reserved = (v6 ? ReservedV6 : ReservedV4).Select(r => Net.TryParse(r)!).ToList();
        var guard = Net.TryParse(protect);
        var allowed = allow.Nets.Select(n => Net.TryParse(n)).Where(n => n is not null).Select(n => n!).ToList();
        var result = new SortedSet<string>(StringComparer.Ordinal);
        foreach (var raw in nets)
        {
            var n = Net.TryParse(raw);
            if (n is null || n.IsV6 != v6) continue;
            if (n.Prefix < (v6 ? 16 : 8)) continue;
            if (reserved.Any(r => r.Contains(n) || n.Contains(r))) continue;
            if (guard is not null && guard.IsV6 == v6 && n.Contains(guard)) continue;
            if (allowed.Any(a => a.Contains(n))) continue;
            result.Add(n.ToString());
        }
        return [.. result];
    }

    /// <summary>
    /// The RPZ zone: every domain and its subdomains answer the block-page address. A and AAAA lines only; the
    /// header is fixed text, so no input can introduce a directive.
    /// </summary>
    public static string BuildRpz(IReadOnlyList<string> domains, Allow allow, string blockV4, string? blockV6, long serial)
    {
        if (!IPAddress.TryParse(blockV4, out var a4) || a4.AddressFamily != AddressFamily.InterNetwork)
            throw new ArgumentException("blockV4 non è un indirizzo IPv4", nameof(blockV4));
        if (blockV6 is not null && (!IPAddress.TryParse(blockV6, out var a6) || a6.AddressFamily != AddressFamily.InterNetworkV6))
            throw new ArgumentException("blockV6 non è un indirizzo IPv6", nameof(blockV6));

        var sb = new StringBuilder();
        sb.Append("$TTL 300\n");
        sb.Append($"@ IN SOA localhost. root.localhost. {serial} 3600 900 604800 300\n");
        sb.Append("@ IN NS localhost.\n");
        foreach (var d in FilterDomains(domains, allow).Append(TestDomain))
        {
            foreach (var name in new[] { d, "*." + d })
            {
                sb.Append(name).Append(" A ").Append(a4).Append('\n');
                if (blockV6 is not null) sb.Append(name).Append(" AAAA ").Append(IPAddress.Parse(blockV6)).Append('\n');
            }
        }
        return sb.ToString();
    }

    /// <summary>
    /// An <c>ipset restore</c> script that fills <c>&lt;set&gt;-new</c> (the caller swaps it in, so the live set is never
    /// empty). The IPv4 script always contains the TEST-NET address.
    /// </summary>
    public static string BuildIpsetRestore(string set, IReadOnlyList<string> nets, Allow allow, bool v6, string? protect = null)
    {
        if (!SetNamePattern.IsMatch(set)) throw new ArgumentException("nome del set non valido", nameof(set));
        var name = set + "-new";
        var sb = new StringBuilder();
        sb.Append($"create {name} hash:net family {(v6 ? "inet6" : "inet")} maxelem 262144 -exist\n");
        sb.Append($"flush {name}\n");
        var all = FilterNets(nets, allow, v6, protect).ToList();
        if (!v6 && !all.Contains(TestNet)) all.Add(TestNet);
        foreach (var n in all.Distinct().OrderBy(x => x, StringComparer.Ordinal)) sb.Append($"add {name} {n}\n");
        return sb.ToString();
    }

    /// <summary>An IP network with host bits cleared; parsing is strict (no spaces, prefix in range).</summary>
    private sealed record Net(byte[] Bytes, int Prefix, bool IsV6)
    {
        public static Net? TryParse(string? text)
        {
            if (string.IsNullOrEmpty(text)) return null;
            foreach (var ch in text) if (ch < 0x21 || ch > 0x7e) return null;
            var slash = text.IndexOf('/');
            var addrText = slash < 0 ? text : text[..slash];
            if (!IPAddress.TryParse(addrText, out var ip) || addrText.Any(c => c is ' ' or '%')) return null;
            if (ip.AddressFamily is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6)) return null;
            // IPv4-mapped IPv6 is dropped, not converted: it would otherwise sit in the v6 set as a bogus network.
            if (ip.IsIPv4MappedToIPv6) return null;
            // "1.2" or "1" parse as IPv4 in .NET: require the dotted quad.
            if (ip.AddressFamily == AddressFamily.InterNetwork && addrText.Count(c => c == '.') != 3) return null;
            var v6 = ip.AddressFamily == AddressFamily.InterNetworkV6;
            var bits = v6 ? 128 : 32;
            var prefix = bits;
            if (slash >= 0 && (!int.TryParse(text.AsSpan(slash + 1), System.Globalization.NumberStyles.None,
                    System.Globalization.CultureInfo.InvariantCulture, out prefix) || prefix < 0 || prefix > bits)) return null;
            var b = ip.GetAddressBytes();
            for (var i = 0; i < b.Length; i++)
            {
                var keep = Math.Clamp(prefix - i * 8, 0, 8);
                b[i] &= (byte)(0xFF << (8 - keep));
            }
            return new Net(b, prefix, v6);
        }

        /// <summary>True when <paramref name="other"/> (same family) lies fully inside this network.</summary>
        public bool Contains(Net other)
        {
            if (other.IsV6 != IsV6 || other.Prefix < Prefix) return false;
            for (var i = 0; i < Bytes.Length; i++)
            {
                var keep = Math.Clamp(Prefix - i * 8, 0, 8);
                var mask = (byte)(0xFF << (8 - keep));
                if ((other.Bytes[i] & mask) != Bytes[i]) return false;
            }
            return true;
        }

        public override string ToString() => $"{new IPAddress(Bytes)}/{Prefix}";
    }
}

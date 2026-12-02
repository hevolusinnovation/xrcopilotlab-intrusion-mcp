using System.Globalization;
using System.Net;
using System.Text.RegularExpressions;

namespace XrCopilotLab.Intrusion.Mcp.Core.Geo;

/// <summary>
/// What kind of network an address comes from. It says who can know the person behind it: a cloud or hosting provider
/// knows its customer, an access provider (isp) knows its subscriber, a research network is usually a scanner that
/// measures the internet, not an attacker. Only an authority can ask any of them who it was.
/// </summary>
public static partial class NetworkKinds
{
    /// <summary>A big public cloud: anyone can rent a server there by the hour.</summary>
    public const string Cloud = "cloud";
    /// <summary>A hosting or VPS provider: rented servers, some known to tolerate abuse.</summary>
    public const string Hosting = "hosting";
    /// <summary>A research network or an internet-measurement service (Censys, Shadowserver...).</summary>
    public const string Research = "research";
    /// <summary>Anything else: an access provider (home, mobile, business lines) or a company's own network.</summary>
    public const string Isp = "isp";

    // The big clouds by AS number: their names do not always say "cloud" (Amazon's is "AMAZON-02").
    private static readonly HashSet<int> CloudAsns =
    [
        15169, 396982, 19527, 36040, 139070,      // Google
        16509, 14618, 8987,                       // Amazon
        8075, 8068, 8069,                         // Microsoft
        31898,                                    // Oracle
        45102, 37963, 134963,                     // Alibaba
        132203, 45090,                            // Tencent
        136907, 55990,                            // Huawei Cloud
        13335,                                    // Cloudflare
        14061,                                    // DigitalOcean
        63949,                                    // Akamai (Linode)
        20473,                                    // Vultr (Choopa)
        16276,                                    // OVH
        24940, 213230,                            // Hetzner
        51167,                                    // Contabo
        12876,                                    // Scaleway
        36352,                                    // ColoCrossing
    ];

    // Hosting providers whose registry name does not say so, often seen in attacks.
    private static readonly HashSet<int> HostingAsns = [47890, 48090, 204428, 211252, 210644, 44477, 202425];

    // Internet-measurement services and research scanners by AS number.
    private static readonly HashSet<int> ResearchAsns = [398324, 398705, 398722, 211298, 10439];

    [GeneratedRegex(@"\b(research|forschung|universit|censys|shadowserver|stretchoid|internet[- ]?measurement|onyphe|recyber|bitsight|shodan|academic)", RegexOptions.IgnoreCase)]
    private static partial Regex ResearchName();

    [GeneratedRegex(@"(host|server|\bsrv\b|dedicated|vps|data ?cent|datacenter|cloud|colo|compute|bulletproof|ddos-guard|\bidc\b)", RegexOptions.IgnoreCase)]
    private static partial Regex HostingName();

    /// <summary>The kind of the network of AS <paramref name="asn"/> named <paramref name="organization"/>.</summary>
    public static string Classify(int asn, string? organization)
    {
        if (ResearchAsns.Contains(asn)) return Research;
        if (CloudAsns.Contains(asn)) return Cloud;
        if (HostingAsns.Contains(asn)) return Hosting;
        var name = organization ?? "";
        if (ResearchName().IsMatch(name)) return Research;
        if (HostingName().IsMatch(name)) return Hosting;
        return Isp;
    }
}

/// <summary>
/// The owners of the internet's address ranges (the DB-IP "IP to ASN Lite" CSV: <c>ip_start,ip_end,as_number,as_organization</c>),
/// as sorted, non-overlapping ranges. Local: no address leaves the host to be looked up.
/// </summary>
public sealed class AsnRangeTable
{
    private readonly CompactRanges<NetworkOwner> _ranges;

    /// <summary>One network owner, stored once however many ranges it has.</summary>
    public sealed record NetworkOwner(int Asn, string Organization, string Kind);

    public AsnRangeTable(IEnumerable<(UInt128 Start, UInt128 End, bool V6, int Asn, string Organization)> ranges)
    {
        _ranges = new CompactRanges<NetworkOwner>();
        var kinds = new Dictionary<(int, string), NetworkOwner>();
        foreach (var r in ranges) Add(_ranges, kinds, r);
        _ranges.Seal();
    }

    private AsnRangeTable(CompactRanges<NetworkOwner> ranges) => _ranges = ranges.Seal();

    /// <summary>The table from CSV lines read one by one (the loader): no list of millions of rows in between.</summary>
    public static AsnRangeTable FromLines(IEnumerable<string> lines)
    {
        var ranges = new CompactRanges<NetworkOwner>();
        var kinds = new Dictionary<(int, string), NetworkOwner>();
        foreach (var line in lines)
            if (TryParseDbIpAsnRow(line, out var row)) Add(ranges, kinds, row);
        return new AsnRangeTable(ranges);
    }

    // The kind is computed once per owner (a regular expression on its name), not once per range.
    private static void Add(CompactRanges<NetworkOwner> ranges, Dictionary<(int, string), NetworkOwner> owners,
        (UInt128 Start, UInt128 End, bool V6, int Asn, string Organization) r)
    {
        if (!owners.TryGetValue((r.Asn, r.Organization), out var o))
            owners[(r.Asn, r.Organization)] = o = new NetworkOwner(r.Asn, r.Organization, NetworkKinds.Classify(r.Asn, r.Organization));
        ranges.Add(r.Start, r.End, o);
    }

    public int Count => _ranges.Count;

    /// <summary>The owner of a public address and the block of its range that holds it, or null.</summary>
    public (int Asn, string Organization, string Kind, string Network)? Owner(IPAddress address)
    {
        var n = IpScope.ToNumber(address);
        if (!_ranges.TryFind(n, out var o, out var start, out var end)) return null;
        var v6 = (n >> 32) != 0xFFFF;
        return (o.Asn, o.Organization, o.Kind, Block(n, start, end, v6));
    }

    /// <summary>
    /// The widest aligned block (CIDR) that holds <paramref name="n"/> and stays inside [start, end]: what can be blocked
    /// without touching a neighbour's addresses.
    /// </summary>
    public static string Block(UInt128 n, UInt128 start, UInt128 end, bool v6)
    {
        var bits = v6 ? 128 : 32;
        // IpScope.ToNumber maps IPv4 into ::ffff:a.b.c.d; the low 32 bits are the IPv4 address.
        var offset = v6 ? UInt128.Zero : (n & ~(UInt128)uint.MaxValue);
        var prefix = bits;
        for (var p = bits - 1; p >= 0; p--)
        {
            var size = UInt128.One << (bits - p);
            var mask = ~(size - UInt128.One);
            var low = ((n - offset) & mask) + offset;
            var high = low + size - UInt128.One;
            if (low < start || high > end) break;
            prefix = p;
        }
        var hostBits = bits - prefix;
        var baseNumber = hostBits == 0 ? n : (((n - offset) >> hostBits) << hostBits) + offset;
        return $"{FromNumber(baseNumber, v6)}/{prefix.ToString(CultureInfo.InvariantCulture)}";
    }

    private static IPAddress FromNumber(UInt128 n, bool v6)
    {
        if (!v6) return new IPAddress(BitConverter.GetBytes((uint)(n & uint.MaxValue)).Reverse().ToArray());
        var bytes = new byte[16];
        for (var i = 15; i >= 0; i--) { bytes[i] = (byte)(n & 0xFF); n >>= 8; }
        return new IPAddress(bytes);
    }

    /// <summary>One row of the DB-IP ASN Lite CSV. False for a row that does not have that shape.</summary>
    public static bool TryParseDbIpAsnRow(string line, out (UInt128 Start, UInt128 End, bool V6, int Asn, string Organization) row)
    {
        row = default;
        var f = IpRangeGeoTable.SplitCsv(line);
        if (f.Count < 4) return false;
        if (!IPAddress.TryParse(f[0], out var start) || !IPAddress.TryParse(f[1], out var end)) return false;
        if (!int.TryParse(f[2], NumberStyles.None, CultureInfo.InvariantCulture, out var asn) || asn <= 0) return false;
        row = (IpScope.ToNumber(start), IpScope.ToNumber(end), start.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6,
            asn, UntrustedOrganization(f[3]));
        return true;
    }

    // A name is text from a registry: printable, short.
    private static string UntrustedOrganization(string text)
    {
        var clean = new string(text.Where(c => !char.IsControl(c)).ToArray()).Trim();
        return clean.Length > 120 ? clean[..120] : clean;
    }
}

/// <summary>Adds the network's owner to what another locator says about a public address.</summary>
public sealed class OwnerAwareGeo(IGeoLocator places, AsnRangeTable owners, string? ownersAttribution) : IGeoLocator
{
    public string? Attribution => places.Attribution is { } a
        ? ownersAttribution is null || a.Contains(ownersAttribution, StringComparison.Ordinal) ? a : $"{a} {ownersAttribution}"
        : ownersAttribution;

    public GeoLocation Locate(string ip)
    {
        var location = places.Locate(ip);
        if (location.Scope != GeoLocation.Public || location.Asn is not null || !IPAddress.TryParse(ip, out var address)) return location;
        return owners.Owner(address) is { } o
            ? location with { Asn = o.Asn, AsOrganization = o.Organization, NetworkKind = o.Kind, Network = o.Network }
            : location;
    }
}

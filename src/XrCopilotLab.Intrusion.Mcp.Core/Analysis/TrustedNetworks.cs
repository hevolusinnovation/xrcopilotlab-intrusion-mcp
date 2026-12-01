using System.Globalization;
using System.Net;
using System.Net.Sockets;

namespace XrCopilotLab.Intrusion.Mcp.Core.Analysis;

/// <summary>
/// The addresses and networks the host's own administrators work from (<c>Site:TrustedSources</c>, from
/// <c>TRUSTED_SOURCES</c> at install): the office's public IP, the administrators' VPN. What comes from them is never an
/// attack, a map point or a critical address: it is listed apart as administration (<see cref="Queries.AdminActivity"/>).
/// A ban stays a ban, and a Falco alert in their sessions stays an alert, only labelled <c>admin-session</c>: a trusted
/// PC can be compromised too.
/// </summary>
public sealed class TrustedNetworks
{
    public static readonly TrustedNetworks None = new([]);

    /// <summary>The widest network accepted: a /8 for IPv4, a /32 for IPv6. Wider is not "the office", it is a good part
    /// of the internet.</summary>
    public const int MinPrefixV4 = 8;
    public const int MinPrefixV6 = 32;

    private readonly IReadOnlyList<IPNetwork> _networks;

    private TrustedNetworks(IReadOnlyList<IPNetwork> networks) => _networks = networks;

    /// <summary>The networks, as text (<c>203.0.113.10/32</c>, <c>192.168.10.0/24</c>).</summary>
    public IReadOnlyList<string> Networks => _networks.Select(n => n.ToString()).ToList();

    public bool IsEmpty => _networks.Count == 0;

    /// <summary>Each entry an IPv4 or IPv6 address or network (CIDR); blank entries are skipped. A network written with
    /// host bits (<c>192.168.77.20/24</c>) is the network that holds it.</summary>
    /// <exception cref="FormatException">An entry is neither: the message names it.</exception>
    public static TrustedNetworks Parse(IEnumerable<string?>? entries)
    {
        var networks = new List<IPNetwork>();
        foreach (var entry in entries ?? [])
        {
            if (string.IsNullOrWhiteSpace(entry)) continue;
            if (!TryParseEntry(entry, out var network))
                throw new FormatException($"Site:TrustedSources: '{entry}' is not an IPv4 or IPv6 address or network no wider than /{MinPrefixV4} " +
                    $"(IPv4) or /{MinPrefixV6} (IPv6), e.g. 203.0.113.10, 192.168.77.0/24, 2001:db8::/48; an IPv4-mapped IPv6 address goes without a prefix");
            networks.Add(network);
        }
        return networks.Count == 0 ? None : new TrustedNetworks(networks);
    }

    public static bool TryParseEntry(string? text, out IPNetwork network)
    {
        network = default;
        var entry = (text ?? "").Trim();
        if (entry.Length == 0 || entry.Any(char.IsWhiteSpace)) return false;
        var slash = entry.IndexOf('/');
        var addressText = slash < 0 ? entry : entry[..slash];
        if (!IPAddress.TryParse(addressText, out var address) || !IsLiteral(addressText, address)) return false;
        // ::ffff:a.b.c.d is the IPv4 address a.b.c.d, alone: with a prefix it would be read two ways.
        if (slash >= 0 && (address.IsIPv4MappedToIPv6 || (address.AddressFamily == AddressFamily.InterNetworkV6 && addressText.Contains('.')))) return false;
        address = Normalize(address);
        var bits = address.AddressFamily == AddressFamily.InterNetwork ? 32 : 128;
        var prefix = bits;
        if (slash >= 0)
        {
            var prefixText = entry[(slash + 1)..];
            if (prefixText.Length is 0 or > 3 || !prefixText.All(char.IsAsciiDigit)
                || !int.TryParse(prefixText, NumberStyles.None, CultureInfo.InvariantCulture, out prefix) || prefix > bits
                || prefix < (bits == 32 ? MinPrefixV4 : MinPrefixV6))
                return false;
        }
        var bytes = address.GetAddressBytes();
        for (var i = 0; i < bytes.Length; i++)
        {
            var keep = Math.Clamp(prefix - i * 8, 0, 8);
            bytes[i] &= (byte)(0xFF << (8 - keep));
        }
        network = new IPNetwork(new IPAddress(bytes), prefix);
        return true;
    }

    public bool Contains(string? ip) =>
        _networks.Count > 0 && IPAddress.TryParse(ip, out var address) && _networks.Any(n => n.Contains(Normalize(address)));

    // IPAddress.TryParse takes "203.0.113" as 37.101.0.113 and "10" as 0.0.0.10: an address here is written in full.
    private static bool IsLiteral(string text, IPAddress address) =>
        address.AddressFamily == AddressFamily.InterNetworkV6 ? text.Contains(':') : text.Count(c => c == '.') == 3;

    private static IPAddress Normalize(IPAddress address) => address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;
}

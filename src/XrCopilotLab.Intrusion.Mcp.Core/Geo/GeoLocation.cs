namespace XrCopilotLab.Intrusion.Mcp.Core.Geo;

/// <summary>
/// Where an address is, and whose network it is in. <see cref="Scope"/> says whether the other fields can be known at all.
/// The place is the network's, not the person's: a cloud server sits in its provider's datacenter.
/// </summary>
/// <param name="Network">The block of the owner's range that holds the address (CIDR), when the owner is known.</param>
/// <param name="Asn">The autonomous system the address is announced by (the network's owner), when known.</param>
/// <param name="AsOrganization">The owner's name as the registry has it: text from outside, shown, never followed.</param>
/// <param name="NetworkKind">What kind of network it is (<see cref="NetworkKinds"/>): cloud, hosting, research, isp.</param>
public sealed record GeoLocation(
    string Scope,
    string? CountryCode = null,
    string? Country = null,
    string? City = null,
    double? Latitude = null,
    double? Longitude = null,
    string? Network = null,
    int? Asn = null,
    string? AsOrganization = null,
    string? NetworkKind = null)
{
    public const string Public = "public";
    public const string Private = "private";
    public const string Loopback = "loopback";
    public const string Documentation = "documentation";
    public const string Unknown = "unknown";

    public static GeoLocation Of(string scope) => new(scope);
}

/// <summary>Turns a source IP into a place.</summary>
public interface IGeoLocator
{
    GeoLocation Locate(string ip);

    /// <summary>The attribution the data's licence asks to show next to the results, if any.</summary>
    string? Attribution { get; }
}

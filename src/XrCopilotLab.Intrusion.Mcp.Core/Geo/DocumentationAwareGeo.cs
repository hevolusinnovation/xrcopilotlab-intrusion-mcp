using System.Net;
using XrCopilotLab.Intrusion.Mcp.Core.Simulation;

namespace XrCopilotLab.Intrusion.Mcp.Core.Geo;

/// <summary>
/// The collector's geography: documentation addresses (RFC 5737), which the simulated host and the Docker lab use, get
/// the invented places of <see cref="SyntheticGeo"/>; every other address goes to the real database, if there is one.
/// The attribution names the invented places only once one has been given: a real host never sees a documentation
/// address (they are not routed on the internet), and its page must not say its data is simulated.
/// </summary>
public sealed class DocumentationAwareGeo(IGeoLocator real) : IGeoLocator
{
    private readonly SyntheticGeo _synthetic = new();
    private volatile bool _inventedPlaces;

    public string? Attribution => !_inventedPlaces
        ? real.Attribution
        : real.Attribution is null
            ? _synthetic.Attribution
            : $"{real.Attribution} {_synthetic.Attribution}";

    public GeoLocation Locate(string ip)
    {
        if (!IPAddress.TryParse(ip, out var address) || IpScope.Classify(address) != GeoLocation.Documentation)
            return real.Locate(ip);
        _inventedPlaces = true;
        return _synthetic.Locate(ip);
    }
}

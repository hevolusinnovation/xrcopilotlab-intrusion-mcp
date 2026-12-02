using System.Globalization;
using System.Net;

namespace XrCopilotLab.Intrusion.Mcp.Core.Geo;

/// <summary>
/// A geolocation database as sorted, non-overlapping address ranges: what DB-IP Lite and similar CSV files contain.
/// Reserved addresses are classified first and never looked up.
/// </summary>
public sealed class IpRangeGeoTable : IGeoLocator
{
    private readonly CompactRanges<GeoLocation> _ranges;

    public IpRangeGeoTable(IEnumerable<(UInt128 Start, UInt128 End, GeoLocation Location)> ranges, string? attribution)
        : this(Fill(ranges), attribution)
    {
    }

    /// <summary>The table over ranges already filled (the loader adds a CSV's rows one by one, with no list in between).</summary>
    public IpRangeGeoTable(CompactRanges<GeoLocation> ranges, string? attribution)
    {
        _ranges = ranges.Seal();
        Attribution = attribution;
    }

    private static CompactRanges<GeoLocation> Fill(IEnumerable<(UInt128 Start, UInt128 End, GeoLocation Location)> ranges)
    {
        var table = new CompactRanges<GeoLocation>();
        foreach (var (s, e, l) in ranges) table.Add(s, e, l);
        return table;
    }

    public int Count => _ranges.Count;

    /// <summary>Distinct places: the file repeats the same city for thousands of ranges, stored once each.</summary>
    public int Places => _ranges.DistinctValues;

    public string? Attribution { get; }

    public GeoLocation Locate(string ip)
    {
        if (!IPAddress.TryParse(ip, out var address)) return GeoLocation.Of(GeoLocation.Unknown);
        var scope = IpScope.Classify(address);
        if (scope != GeoLocation.Public) return GeoLocation.Of(scope);

        return _ranges.TryFind(IpScope.ToNumber(address), out var location, out _, out _) ? location : GeoLocation.Of(GeoLocation.Public);
    }

    /// <summary>
    /// One row of the DB-IP "IP to City Lite" CSV: <c>ip_start,ip_end,continent,country,stateprov,city,latitude,longitude</c>.
    /// Returns false for a row that does not have that shape.
    /// </summary>
    public static bool TryParseDbIpCityRow(string line, out (UInt128 Start, UInt128 End, GeoLocation Location) row)
    {
        row = default;
        var f = SplitCsv(line);
        if (f.Count < 8) return false;
        if (!IPAddress.TryParse(f[0], out var start) || !IPAddress.TryParse(f[1], out var end)) return false;
        if (!double.TryParse(f[6], NumberStyles.Float, CultureInfo.InvariantCulture, out var lat)) return false;
        if (!double.TryParse(f[7], NumberStyles.Float, CultureInfo.InvariantCulture, out var lon)) return false;

        var code = f[3];
        row = (IpScope.ToNumber(start), IpScope.ToNumber(end),
            new GeoLocation(GeoLocation.Public, code, CountryName(code), NullIfEmpty(f[5]), lat, lon));
        return true;
    }

    private static readonly System.Collections.Concurrent.ConcurrentDictionary<string, string?> CountryNames = new(StringComparer.Ordinal);

    /// <summary>The English name of a country code; one string per code, however many rows name it.</summary>
    public static string? CountryName(string? code)
    {
        if (string.IsNullOrWhiteSpace(code) || code.Length != 2) return null;
        return CountryNames.GetOrAdd(code, static c =>
        {
            try { return new RegionInfo(c).EnglishName; }
            catch (ArgumentException) { return null; }
        });
    }

    private static string? NullIfEmpty(string s) => s.Length == 0 ? null : s;

    internal static List<string> SplitCsv(string line)
    {
        var fields = new List<string>(8);
        var sb = new System.Text.StringBuilder();
        var quoted = false;
        for (var i = 0; i < line.Length; i++)
        {
            var c = line[i];
            if (quoted)
            {
                if (c == '"' && i + 1 < line.Length && line[i + 1] == '"') { sb.Append('"'); i++; }
                else if (c == '"') quoted = false;
                else sb.Append(c);
            }
            else if (c == '"') quoted = true;
            else if (c == ',') { fields.Add(sb.ToString()); sb.Clear(); }
            else sb.Append(c);
        }
        fields.Add(sb.ToString());
        return fields;
    }
}

/// <summary>No database: every public address is "public, place unknown".</summary>
public sealed class NoGeoLocator : IGeoLocator
{
    public string? Attribution => null;

    public GeoLocation Locate(string ip) =>
        IPAddress.TryParse(ip, out var a) ? GeoLocation.Of(IpScope.Classify(a)) : GeoLocation.Of(GeoLocation.Unknown);
}

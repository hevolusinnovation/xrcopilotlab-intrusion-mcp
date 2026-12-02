using System.IO.Compression;
using XrCopilotLab.Intrusion.Mcp.Core.Geo;

namespace XrCopilotLab.Intrusion.Mcp.Server.Sources;

/// <summary>Settings of the geolocation (<c>Geo:*</c>).</summary>
public sealed class GeoOptions
{
    public const string SectionName = "Geo";

    /// <summary>
    /// Path of the DB-IP "IP to City Lite" CSV (<c>dbip-city-lite-YYYY-MM.csv</c> or <c>.csv.gz</c>), downloaded from
    /// https://db-ip.com/db/lite.php. Licence CC BY 4.0: commercial use is allowed with the attribution this server
    /// returns. Empty = no geolocation in the real mode.
    /// </summary>
    public string? DbIpCityLiteCsv { get; set; }

    /// <summary>
    /// Path of the DB-IP "IP to ASN Lite" CSV (<c>dbip-asn-lite-YYYY-MM.csv[.gz]</c>, same site and licence): who owns the
    /// network of each address (AS number, organisation, kind). Empty = no owner in the results. Local, like the cities.
    /// </summary>
    public string? DbIpAsnLiteCsv { get; set; }
}

/// <summary>Loads the geolocation database once, at startup. A missing or unreadable file means no geolocation, not a failure.</summary>
public static class GeoDatabaseLoader
{
    public const string DbIpAttribution = "IP Geolocation by DB-IP (https://db-ip.com), CC BY 4.0.";

    /// <summary>The places, then the networks' owners on top when that file is there too.</summary>
    public static IGeoLocator Load(GeoOptions options, ILogger logger)
    {
        var places = LoadPlaces(options, logger);
        var owners = LoadOwners(AsnPath(options, logger), logger);
        // Reading millions of CSV rows leaves gigabytes of short-lived strings behind; the runtime would keep that memory
        // as its own for later. Once, at startup: collect and give it back to the system, so a small VPS keeps it.
        System.Runtime.GCSettings.LargeObjectHeapCompactionMode = System.Runtime.GCLargeObjectHeapCompactionMode.CompactOnce;
        GC.Collect(2, GCCollectionMode.Aggressive, blocking: true, compacting: true);
        return owners is null ? places : new OwnerAwareGeo(places, owners, DbIpAttribution);
    }

    /// <summary>The ASN file's name next to the city file, where <c>xrc-geo update</c> puts both.</summary>
    public const string AsnFileName = "dbip-asn-lite.csv.gz";

    /// <summary>
    /// The ASN file: the one configured, or else the one next to the city file. An upgrade keeps the customer's
    /// appsettings.Production.json, written before Geo:DbIpAsnLiteCsv existed: without this, such a host would never use
    /// the file <c>xrc-geo update</c> downloaded.
    /// </summary>
    public static string? AsnPath(GeoOptions options, ILogger? logger = null)
    {
        if (!string.IsNullOrWhiteSpace(options.DbIpAsnLiteCsv)) return options.DbIpAsnLiteCsv;
        if (string.IsNullOrWhiteSpace(options.DbIpCityLiteCsv) || Path.GetDirectoryName(options.DbIpCityLiteCsv) is not { Length: > 0 } dir) return null;
        var sibling = Path.Combine(dir, AsnFileName);
        if (!File.Exists(sibling)) return null;
        logger?.LogInformation("Geo:DbIpAsnLiteCsv not set: using {Path}, next to the city file", sibling);
        return sibling;
    }

    private static AsnRangeTable? LoadOwners(string? path, ILogger logger)
    {
        if (string.IsNullOrWhiteSpace(path)) return null;
        if (!File.Exists(path))
        {
            logger.LogWarning("ASN database {Path} not found: running without the networks' owners", path);
            return null;
        }
        var table = AsnRangeTable.FromLines(Lines(path));
        logger.LogInformation("ASN database {Path}: {Rows} ranges", path, table.Count);
        return table;
    }

    private static IEnumerable<string> Lines(string path)
    {
        using var reader = new StreamReader(Open(path));
        while (reader.ReadLine() is { } line) yield return line;
    }

    private static Stream Open(string path)
    {
        Stream stream = File.OpenRead(path);
        return path.EndsWith(".gz", StringComparison.OrdinalIgnoreCase) ? new GZipStream(stream, CompressionMode.Decompress) : stream;
    }

    private static IGeoLocator LoadPlaces(GeoOptions options, ILogger logger)
    {
        var path = options.DbIpCityLiteCsv;
        if (string.IsNullOrWhiteSpace(path)) return new NoGeoLocator();
        if (!File.Exists(path))
        {
            logger.LogWarning("Geo database {Path} not found: running without geolocation", path);
            return new NoGeoLocator();
        }

        // Each row straight into the compact table, which keeps one GeoLocation per distinct place (the CSV repeats
        // the same city for thousands of ranges): no list of millions of rows in between.
        var ranges = new CompactRanges<GeoLocation>();
        foreach (var line in Lines(path))
            if (IpRangeGeoTable.TryParseDbIpCityRow(line, out var row)) ranges.Add(row.Start, row.End, row.Location);
        var table = new IpRangeGeoTable(ranges, DbIpAttribution);
        logger.LogInformation("Geo database {Path}: {Rows} ranges, {Places} places", path, table.Count, table.Places);
        return table;
    }
}

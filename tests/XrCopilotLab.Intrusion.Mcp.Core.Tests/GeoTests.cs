using System.Net;
using XrCopilotLab.Intrusion.Mcp.Core.Geo;
using XrCopilotLab.Intrusion.Mcp.Core.Simulation;
using Xunit;

namespace XrCopilotLab.Intrusion.Mcp.Core.Tests;

public class GeoTests
{
    [Theory]
    [InlineData("10.20.1.5", GeoLocation.Private)]
    [InlineData("192.168.4.1", GeoLocation.Private)]
    [InlineData("172.20.0.1", GeoLocation.Private)]
    [InlineData("127.0.0.1", GeoLocation.Loopback)]
    [InlineData("203.0.113.7", GeoLocation.Documentation)]
    [InlineData("2001:db8::1", GeoLocation.Documentation)]
    [InlineData("8.8.8.8", GeoLocation.Public)]
    [InlineData("2a00:1450:4002::1", GeoLocation.Public)]
    public void Classifies_reserved_ranges(string ip, string scope) =>
        Assert.Equal(scope, IpScope.Classify(IPAddress.Parse(ip)));

    [Fact]
    public void A_real_host_without_documentation_addresses_is_not_called_simulated()
    {
        // A real server sees only routed addresses: the page must not say its data is invented.
        var geo = new DocumentationAwareGeo(new NoGeoLocator());
        Assert.Null(geo.Attribution);
        geo.Locate("9.9.9.9");
        geo.Locate("192.168.77.20");
        Assert.Null(geo.Attribution);

        Assert.True(IpRangeGeoTable.TryParseDbIpCityRow("8.8.8.0,8.8.8.255,NA,US,California,\"Mountain View\",37.4223,-122.085", out var row));
        var withDb = new DocumentationAwareGeo(new IpRangeGeoTable([row], "IP Geolocation by DB-IP"));
        withDb.Locate("8.8.8.8");
        Assert.Equal("IP Geolocation by DB-IP", withDb.Attribution);
    }

    [Fact]
    public void Once_a_documentation_address_gets_an_invented_place_the_attribution_says_so()
    {
        // The Docker lab's attackers are documentation addresses: their cities are invented.
        var geo = new DocumentationAwareGeo(new NoGeoLocator());
        geo.Locate("198.51.100.213");
        Assert.Equal(SyntheticGeo.SimulatedAttribution, geo.Attribution);

        Assert.True(IpRangeGeoTable.TryParseDbIpCityRow("8.8.8.0,8.8.8.255,NA,US,California,\"Mountain View\",37.4223,-122.085", out var row));
        var withDb = new DocumentationAwareGeo(new IpRangeGeoTable([row], "IP Geolocation by DB-IP"));
        withDb.Locate("203.0.113.7");
        Assert.Equal($"IP Geolocation by DB-IP {SyntheticGeo.SimulatedAttribution}", withDb.Attribution);
    }

    [Fact]
    public void Reads_a_dbip_city_lite_row_and_finds_the_range()
    {
        Assert.True(IpRangeGeoTable.TryParseDbIpCityRow("8.8.8.0,8.8.8.255,NA,US,California,\"Mountain View\",37.4223,-122.085", out var row));
        var table = new IpRangeGeoTable([row], "attribution");

        var hit = table.Locate("8.8.8.8");
        Assert.Equal(("US", "Mountain View", 37.4223), (hit.CountryCode, hit.City, hit.Latitude));
        Assert.Equal(GeoLocation.Public, table.Locate("8.8.9.1").Scope);
        Assert.Null(table.Locate("8.8.9.1").CountryCode);
        Assert.Equal(GeoLocation.Private, table.Locate("10.0.0.1").Scope);
    }

    [Fact]
    public void Simulated_addresses_have_an_invented_place()
    {
        var geo = new SyntheticGeo();
        var incident = geo.Locate(SyntheticHost.IncidentIp);
        Assert.Equal("MD", incident.CountryCode);
        Assert.NotNull(incident.Latitude);
        Assert.Equal("IT", geo.Locate(SyntheticHost.OfficeIp).CountryCode);
        Assert.Equal(GeoLocation.Private, geo.Locate("10.0.0.1").Scope);
        Assert.Equal(GeoLocation.Public, geo.Locate("203.0.113.40").Scope);
    }

    private static UInt128 N(string ip) => IpScope.ToNumber(IPAddress.Parse(ip));

    [Fact]
    public void Compact_ranges_find_ipv4_and_ipv6_store_each_value_once_and_sort_rows_given_out_of_order()
    {
        var r = new CompactRanges<string>();
        r.Add(N("198.51.100.0"), N("198.51.100.255"), "B");
        r.Add(N("192.0.2.0"), N("192.0.2.127"), "A");            // out of order: sorted when sealed
        r.Add(N("203.0.113.0"), N("203.0.113.255"), "A");
        r.Add(N("2001:db8::"), N("2001:db8::ffff"), "C");
        r.Add(N("10.0.0.0"), N("2001:db8::"), "mixed");          // IPv4 at one end, IPv6 at the other: not a range here
        r.Seal();

        Assert.Equal((4, 3), (r.Count, r.DistinctValues));
        Assert.True(r.TryFind(N("192.0.2.5"), out var a, out var start, out var end));
        Assert.Equal(("A", N("192.0.2.0"), N("192.0.2.127")), (a, start, end));
        Assert.False(r.TryFind(N("192.0.2.200"), out _, out _, out _));   // in a gap
        Assert.True(r.TryFind(N("198.51.100.255"), out var b, out _, out _));
        Assert.Equal("B", b);
        Assert.True(r.TryFind(N("2001:db8::42"), out var c, out _, out _));
        Assert.Equal("C", c);
        Assert.False(r.TryFind(N("2001:db8::1:0"), out _, out _, out _));
        Assert.False(r.TryFind(N("9.9.9.9"), out _, out _, out _));
    }

    [Fact]
    public void The_compact_city_table_answers_like_before_for_both_families()
    {
        Assert.True(IpRangeGeoTable.TryParseDbIpCityRow("8.8.8.0,8.8.8.255,NA,US,California,\"Mountain View\",37.4223,-122.085", out var v4));
        Assert.True(IpRangeGeoTable.TryParseDbIpCityRow("2a00:1450::,2a00:1450:ffff:ffff:ffff:ffff:ffff:ffff,EU,IE,Leinster,Dublin,53.3498,-6.26031", out var v6));
        Assert.True(IpRangeGeoTable.TryParseDbIpCityRow("8.8.9.0,8.8.9.255,NA,US,California,\"Mountain View\",37.4223,-122.085", out var same));
        var table = new IpRangeGeoTable([v6, same, v4], "a");

        Assert.Equal((3, 2), (table.Count, table.Places));
        Assert.Equal("Mountain View", table.Locate("8.8.9.9").City);
        Assert.Equal("Dublin", table.Locate("2a00:1450:4002::1").City);
        Assert.Equal(GeoLocation.Public, table.Locate("8.8.10.1").Scope);
        Assert.Null(table.Locate("8.8.10.1").City);
    }
}

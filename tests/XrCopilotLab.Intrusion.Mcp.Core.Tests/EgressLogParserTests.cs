using XrCopilotLab.Intrusion.Mcp.Core.Analysis;
using XrCopilotLab.Intrusion.Mcp.Core.Geo;
using XrCopilotLab.Intrusion.Mcp.Core.Models;
using XrCopilotLab.Intrusion.Mcp.Core.Parsing;
using XrCopilotLab.Intrusion.Mcp.Core.Queries;
using XrCopilotLab.Intrusion.Mcp.Core.Sources;
using Xunit;

namespace XrCopilotLab.Intrusion.Mcp.Core.Tests;

public class EgressLogParserTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 1, 16, 0, 0, TimeSpan.Zero);

    private const string Dns = "Dec  1 15:40:02 aes-server-v1 unbound: [1234:0] info: rpz: applied [xrc-threats] evil.example. local-data 192.168.10.20@53122 evil.example. A IN";
    private const string Kernel = "Dec  1 15:41:10 aes-server-v1 kernel: [12345.678901] XRC-EGRESS block IN=wgxrc OUT=enx3 MAC= SRC=192.168.10.21 DST=203.0.113.9 LEN=60 TOS=0x00 PREC=0x00 TTL=63 ID=1 DF PROTO=TCP SPT=50000 DPT=443 WINDOW=64240 RES=0x00 SYN URGP=0";

    private static LogEvent? Parse(string line) =>
        EgressLogParser.TryParse(line, TimeZoneInfo.Utc, Now, out var e) ? e : null;

    [Fact]
    public void An_unbound_block_names_the_site_and_the_device()
    {
        var e = Parse(Dns)!;
        Assert.Equal(LogEventKind.EgressBlock, e.Kind);
        Assert.Equal(LogOrigin.Egress, e.Origin);
        Assert.Equal("192.168.10.20", e.SourceIp);
        Assert.Equal("evil.example", e.Path);
        Assert.Equal("dns", e.Rule);
        Assert.Equal("block", e.Detail);
        Assert.Equal("A", e.Protocol);
        Assert.True(e.Outbound);
    }

    [Fact]
    public void An_unbound_observation_is_marked_observe()
    {
        var e = Parse(Dns.Replace("local-data", "disabled", StringComparison.Ordinal))!;
        Assert.Equal("observe", e.Detail);
    }

    // What Unbound 1.19.2 really writes (seen in a container): the matched rule first, "rpz-" before the action, and the
    // name the device asked for after its address.
    private const string RealDns = "Dec  1 15:40:02 aes-server-v1 unbound: [1234:0] info: rpz: applied [xrc-threats] *.evil-test.example. rpz-local-data 192.168.10.20@44119 www.evil-test.example. A IN";

    [Fact]
    public void The_real_unbound_line_gives_the_name_asked_not_the_wildcard_rule()
    {
        var e = Parse(RealDns)!;
        Assert.Equal("www.evil-test.example", e.Path);
        Assert.Equal("192.168.10.20", e.SourceIp);
        Assert.Equal("block", e.Detail);
    }

    [Fact]
    public void The_real_unbound_observation_and_an_ipv6_device()
    {
        var e = Parse(RealDns.Replace("rpz-local-data 192.168.10.20@44119", "rpz-disabled fd8b:f275:7a4d::2@5353", StringComparison.Ordinal))!;
        Assert.Equal("observe", e.Detail);
        Assert.Equal("fd8b:f275:7a4d::2", e.SourceIp);
        Assert.Equal("AAAA", Parse(RealDns.Replace(" A IN", " AAAA IN", StringComparison.Ordinal))!.Protocol);
    }

    [Fact]
    public void Another_rpz_zone_is_not_ours()
    {
        Assert.Null(Parse(RealDns.Replace("[xrc-threats]", "[other]", StringComparison.Ordinal)));
    }

    [Fact]
    public void A_kernel_line_names_the_address_and_the_port()
    {
        var e = Parse(Kernel)!;
        Assert.Equal(LogEventKind.EgressBlock, e.Kind);
        Assert.Equal("192.168.10.21", e.SourceIp);
        Assert.Equal("203.0.113.9", e.Path);
        Assert.Equal("ip", e.Rule);
        Assert.Equal(443, e.TargetPort);
        Assert.Equal("TCP", e.Protocol);
        Assert.Equal("block", e.Detail);
    }

    [Fact]
    public void A_kernel_line_without_a_port_and_in_observe_mode()
    {
        var line = Kernel.Replace("XRC-EGRESS block", "XRC-EGRESS observe", StringComparison.Ordinal)
            .Replace("PROTO=TCP SPT=50000 DPT=443", "PROTO=ICMP", StringComparison.Ordinal);
        var e = Parse(line)!;
        Assert.Null(e.TargetPort);
        Assert.Equal("ICMP", e.Protocol);
        Assert.Equal("observe", e.Detail);
    }

    [Fact]
    public void Ufw_lines_and_bad_names_are_ignored()
    {
        Assert.Null(Parse(Kernel.Replace("XRC-EGRESS block", "[UFW BLOCK]", StringComparison.Ordinal)));
        Assert.Null(Parse(Dns.Replace("evil.example.", "evil example;x.", StringComparison.Ordinal)));
        Assert.Null(Parse(Dns.Replace("evil.example.", "ev..il.", StringComparison.Ordinal)));
        Assert.Null(Parse(Dns.Replace("192.168.10.20", "not-an-ip", StringComparison.Ordinal)));
    }

    [Fact]
    public void The_dispatch_knows_the_egress_log()
    {
        Assert.True(LogNames.IsKnown(LogNames.Egress));
        Assert.True(LogLines.TryParse(LogNames.Egress, Dns, TimeZoneInfo.Utc, Now, out var e));
        Assert.Equal(LogEventKind.EgressBlock, e!.Kind);
        var all = LogLines.Parse(new LogSet([], [], [], [], [], Egress: [Dns, Kernel]), TimeZoneInfo.Utc, Now).ToList();
        Assert.Equal(2, all.Count);
    }

    [Fact]
    public void An_egress_event_is_not_an_attacker_nor_a_map_point_but_is_counted()
    {
        var events = LogLines.Parse(LogNames.Egress, [Dns, Kernel], TimeZoneInfo.Utc, Now).ToList();
        var analyzer = new ThreatAnalyzer(new IntrusionPolicy(), new NoGeoLocator());
        Assert.Empty(analyzer.Reports(events, []));
        Assert.Empty(ThreatAnalyzer.TargetedPorts(events, 10));

        var q = new IntrusionQueries(new EventListSource(new HostInfo("h", false), 7, [], events), new NoGeoLocator(), new IntrusionPolicy());
        var period = q.Resolve(Now, 24, null, null);
        var summary = q.Summary(Now, period, 10);
        Assert.Empty(summary.TopAttackers);
        Assert.Empty(summary.MapPoints);
        Assert.Equal(0, summary.Totals.Addresses);
        Assert.Equal(2, summary.Totals.EgressBlocks);

        var blocks = q.EgressBlocks(Now, period, 20);
        Assert.Equal(2, blocks.Count);
        Assert.Contains(blocks, b => b.Target == "evil.example" && b.Device == "192.168.10.20" && b.Mode == "block");
    }
}

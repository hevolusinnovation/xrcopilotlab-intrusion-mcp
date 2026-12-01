using Xunit;
using System.Text.RegularExpressions;
using XrCopilotLab.Intrusion.Mcp.Core.Egress;

namespace XrCopilotLab.Intrusion.Mcp.Core.Tests.Egress;

public class EgressListsTests
{
    [Fact]
    public void ParseRpzDomains_AcceptsBothFormsAndMergesThem()
    {
        var lines = new[]
        {
            "; comment", "$TTL 300", "@ IN SOA localhost. root.localhost. 1 2 3 4 5",
            "evil.example CNAME .", "*.evil.example CNAME .", "Other.Test. CNAME .",
        };
        var result = EgressLists.ParseRpzDomains(lines);
        Assert.Equal(new[] { "evil.example", "other.test" }, result.OrderBy(x => x, StringComparer.Ordinal));
    }

    [Theory]
    [InlineData("bad domain CNAME .")]
    [InlineData("a..b CNAME .")]
    [InlineData("x;y.com CNAME .")]
    [InlineData("ünï.com CNAME .")]
    [InlineData("nodot CNAME .")]
    public void ParseRpzDomains_DropsStrangeLines(string line)
    {
        Assert.Empty(EgressLists.ParseRpzDomains([line]));
    }

    [Fact]
    public void ParseNetworks_ReadsSpamhausJsonFeodoTextAndSingleIps()
    {
        var lines = new[]
        {
            "{\"cidr\":\"1.2.3.0/24\",\"sblid\":\"SBL1\"}", "{\"type\":\"metadata\",\"timestamp\":1}", "garbage{",
            "# feodo", "5.6.7.8", "2001:db8::1", "999.1.1.1", "1.2.3.0/33", "{\"cidr\":\"2001:db8::/32\"}",
        };
        var result = EgressLists.ParseNetworks(lines);
        Assert.Equal(new[] { "1.2.3.0/24", "2001:db8::/32", "2001:db8::1/128", "5.6.7.8/32" },
            result.OrderBy(x => x, StringComparer.Ordinal));
    }

    [Fact]
    public void BuildRpz_AllowParentRemovesChildrenAndTestDomainStays()
    {
        var allow = EgressLists.ParseAllow(["example.com # mine", "# c"]);
        var rpz = EgressLists.BuildRpz(["example.com", "a.example.com", "notexample.com", "bad.test"], allow,
            "10.88.0.1", null, 42);
        Assert.DoesNotContain("\nexample.com ", rpz);
        Assert.DoesNotContain("a.example.com", rpz);
        Assert.Contains("notexample.com A 10.88.0.1", rpz);
        Assert.Contains("*.bad.test A 10.88.0.1", rpz);
        Assert.Contains("xrc-egress-test.invalid A 10.88.0.1", rpz);
        Assert.StartsWith("$TTL 300", rpz);
        var body = rpz.Split('\n').SkipWhile(l => !l.StartsWith("@ IN NS")).Skip(1).Where(l => l.Length > 0);
        var shape = new Regex(@"^(\*\.)?[a-z0-9_.-]+ (A|AAAA) [0-9a-f.:]+$");
        Assert.All(body, l => Assert.Matches(shape, l));
    }

    [Fact]
    public void BuildRpz_AddsAaaaWhenV6Given()
    {
        var rpz = EgressLists.BuildRpz(["bad.test"], new EgressLists.Allow([], []), "10.88.0.1", "fd00::1", 1);
        Assert.Contains("bad.test AAAA fd00::1", rpz);
    }

    [Fact]
    public void BuildIpsetRestore_FiltersAllowedNetsAndKeepsTestNet()
    {
        var allow = EgressLists.ParseAllow(["10.0.0.0/8"]);
        var text = EgressLists.BuildIpsetRestore("xrc-egress-bad4", ["10.1.0.0/16", "8.8.8.0/24", "2001:db8::/32"], allow, false);
        Assert.Contains("create xrc-egress-bad4-new hash:net family inet maxelem 262144 -exist", text);
        Assert.Contains("flush xrc-egress-bad4-new", text);
        Assert.Contains("add xrc-egress-bad4-new 8.8.8.0/24", text);
        Assert.Contains("add xrc-egress-bad4-new 192.0.2.1/32", text);
        Assert.DoesNotContain("10.1.0.0/16", text);
        Assert.DoesNotContain("2001:db8", text);
    }

    [Fact]
    public void BuildIpsetRestore_V6()
    {
        var text = EgressLists.BuildIpsetRestore("xrc-egress-bad6", ["2001:db8::/32", "1.2.3.0/24"], new EgressLists.Allow([], []), true);
        Assert.Contains("family inet6", text);
        Assert.Contains("add xrc-egress-bad6-new 2001:db8::/32", text);
        Assert.DoesNotContain("1.2.3.0", text);
        Assert.DoesNotContain("192.0.2.1", text);
    }

    [Fact]
    public void BuildRpz_NeverEmitsDomainsWithNewlinesOrSpaces()
    {
        var rpz = EgressLists.BuildRpz(["evil.com\n", "evil2.com\r", "a b.com", "a.com..", "ok.test"], new EgressLists.Allow([], []), "10.88.0.1", null, 1);
        Assert.DoesNotContain("evil", rpz);
        Assert.DoesNotContain("a.com", rpz);
        Assert.Contains("ok.test A", rpz);
        var body = rpz.Split('\n').SkipWhile(l => !l.StartsWith("@ IN NS")).Skip(1).Where(l => l.Length > 0);
        Assert.All(body, l => Assert.Matches(new Regex(@"^(\*\.)?[a-z0-9_.-]+ (A|AAAA) [0-9a-f.:]+$"), l));
        Assert.Equal("ok.test", EgressLists.NormalizeDomain("OK.test."));
    }

    [Theory]
    [InlineData("0.0.0.0/0")]
    [InlineData("11.0.0.0/7")]
    [InlineData("10.88.0.0/24")]
    [InlineData("10.0.0.0/8")]
    [InlineData("100.64.1.0/24")]
    [InlineData("127.0.0.1")]
    [InlineData("169.254.1.0/24")]
    [InlineData("172.20.0.0/16")]
    [InlineData("192.168.1.0/24")]
    [InlineData("230.0.0.0/8")]
    [InlineData("9.0.0.0/8")]
    public void FilterNets_DropsDangerousV4(string net)
    {
        var kept = EgressLists.FilterNets([net, "8.8.8.0/24"], new EgressLists.Allow([], []), false, "9.9.9.9");
        Assert.Equal(new[] { "8.8.8.0/24" }, kept);
    }

    [Fact]
    public void FilterNets_DropsNetContainingBlockAddress_KeepsNormal()
    {
        var a = new EgressLists.Allow([], []);
        Assert.Equal(new[] { "1.2.3.0/24" }, EgressLists.FilterNets(["1.2.3.0/24", "10.88.0.0/16"], a, false, "10.88.0.1"));
        Assert.Empty(EgressLists.FilterNets(["203.0.113.0/24"], a, false, "203.0.113.5"));
    }

    [Theory]
    [InlineData("::/0")]
    [InlineData("2000::/15")]
    [InlineData("fc00::/7")]
    [InlineData("fe80::/10")]
    [InlineData("ff02::/16")]
    [InlineData("fd00::/48")]
    public void FilterNets_DropsDangerousV6(string net)
    {
        var kept = EgressLists.FilterNets([net, "2001:db8::/32"], new EgressLists.Allow([], []), true, "fd00::1");
        Assert.Equal(new[] { "2001:db8::/32" }, kept);
    }

    [Fact]
    public void ParseNetworks_DropsIpv4MappedAndControlChars()
    {
        Assert.Empty(EgressLists.ParseNetworks(["::ffff:1.2.3.4", "::ffff:1.2.3.0/120"]));
    }

    [Fact]
    public void BuildIpsetRestore_DropsDangerousButKeepsTestNet()
    {
        var text = EgressLists.BuildIpsetRestore("s", ["0.0.0.0/0", "8.8.8.0/24"], new EgressLists.Allow([], []), false, "10.88.0.1");
        Assert.DoesNotContain("0.0.0.0/0", text);
        Assert.Contains("add s-new 8.8.8.0/24", text);
        Assert.Contains("add s-new 192.0.2.1/32", text);
    }
}

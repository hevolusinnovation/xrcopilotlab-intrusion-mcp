using Xunit;
using System.Text.Json;
using XrCopilotLab.Intrusion.Mcp.Server.Egress;

namespace XrCopilotLab.Intrusion.Mcp.Core.Tests.Egress;

public sealed class EgressCommandTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("egress-").FullName;
    public void Dispose() => Directory.Delete(_dir, true);

    private string Write(string name, params string[] lines)
    {
        var p = Path.Combine(_dir, name);
        File.WriteAllLines(p, lines);
        return p;
    }

    private string[] Args(string[] extra, bool withOut = true)
    {
        var domains = Write("d.rpz", "a.test CNAME .", "*.a.test CNAME .", "b.test CNAME .", "c.test CNAME .");
        var v4 = Write("v4.json", "{\"cidr\":\"1.2.3.0/24\"}", "{\"cidr\":\"4.5.6.0/24\"}", "{\"type\":\"metadata\"}");
        var v6 = Write("v6.json", "{\"cidr\":\"2001:db8::/32\"}");
        var allow = Write("allow.list", "# none");
        var list = new List<string> { "build", "--domains", domains, "--ipv4", v4, "--ipv6", v6, "--allow", allow, "--block4", "10.88.0.1" };
        if (withOut) { list.Add("--out"); list.Add(Path.Combine(_dir, "out")); }
        list.AddRange(extra);
        return [.. list];
    }

    [Fact]
    public void Build_WritesTheFourFiles()
    {
        var o = new StringWriter();
        Assert.Equal(0, EgressCommand.Run(Args(["--min-domains", "3", "--min-nets", "2"]), o));
        var outDir = Path.Combine(_dir, "out");
        foreach (var f in new[] { "threats.rpz", "bad4.ipset", "bad6.ipset", "counts.json" })
            Assert.True(File.Exists(Path.Combine(outDir, f)), f);
        var counts = JsonDocument.Parse(File.ReadAllText(Path.Combine(outDir, "counts.json"))).RootElement;
        Assert.Equal(3, counts.GetProperty("domains").GetInt32());
        Assert.Equal(2, counts.GetProperty("nets4").GetInt32());
        Assert.Equal(1, counts.GetProperty("nets6").GetInt32());
        Assert.Empty(Directory.GetFiles(outDir, "*.tmp*"));
    }

    [Fact]
    public void Build_RefusesBelowMinimum()
    {
        Assert.Equal(1, EgressCommand.Run(Args(["--min-domains", "10", "--min-nets", "0"]), new StringWriter()));
        Assert.False(File.Exists(Path.Combine(_dir, "out", "threats.rpz")));
    }

    [Fact]
    public void Build_RefusesMissingFile()
    {
        var args = Args(["--min-domains", "1", "--min-nets", "0"]).Append("--ipv4").Append(Path.Combine(_dir, "nope")).ToArray();
        Assert.Equal(1, EgressCommand.Run(args, new StringWriter()));
    }

    [Fact]
    public void Build_UsageWithoutOut() =>
        Assert.Equal(2, EgressCommand.Run(Args([], withOut: false), new StringWriter()));

    [Fact]
    public void UnknownVerbIsUsage() => Assert.Equal(2, EgressCommand.Run(["nope"], new StringWriter()));

    [Fact]
    public void Build_FailureLeavesExistingFilesAndNoTemps()
    {
        var outDir = Path.Combine(_dir, "out");
        Directory.CreateDirectory(outDir);
        File.WriteAllText(Path.Combine(outDir, "threats.rpz"), "OLD");
        Directory.CreateDirectory(Path.Combine(outDir, "counts.json"));
        Assert.Equal(1, EgressCommand.Run(Args(["--min-domains", "3", "--min-nets", "2"]), new StringWriter()));
        Assert.Equal("OLD", File.ReadAllText(Path.Combine(outDir, "threats.rpz")));
        Assert.False(File.Exists(Path.Combine(outDir, "bad4.ipset")));
        Assert.Empty(Directory.GetFiles(outDir, ".*.tmp"));
    }
}

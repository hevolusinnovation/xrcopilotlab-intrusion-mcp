using System.Security.Claims;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging.Abstractions;
using ModelContextProtocol;
using XrCopilotLab.Intrusion.Mcp.Core.Advice;
using XrCopilotLab.Intrusion.Mcp.Core.Analysis;
using XrCopilotLab.Intrusion.Mcp.Core.Sources;
using XrCopilotLab.Intrusion.Mcp.Core.Fixes;
using XrCopilotLab.Intrusion.Mcp.Core.Geo;
using XrCopilotLab.Intrusion.Mcp.Core.Guard;
using XrCopilotLab.Intrusion.Mcp.Core.Queries;
using XrCopilotLab.Intrusion.Mcp.Core.Simulation;
using XrCopilotLab.Intrusion.Mcp.Server.Advice;
using XrCopilotLab.Intrusion.Mcp.Server.Authentication;
using XrCopilotLab.Intrusion.Mcp.Server.Fixes;
using XrCopilotLab.Intrusion.Mcp.Server.Sources;
using XrCopilotLab.Intrusion.Mcp.Server.Tools;
using Xunit;

namespace XrCopilotLab.Intrusion.Mcp.Core.Tests;

public sealed class FixToolsTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "fix-tools-" + Guid.NewGuid().ToString("N"));
    private readonly FakeClock _clock = new(new DateTimeOffset(2026, 11, 30, 10, 0, 0, TimeSpan.Zero));

    public void Dispose() { try { Directory.Delete(_dir, true); } catch { /* best effort */ } }

    private (IntrusionTools Tools, AdviceStore Advice) Build(params string[] roles) => Build(0, roles);

    private (IntrusionTools Tools, AdviceStore Advice) Build(int maxItems, params string[] roles)
    {
        var options = new RemediationOptions
        {
            MaxItems = maxItems,
            ProposalsPath = Path.Combine(_dir, "proposals.json"),
            DecisionsPath = Path.Combine(_dir, "decisions.json"),
            ExecutorPath = Path.Combine(_dir, "xrc-remediate"),
        };
        var advice = new AdviceStore(new AdviceOptions { Path = Path.Combine(_dir, "advice.json") }, NullLogger<AdviceStore>.Instance);
        var fixes = new FixQueries(new ProposalStore(options, NullLogger<ProposalStore>.Instance), options, advice, _ => []);
        var claims = new List<Claim> { new(KeyClaims.AgentId, "client-7"), new(KeyClaims.Role, KeyRoles.Query) };
        claims.AddRange(roles.Select(r => new Claim(KeyClaims.Role, r)));
        var context = new DefaultHttpContext { User = new ClaimsPrincipal(new ClaimsIdentity(claims, "test")) };
        var scope = new QueryScope(new SingleSourceResolver(new SimulatedLogSource(new SimulationOptions())), new SyntheticGeo(), new IntrusionPolicy());
        return (new IntrusionTools(scope, new HttpContextAccessor { HttpContext = context }, _clock, fixes: fixes), advice);
    }

    [Fact]
    public void Propose_without_role_is_refused()
    {
        var (tools, _) = Build();
        var ex = Assert.Throws<McpException>(() => tools.ProposeFix(FixKinds.Action, "enable-auto-updates", reason: "updates are off"));
        Assert.Equal("this key can only read: ask for a key with the propose role", ex.Message);
    }

    [Fact]
    public void Propose_with_role_returns_id_and_proposed_status()
    {
        var (tools, _) = Build(KeyRoles.Propose);
        var answer = tools.ProposeFix(FixKinds.Action, "enable-auto-updates", reason: "updates are off");
        var json = System.Text.Json.JsonSerializer.Serialize(answer, System.Text.Json.JsonSerializerOptions.Web);
        Assert.Contains("\"status\":\"proposed\"", json);
        Assert.Matches("\"id\":\"fix-[0-9a-f]{12}\"", json);
        Assert.Contains("sudo xrc-remediate approve fix-", json);
        Assert.Contains("\"untrusted\":{\"fields\":[\"title\",\"reason\",\"recommendation\",\"command\",\"findingId\",\"source\",\"proposedBy\"]", json);

        var again = System.Text.Json.JsonSerializer.Serialize(tools.ProposeFix(FixKinds.Action, "enable-auto-updates", reason: "updates are off"), System.Text.Json.JsonSerializerOptions.Web);
        Assert.Contains("\"created\":false", again);
    }

    [Fact]
    public void Proposal_source_names_the_key()
    {
        var (tools, _) = Build(KeyRoles.Propose);
        tools.ProposeFix(FixKinds.Action, "enable-auto-updates", reason: "updates are off");
        var item = Assert.Single(tools.FixesList().Items);
        Assert.Equal("mcp:client-7", item.Source);
        Assert.Equal("client-7", item.ProposedBy);
    }

    [Fact]
    public void Fixes_lists_soc_advice_and_proposals()
    {
        var (tools, advice) = Build(KeyRoles.Propose);
        advice.Upsert(new AdviceRequest("soc-1", "ssh-root-login", null, "High", "Chiudere root", "Disabilitare", null, "soc", _clock.GetUtcNow(), "soc"), _clock.GetUtcNow());
        tools.ProposeFix(FixKinds.Action, "enable-auto-updates", reason: "updates are off");
        var all = tools.FixesList();
        Assert.Equal(2, all.Items.Count);
        Assert.Contains(all.Items, i => i.Kind == FixKinds.Advice);
        Assert.Contains(all.Items, i => i.Kind == FixKinds.Action);
        Assert.Single(tools.FixesList(hours: 1).Items, i => i.Kind == FixKinds.Action);
    }

    [Fact]
    public void Hours_filter_drops_older_items()
    {
        var (tools, advice) = Build(KeyRoles.Propose);
        var now = _clock.GetUtcNow();
        _clock.Now = now.AddHours(-3);
        advice.Upsert(new AdviceRequest("soc-old", "ssh-root-login", null, "High", "Old", "x", null, "soc", _clock.Now, "soc"), _clock.Now);
        tools.ProposeFix(FixKinds.Action, "install-fail2ban", reason: "old one");
        _clock.Now = now;
        tools.ProposeFix(FixKinds.Action, "enable-auto-updates", reason: "new one");
        Assert.Equal(3, tools.FixesList().Items.Count);
        var recent = Assert.Single(tools.FixesList(hours: 1).Items);
        Assert.Equal("enable-auto-updates", recent.ActionId);
    }

    [Fact]
    public void Catalog_lists_eight_actions()
    {
        var (tools, _) = Build();
        var json = System.Text.Json.JsonSerializer.Serialize(tools.FixCatalogList(), System.Text.Json.JsonSerializerOptions.Web);
        using var doc = System.Text.Json.JsonDocument.Parse(json);
        Assert.Equal(8, doc.RootElement.GetProperty("actions").GetArrayLength());
        Assert.False(doc.RootElement.GetProperty("executorInstalled").GetBoolean());
    }

    [Theory]
    [InlineData(int.MaxValue)]
    [InlineData(1_000_000)]
    public void Huge_hours_are_clamped_not_an_error(int hours)
    {
        var (tools, _) = Build(KeyRoles.Propose);
        tools.ProposeFix(FixKinds.Action, "enable-auto-updates", reason: "updates are off");

        Assert.Single(tools.FixesList(hours: hours).Items);
    }

    [Fact]
    public void Expired_proposals_make_room_open_ones_do_not()
    {
        var (tools, _) = Build(1, KeyRoles.Propose);
        tools.ProposeFix(FixKinds.Advice, title: "uno", recommendation: "fai a mano");

        // Still open: the cap is reached, the new proposal is refused with a clear error.
        var ex = Assert.Throws<McpException>(() => tools.ProposeFix(FixKinds.Advice, title: "due", recommendation: "fai a mano"));
        Assert.Contains("too many open proposals", ex.Message);

        // Past its 7 days with no decision it is expired, so it can go.
        _clock.Now = _clock.Now.AddDays(7.5);
        tools.ProposeFix(FixKinds.Advice, title: "tre", recommendation: "fai a mano");
        Assert.Equal("tre", Assert.Single(tools.FixesList().Items).Title);
    }

    private sealed class FakeClock(DateTimeOffset now) : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = now;
        public override DateTimeOffset GetUtcNow() => Now;
    }
}

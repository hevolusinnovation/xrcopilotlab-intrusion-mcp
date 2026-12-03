using Xunit;
using XrCopilotLab.Intrusion.Mcp.Server.Authentication;

namespace XrCopilotLab.Intrusion.Mcp.Core.Tests;

public class KeyRoleTests
{
    [Fact]
    public void Roles_missing_means_query_only() =>
        Assert.Equal(["query"], new ApiKeyEntry().EffectiveRoles());

    [Fact]
    public void Propose_implies_query() =>
        Assert.Equal(["query", "propose"], new ApiKeyEntry { Roles = ["propose"] }.EffectiveRoles());

    [Fact]
    public void Unknown_role_is_refused_at_start()
    {
        var options = new ApiKeyOptions { Keys = [new ApiKeyEntry { Id = "k", Hash = "h", Roles = ["approve"] }] };
        var ex = Assert.Throws<InvalidOperationException>(options.Validate);
        Assert.Contains("approve", ex.Message);
    }

    [Fact]
    public void Effective_roles_keep_only_known_read_key_roles()
    {
        // A configuration reload skips Validate: an unknown role must still grant nothing.
        var roles = new ApiKeyEntry { Roles = ["approve", " Propose ", "admin", "propose"] }.EffectiveRoles();
        Assert.Equal(["query", "propose"], roles);
        Assert.All(roles, r => Assert.Contains(r, KeyRoles.ReadKeyRoles));
    }

    [Fact]
    public void The_main_key_always_reads_and_acts_and_the_other_keys_only_what_they_list()
    {
        Assert.Equal(["query", "act"], new ApiKeyOptions { Hash = "h" }.ActiveKeys().Single().EffectiveRoles());
        Assert.Equal(["query", "act", "propose"], new ApiKeyOptions { Hash = "h", Roles = ["propose"] }.ActiveKeys().Single().EffectiveRoles());
        // The page's key and Claude Desktop's: no act unless listed.
        Assert.Equal(["query"], new ApiKeyEntry { Id = "dashboard" }.EffectiveRoles());
        Assert.Throws<InvalidOperationException>(new ApiKeyOptions { Hash = "h", Roles = ["approve"] }.Validate);
    }
}

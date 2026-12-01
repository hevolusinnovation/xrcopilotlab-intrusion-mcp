using Microsoft.Extensions.Logging.Abstractions;
using XrCopilotLab.Intrusion.Mcp.Core.Fixes;
using XrCopilotLab.Intrusion.Mcp.Server.Fixes;
using Xunit;

namespace XrCopilotLab.Intrusion.Mcp.Core.Tests;

public sealed class ProposalStoreTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "proposal-store-" + Guid.NewGuid().ToString("N"));
    private readonly ISet<string> _none = new HashSet<string>();

    private ProposalStore Open() =>
        new(new RemediationOptions { ProposalsPath = Path.Combine(_dir, "proposals.json") }, NullLogger<ProposalStore>.Instance);

    private static ProposalRequest Req() =>
        new(FixKinds.Action, "enable-auto-updates", null, "High", null, "updates are off", null, null);

    public void Dispose() { try { Directory.Delete(_dir, true); } catch { /* best effort */ } }

    [Fact]
    public void Saved_proposal_is_loaded_by_a_new_instance()
    {
        var now = new DateTimeOffset(2026, 11, 30, 10, 0, 0, 123, TimeSpan.Zero);
        var first = Open();
        var (item, created) = first.Propose(Req(), "mcp", "client-1", now, _none);
        Assert.True(created);

        var text = File.ReadAllText(first.Path!);
        Assert.Contains("\"proposedAt\"", text);
        Assert.Contains("\"actionId\"", text);

        var loaded = Open().Find(item.Id);
        Assert.NotNull(loaded);
        Assert.Equal(item, loaded);
        Assert.Equal(now, loaded!.ProposedAt);
    }

    [Fact]
    public void Duplicate_open_action_does_not_rewrite_the_file()
    {
        var store = Open();
        var now = new DateTimeOffset(2026, 11, 30, 10, 0, 0, TimeSpan.Zero);
        store.Propose(Req(), "mcp", "client-1", now, _none);
        File.SetLastWriteTimeUtc(store.Path!, new DateTime(2020, 1, 1, 0, 0, 0, DateTimeKind.Utc));

        var (_, created) = store.Propose(Req(), "mcp", "client-1", now.AddHours(1), _none);

        Assert.False(created);
        Assert.Equal(new DateTime(2020, 1, 1, 0, 0, 0, DateTimeKind.Utc), File.GetLastWriteTimeUtc(store.Path!));
    }

    [Fact]
    public void Corrupt_file_is_moved_aside_never_overwritten()
    {
        Directory.CreateDirectory(_dir);
        var path = Path.Combine(_dir, "proposals.json");
        File.WriteAllText(path, "{ not json");

        var store = Open();
        var (_, created) = store.Propose(Req(), "mcp", "client-1", new DateTimeOffset(2026, 11, 30, 10, 0, 0, TimeSpan.Zero), _none);

        Assert.True(created);
        var bad = Assert.Single(Directory.GetFiles(_dir, "proposals.json.bad-*"));
        Assert.Equal("{ not json", File.ReadAllText(bad));
        Assert.Single(Open().List(new DateTimeOffset(2026, 11, 30, 11, 0, 0, TimeSpan.Zero), null));
    }

    [Fact]
    public void Store_that_cannot_save_refuses_new_proposals()
    {
        if (OperatingSystem.IsWindows()) return;
        Directory.CreateDirectory(_dir);
        var path = Path.Combine(_dir, "proposals.json");
        File.WriteAllText(path, "[]");
        File.SetUnixFileMode(path, UnixFileMode.None); // unreadable: the store keeps it and goes read-only
        try
        {
            var store = Open();
            var ex = Assert.Throws<ProposalStoreUnavailableException>(() =>
                store.Propose(Req(), "mcp", "client-1", new DateTimeOffset(2026, 11, 30, 10, 0, 0, TimeSpan.Zero), _none));
            Assert.Contains("sola lettura", ex.Message);
            Assert.Empty(store.List(new DateTimeOffset(2026, 11, 30, 11, 0, 0, TimeSpan.Zero), null));
        }
        finally
        {
            File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }
    }
}

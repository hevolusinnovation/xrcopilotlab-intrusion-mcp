using Xunit;

namespace XrCopilotLab.Intrusion.Mcp.Core.Tests.Remediation;

/// <summary>
/// A reinstall or an upgrade must not undo an approved fix. On a real server install.sh --with modsecurity rewrote
/// main.conf with SecRuleEngine DetectionOnly after waf-enable-blocking had been approved, applied and verified.
/// </summary>
public sealed class InstallKeepsFixesTests
{
    private static readonly string Guardians = File.ReadAllText(RepoFile("deploy", "linux", "guardians.sh"));

    [Fact]
    public void Modsecurity_reinstall_keeps_blocking_when_it_is_on()
    {
        var body = Function("guardian_modsecurity");
        var check = body.IndexOf("SecRuleEngine[[:space:]]+On", StringComparison.Ordinal);
        var write = body.IndexOf("cat > \"$MODSEC_DIR/main.conf.new\"", StringComparison.Ordinal);
        var swap = body.IndexOf("s/^SecRuleEngine DetectionOnly$/SecRuleEngine On/", StringComparison.Ordinal);
        var move = body.IndexOf("mv -f \"$MODSEC_DIR/main.conf.new\" \"$MODSEC_DIR/main.conf\"", StringComparison.Ordinal);

        Assert.True(check >= 0, "the current engine is read before main.conf is rewritten");
        Assert.True(check < write && write < swap && swap < move, "read, write the new file, keep On, then replace");
        Assert.DoesNotContain("cat > \"$MODSEC_DIR/main.conf\"", body);
    }

    private static string Function(string name)
    {
        var start = Guardians.IndexOf(name + "() {", StringComparison.Ordinal);
        Assert.True(start >= 0, name + " not found");
        var end = Guardians.IndexOf("\n}\n", start, StringComparison.Ordinal);
        return Guardians[start..end];
    }

    private static string RepoFile(params string[] parts)
    {
        for (var dir = AppContext.BaseDirectory; dir is not null; dir = Path.GetDirectoryName(dir))
        {
            var candidate = Path.Combine([dir, .. parts]);
            if (File.Exists(candidate)) return candidate;
        }
        throw new FileNotFoundException($"{Path.Combine(parts)} not found in any parent of {AppContext.BaseDirectory}");
    }
}

namespace XrCopilotLab.Intrusion.Mcp.Core.Audit;

/// <summary>
/// The files the toolkit's installer wrote that the audit reads as "something that starts by itself" (its systemd units,
/// their links, its drop-ins, its sudoers rule), with the SHA-256 it wrote them with: <c>managed.tsv</c>, one line per
/// file, <c>path&lt;TAB&gt;sha256&lt;TAB&gt;UTC time</c>, written by root only. Recognised by path <b>and</b> hash, never by
/// name: an intruder can call a unit <c>xrcopilotlab-anything</c>, not give it the content the toolkit wrote, and a
/// toolkit file someone edited afterwards is reported like any other. The hash is the audit's own
/// (<see cref="AuditPersistence.Hash"/>): of the content, or of <c>-&gt; target</c> for a link.
/// </summary>
public sealed class ManagedFiles
{
    public static readonly ManagedFiles None = new(new Dictionary<string, string>(StringComparer.Ordinal));

    private readonly IReadOnlyDictionary<string, string> _hashes;

    private ManagedFiles(IReadOnlyDictionary<string, string> hashes) => _hashes = hashes;

    public int Count => _hashes.Count;

    public static ManagedFiles Parse(string? text)
    {
        var hashes = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var raw in (text ?? "").Split('\n'))
        {
            var f = raw.TrimEnd('\r').Split('\t');
            if (f.Length < 2 || !f[0].StartsWith('/') || f[1].Length == 0) continue;
            hashes[f[0]] = f[1].Trim();
        }
        return hashes.Count == 0 ? None : new ManagedFiles(hashes);
    }

    /// <summary>The toolkit wrote this file, and it is still as the toolkit wrote it.</summary>
    public bool Matches(AuditPersistence p) =>
        _hashes.TryGetValue(p.Path, out var hash) && string.Equals(hash, p.Hash, StringComparison.OrdinalIgnoreCase);
}

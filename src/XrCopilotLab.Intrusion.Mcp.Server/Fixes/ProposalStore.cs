using System.Security.Cryptography;
using System.Text.Json;
using XrCopilotLab.Intrusion.Mcp.Core.Fixes;

namespace XrCopilotLab.Intrusion.Mcp.Server.Fixes;

/// <summary>The <c>Remediation</c> section: where proposals, decisions and the root executor live.</summary>
public sealed class RemediationOptions
{
    public const string SectionName = "Remediation";
    public string? ProposalsPath { get; set; }
    public string DecisionsPath { get; set; } = "/var/lib/xrcopilotlab-remediation/decisions.json";
    public string ExecutorPath { get; set; } = "/usr/local/sbin/xrc-remediate";
    public int MaxItems { get; set; } = ProposalLimits.DefaultMaxItems;
}

/// <summary>
/// Keeps proposed fixes in a <see cref="ProposalLedger"/> and persists them to proposals.json (the root executor
/// reads that file, Web JSON format). Falls back to memory, warning once, when the file cannot be prepared.
/// It never reads decisions: the caller passes the closed ids.
/// </summary>
public sealed class ProposalStore
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);
    private readonly ProposalLedger _ledger;
    private readonly ILogger<ProposalStore> _log;
    private readonly object _io = new();

    public ProposalStore(RemediationOptions options, ILogger<ProposalStore> log)
    {
        _log = log;
        _ledger = new ProposalLedger(options.MaxItems);
        Path = ResolvePath(options.ProposalsPath);
        Load();
    }

    /// <summary>The resolved proposals file, or null when running in memory.</summary>
    public string? Path { get; }

    public (Proposal Item, bool Created) Propose(ProposalRequest request, string source, string proposedBy,
        DateTimeOffset now, ISet<string> closedIds)
    {
        var result = _ledger.Propose(request, source, proposedBy, now, closedIds, NewId);
        if (result.Created) Save();
        return result;
    }

    public IReadOnlyList<Proposal> List(DateTimeOffset now, int? hours) => _ledger.List(now, hours);

    public Proposal? Find(string id) => _ledger.Find(id);

    internal static string NewId() => "fix-" + Convert.ToHexString(RandomNumberGenerator.GetBytes(6)).ToLowerInvariant();

    private void Load()
    {
        if (Path is null || !File.Exists(Path)) return;
        try
        {
            var items = JsonSerializer.Deserialize<List<Proposal>>(File.ReadAllText(Path), Json);
            if (items is not null) _ledger.LoadFrom(items);
        }
        catch (Exception ex)
        {
            _log.LogWarning("Cannot read the proposals file {Path}: {Error}", Path, ex.Message);
        }
    }

    private void Save()
    {
        if (Path is null) return;
        try
        {
            lock (_io)
            {
                var tmp = Path + ".tmp";
                File.WriteAllText(tmp, JsonSerializer.Serialize(_ledger.Snapshot(), Json));
                File.Move(tmp, Path, overwrite: true);
            }
        }
        catch (Exception ex)
        {
            _log.LogWarning("Cannot save the proposals file {Path}: {Error}", Path, ex.Message);
        }
    }

    private string? ResolvePath(string? configured)
    {
        try
        {
            if (!string.IsNullOrWhiteSpace(configured))
            {
                var full = System.IO.Path.GetFullPath(configured);
                Directory.CreateDirectory(System.IO.Path.GetDirectoryName(full)!);
                return full;
            }

            var state = Environment.GetEnvironmentVariable("STATE_DIRECTORY");
            var dir = !string.IsNullOrWhiteSpace(state)
                ? state.Split(System.IO.Path.PathSeparator)[0]
                : System.IO.Path.Combine(System.IO.Path.GetTempPath(), "xrcopilotlab-intrusion-mcp");
            Directory.CreateDirectory(dir);
            return System.IO.Path.Combine(dir, "proposals.json");
        }
        catch (Exception ex)
        {
            _log.LogWarning("Proposed fixes will not persist (cannot prepare a state directory): {Error}", ex.Message);
            return null;
        }
    }
}

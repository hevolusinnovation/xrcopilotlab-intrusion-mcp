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
    private bool _readOnly;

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
        // A store that cannot save would lose the proposal and the executor would never see it: refuse it instead.
        if (_readOnly)
            throw new ProposalStoreUnavailableException(
                "il registro delle proposte è in sola lettura (il file non si legge o è danneggiato e non si può spostare): " +
                "nessuna proposta nuova finché qualcuno non lo controlla sul server");
        var result = _ledger.Propose(request, source, proposedBy, now, closedIds, NewId);
        if (result.Created && !Save())
            throw new ProposalStoreUnavailableException("la proposta non si è potuta salvare sul server: riprova più tardi");
        return result;
    }

    public IReadOnlyList<Proposal> List(DateTimeOffset now, int? hours) => _ledger.List(now, hours);

    public Proposal? Find(string id) => _ledger.Find(id);

    internal static string NewId() => "fix-" + Convert.ToHexString(RandomNumberGenerator.GetBytes(6)).ToLowerInvariant();

    /// <summary>
    /// Reads the saved proposals. A file that cannot be parsed is moved aside as <c>.bad-&lt;timestamp&gt;</c> before
    /// anything is saved, so it is never silently overwritten; if it cannot be moved, nothing is saved at all.
    /// </summary>
    private void Load()
    {
        if (Path is null || !File.Exists(Path)) return;
        string text;
        try
        {
            text = File.ReadAllText(Path);
        }
        catch (Exception ex)
        {
            _log.LogWarning("Cannot read the proposals file {Path}: {Error}; it will not be overwritten", Path, ex.Message);
            _readOnly = true;
            return;
        }

        try
        {
            var items = JsonSerializer.Deserialize<List<Proposal>>(text, Json);
            if (items is not null) _ledger.LoadFrom(items);
        }
        catch (Exception ex)
        {
            var aside = $"{Path}.bad-{DateTime.UtcNow:yyyyMMddHHmmss}";
            try
            {
                File.Move(Path, aside);
                _log.LogWarning("The proposals file {Path} is damaged ({Error}): moved to {Aside}, starting empty", Path, ex.Message, aside);
            }
            catch (Exception moveError)
            {
                _log.LogWarning("The proposals file {Path} is damaged ({Error}) and cannot be moved aside ({MoveError}): it will not be overwritten",
                    Path, ex.Message, moveError.Message);
                _readOnly = true;
            }
        }
    }

    // True when saved, or when the store runs in memory on purpose (no state directory).
    private bool Save()
    {
        if (Path is null) return true;
        if (_readOnly) return false;
        try
        {
            lock (_io)
            {
                var tmp = Path + ".tmp";
                // Flushed to disk before the rename: a crash leaves the old file or the new one, never an empty one.
                using (var stream = new FileStream(tmp, FileMode.Create, FileAccess.Write, FileShare.None))
                {
                    JsonSerializer.Serialize(stream, _ledger.Snapshot(), Json);
                    stream.Flush(flushToDisk: true);
                }
                File.Move(tmp, Path, overwrite: true);
            }
            return true;
        }
        catch (Exception ex)
        {
            _log.LogWarning("Cannot save the proposals file {Path}: {Error}", Path, ex.Message);
            return false;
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

using XrCopilotLab.Intrusion.Mcp.Core.Remediation;

namespace XrCopilotLab.Intrusion.Mcp.Core.Tests.Remediation;

/// <summary>An in-memory host: a file map, a set of directories and scripted command results.</summary>
public sealed class FakeHostSystem : IHostSystem
{
    public Dictionary<string, string> Files { get; } = new(StringComparer.Ordinal);
    public HashSet<string> Directories { get; } = new(StringComparer.Ordinal);
    /// <summary>Result per "program arg1 arg2"; unknown commands succeed with no output.</summary>
    public Dictionary<string, CommandResult> Commands { get; } = new(StringComparer.Ordinal);
    public List<string> Ran { get; } = [];
    /// <summary>Every write and every command, in order ("write path", "run program args").</summary>
    public List<string> Events { get; } = [];

    public string? ReadFile(string path) => Files.GetValueOrDefault(path);
    public void WriteFile(string path, string content)
    {
        Events.Add("write " + path);
        Files[path] = content;
    }
    public bool DeleteFile(string path) => Files.Remove(path);
    public bool Exists(string path) => Files.ContainsKey(path) || Directories.Contains(path);
    public void CreateDirectory(string path) => Directories.Add(path);
    public IReadOnlyList<string> ListFiles(string directory) =>
        Files.Keys.Where(f => f.StartsWith(directory.TrimEnd('/') + "/", StringComparison.Ordinal) && !f[(directory.TrimEnd('/').Length + 1)..].Contains('/'))
            .Order(StringComparer.Ordinal).ToList();

    public CommandResult Run(string program, params string[] args)
    {
        var line = string.Join(' ', [program, .. args]);
        Ran.Add(line);
        Events.Add("run " + line);
        return Commands.GetValueOrDefault(line) ?? new CommandResult(0, "");
    }
}

/// <summary>
/// A test action: Apply backs up and changes one file, Rollback puts it back. It records every step it ran and
/// fails (or throws) at the step it is told to.
/// </summary>
public sealed class FakeAction(string id) : IRemediationAction
{
    public const string Target = "/etc/fake/fix.conf";

    public string Id { get; } = id;
    public List<string> Calls { get; } = [];
    public string? FailAt { get; set; }
    public string? ThrowAt { get; set; }
    public string? LastBackupDir { get; private set; }

    public StepResult Precheck(IHostSystem h) => Step("precheck", () => { });

    public StepResult Apply(IHostSystem h, string backupDir)
    {
        LastBackupDir = backupDir;
        // A failing Apply still leaves a half-written change behind, as a real one could.
        h.WriteFile(backupDir + "/fix.conf", h.ReadFile(Target) ?? "");
        h.WriteFile(Target, "applied");
        return Step("apply", () => { });
    }

    public StepResult Verify(IHostSystem h) => Step("verify", () => { });

    public StepResult Rollback(IHostSystem h, string backupDir)
    {
        var r = Step("rollback", () => { });
        if (r.Ok && h.ReadFile(backupDir + "/fix.conf") is { } saved) h.WriteFile(Target, saved);
        return r;
    }

    private StepResult Step(string name, Action body)
    {
        Calls.Add(name);
        if (ThrowAt == name) throw new InvalidOperationException(name + " esploso");
        body();
        return FailAt == name ? new StepResult(false, name + " fallito") : new StepResult(true, name + " ok");
    }
}

public sealed class ManualClock(DateTimeOffset now) : TimeProvider
{
    public DateTimeOffset Now { get; set; } = now;
    public override DateTimeOffset GetUtcNow() => Now;
}

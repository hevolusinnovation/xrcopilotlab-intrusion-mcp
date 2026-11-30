namespace XrCopilotLab.Intrusion.Mcp.Core.Remediation;

public sealed record CommandResult(int ExitCode, string Output);

/// <summary>
/// Everything a remediation action may do to the host. Actions never touch the file system or start processes
/// directly, so tests run them against an in-memory host. <see cref="Run"/> takes a fixed program and fixed
/// arguments: no shell, never text received from a proposal.
/// </summary>
public interface IHostSystem
{
    /// <summary>The file content, or null when it does not exist.</summary>
    string? ReadFile(string path);
    void WriteFile(string path, string content);
    /// <summary>True when a file was there and has been removed.</summary>
    bool DeleteFile(string path);
    bool Exists(string path);
    void CreateDirectory(string path);
    CommandResult Run(string program, params string[] args);
}

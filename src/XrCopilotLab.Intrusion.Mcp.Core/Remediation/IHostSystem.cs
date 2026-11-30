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

    /// <summary>
    /// Replaces the whole file. Implementations must be atomic: write a temporary file in the same directory, fsync it,
    /// rename it over <paramref name="path"/> (keeping the old file's owner and mode), so a crash or a full disk leaves
    /// either the old content or the new one, never half of it. Actions still guard against a write that throws.
    /// </summary>
    void WriteFile(string path, string content);
    /// <summary>True when a file was there and has been removed.</summary>
    bool DeleteFile(string path);
    bool Exists(string path);
    /// <summary>The full paths of the regular files directly inside <paramref name="directory"/>; empty when it does not exist.</summary>
    IReadOnlyList<string> ListFiles(string directory);
    void CreateDirectory(string path);
    CommandResult Run(string program, params string[] args);
}

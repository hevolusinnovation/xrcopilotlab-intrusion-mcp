using XrCopilotLab.Intrusion.Mcp.Core.Analysis;
using XrCopilotLab.Intrusion.Mcp.Core.Audit;

namespace XrCopilotLab.Intrusion.Mcp.Core.Sources;

/// <summary>
/// What the toolkit's installer recorded about its own work on the host, as root: when it ran
/// (<see cref="MaintenanceWindows"/>) and which files it wrote (<see cref="ManagedFiles"/>). Missing or unreadable
/// records are empty: the analysis is then the same as without them.
/// </summary>
public interface IToolkitRecords
{
    MaintenanceWindows Maintenance();

    ManagedFiles Managed();
}

/// <summary>No records: a simulated host, a collector, a test.</summary>
public sealed class NoToolkitRecords : IToolkitRecords
{
    public static readonly NoToolkitRecords Instance = new();

    public MaintenanceWindows Maintenance() => MaintenanceWindows.None;

    public ManagedFiles Managed() => ManagedFiles.None;
}

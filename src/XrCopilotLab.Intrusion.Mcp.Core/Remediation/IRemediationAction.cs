namespace XrCopilotLab.Intrusion.Mcp.Core.Remediation;

public sealed record StepResult(bool Ok, string Detail);

/// <summary>
/// The code behind one <see cref="Fixes.FixCatalog"/> entry with the same <see cref="Id"/>. Every step is C# or a
/// fixed program with fixed arguments through <see cref="IHostSystem"/>.
/// </summary>
public interface IRemediationAction
{
    string Id { get; }

    /// <summary>Checks the host can take the change; must not change anything.</summary>
    StepResult Precheck(IHostSystem h);

    /// <summary>Saves what it is about to change under <paramref name="backupDir"/>, then changes it.</summary>
    StepResult Apply(IHostSystem h, string backupDir);

    /// <summary>Reads back the real configuration and checks the service is healthy.</summary>
    StepResult Verify(IHostSystem h);

    /// <summary>Puts back what <see cref="Apply"/> saved; must work after a partial Apply too.</summary>
    StepResult Rollback(IHostSystem h, string backupDir);
}

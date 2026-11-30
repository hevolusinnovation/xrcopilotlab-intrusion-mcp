using static XrCopilotLab.Intrusion.Mcp.Core.Remediation.Actions.ActionSteps;

namespace XrCopilotLab.Intrusion.Mcp.Core.Remediation.Actions;

/// <summary>
/// Switches on the nightly security updates of an installed <c>unattended-upgrades</c> by writing
/// <c>/etc/apt/apt.conf.d/20auto-upgrades</c>, the file <c>dpkg-reconfigure unattended-upgrades</c> writes. Installing
/// the package needs the network the executor does not have: without it the action refuses and the manual commands apply.
/// </summary>
public sealed class AutoUpdatesAction : IRemediationAction
{
    public const string ConfFile = "/etc/apt/apt.conf.d/20auto-upgrades";
    private const string Program = "/usr/bin/unattended-upgrade";
    private const string Enabled = "APT::Periodic::Unattended-Upgrade \"1\";";

    public string Id => "enable-auto-updates";

    public StepResult Precheck(IHostSystem h) =>
        h.Exists(Program) ? Ok("unattended-upgrades è installato") : Fail("pacchetto non installato: comandi manuali");

    public StepResult Apply(IHostSystem h, string backupDir)
    {
        var saved = Save(h, backupDir, ConfFile);
        if (!saved.Ok) return saved;
        h.WriteFile(ConfFile, "APT::Periodic::Update-Package-Lists \"1\";\n" + Enabled + "\n");
        return Ok(ConfFile + " scritto");
    }

    public StepResult Verify(IHostSystem h)
    {
        var dump = h.Run("apt-config", "dump");
        if (dump.ExitCode != 0) return Fail("apt-config dump non riesce: " + Short(dump.Output));
        return dump.Output.Split('\n').Any(l => l.Trim() == Enabled)
            ? Ok("apt-config: " + Enabled)
            : Fail("apt-config non riporta " + Enabled + ": un altro file in /etc/apt/apt.conf.d lo spegne");
    }

    public StepResult Rollback(IHostSystem h, string backupDir) => RestoreAndReload(h, backupDir, ConfFile);
}

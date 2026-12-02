namespace XrCopilotLab.Intrusion.Mcp.Core.Remediation.Actions;

/// <summary>
/// The code for every <see cref="Fixes.FixCatalog"/> entry the executor may apply, by id. Manual-only entries
/// (install-fail2ban) have no code on purpose.
/// </summary>
public static class RemediationActions
{
    public static IReadOnlyDictionary<string, IRemediationAction> All { get; } =
        new IRemediationAction[]
        {
            new AutoUpdatesAction(),
            SshSettingAction.DisableRootLogin,
            SshSettingAction.DisablePasswordAuth,
            new NginxModernTlsAction(),
            new WafBlockingAction(),
            EgressBlockingAction.Dns,
            EgressBlockingAction.Ip,
            new CrowdsecBouncerAction(),
        }.ToDictionary(a => a.Id, StringComparer.Ordinal).AsReadOnly();
}

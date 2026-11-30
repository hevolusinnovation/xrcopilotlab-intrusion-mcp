using static XrCopilotLab.Intrusion.Mcp.Core.Remediation.Actions.ActionSteps;

namespace XrCopilotLab.Intrusion.Mcp.Core.Remediation.Actions;

/// <summary>
/// Turns the toolkit's ModSecurity from detection only to blocking: <c>SecRuleEngine On</c> in the main file that
/// <c>install.sh --with modsecurity</c> writes. Only that line changes; the sites' files, and the <c>modsecurity off;</c>
/// that keeps the toolkit's own API out of the WAF, are not touched.
/// </summary>
public sealed class WafBlockingAction : IRemediationAction
{
    public const string MainConf = "/etc/modsecurity/xrcopilotlab/main.conf";

    public string Id => "waf-enable-blocking";

    public StepResult Precheck(IHostSystem h)
    {
        if (h.ReadFile(MainConf) is not { } conf) return Fail($"{MainConf} non trovato: ModSecurity non è stato installato dal toolkit");
        var engines = Engines(conf);
        return engines is ["DetectionOnly"]
            ? Ok("ModSecurity è in sola osservazione (SecRuleEngine DetectionOnly)")
            : Fail($"{MainConf} non ha una sola riga «SecRuleEngine DetectionOnly» (trovato: {(engines.Count == 0 ? "nessuna" : string.Join(", ", engines))}): va controllato a mano");
    }

    public StepResult Apply(IHostSystem h, string backupDir)
    {
        if (h.ReadFile(MainConf) is not { } conf) return Fail($"{MainConf} non trovato");
        if (Engines(conf) is not ["DetectionOnly"]) return Fail($"{MainConf} non è più in DetectionOnly");

        var lines = conf.Split('\n');
        for (var i = 0; i < lines.Length; i++)
            if (EngineValue(lines[i]) is not null)
                lines[i] = lines[i][..(lines[i].Length - lines[i].TrimStart().Length)] + "SecRuleEngine On" + (lines[i].EndsWith('\r') ? "\r" : "");
        var written = SaveAndWrite(h, backupDir, MainConf, string.Join('\n', lines));
        if (!written.Ok) return written;

        var test = h.Run("nginx", "-t");
        if (test.ExitCode != 0)
        {
            var restore = Restore(h, backupDir, MainConf, out _, out _);
            return Fail($"nginx -t rifiuta la configurazione ({Short(test.Output)}); {restore.Detail}");
        }
        var reload = Systemctl(h, "reload", "nginx");
        return reload.ExitCode == 0 ? Ok("SecRuleEngine On, nginx ricaricato") : Fail("nginx non si ricarica: " + Short(reload.Output));
    }

    public StepResult Verify(IHostSystem h)
    {
        var engines = h.ReadFile(MainConf) is { } conf ? Engines(conf) : [];
        if (engines is not ["On"]) return Fail($"{MainConf} non riporta SecRuleEngine On");
        var test = h.Run("nginx", "-t");
        if (test.ExitCode != 0) return Fail("nginx -t non riesce: " + Short(test.Output));
        if (!Active(h, "nginx")) return Fail("nginx non risulta attivo");
        return Ok("SecRuleEngine On, nginx -t ok, nginx attivo");
    }

    public StepResult Rollback(IHostSystem h, string backupDir) => RestoreAndReload(h, backupDir, MainConf, ["nginx", "-t"], "nginx");

    // The values of the active SecRuleEngine lines, in order (ModSecurity reads directive names without case).
    private static List<string> Engines(string conf) => conf.Split('\n').Select(EngineValue).OfType<string>().ToList();

    private static string? EngineValue(string line)
    {
        var t = line.Trim().Split((char[])[' ', '\t'], StringSplitOptions.RemoveEmptyEntries);
        return t.Length >= 1 && t[0].Equals("SecRuleEngine", StringComparison.OrdinalIgnoreCase) ? (t.Length == 2 ? t[1] : string.Join(' ', t[1..])) : null;
    }
}

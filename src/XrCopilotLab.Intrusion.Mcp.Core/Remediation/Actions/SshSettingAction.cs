using XrCopilotLab.Intrusion.Mcp.Core.Audit;
using static XrCopilotLab.Intrusion.Mcp.Core.Remediation.Actions.ActionSteps;

namespace XrCopilotLab.Intrusion.Mcp.Core.Remediation.Actions;

/// <summary>
/// Sets one sshd option to <c>no</c> with a drop-in of its own, <c>/etc/ssh/sshd_config.d/05-xrc-&lt;id&gt;.conf</c>:
/// sshd keeps the first value it reads, so <c>05-</c> comes before cloud-init's <c>50-</c>. The main sshd_config is
/// never edited. The new file is checked with <c>sshd -t</c> before sshd is reloaded, and read back with <c>sshd -T</c>.
/// </summary>
public sealed class SshSettingAction : IRemediationAction
{
    public const string DropInDir = "/etc/ssh/sshd_config.d";
    private const string SshdConfig = "/etc/ssh/sshd_config";
    private const string IncludeGlob = DropInDir + "/*.conf";
    private static readonly string[] Units = ["ssh", "sshd"];

    private readonly string _option;
    private readonly bool _needsAdminKey;

    private SshSettingAction(string id, string option, bool needsAdminKey)
    {
        Id = id;
        _option = option;
        _needsAdminKey = needsAdminKey;
    }

    public static SshSettingAction DisableRootLogin { get; } = new("ssh-disable-root-login", "PermitRootLogin", false);
    public static SshSettingAction DisablePasswordAuth { get; } = new("ssh-disable-password-auth", "PasswordAuthentication", true);

    public string Id { get; }

    public string DropIn => $"{DropInDir}/05-xrc-{Id}.conf";

    public StepResult Precheck(IHostSystem h)
    {
        var config = h.ReadFile(SshdConfig);
        if (config is null) return Fail($"{SshdConfig} non trovato");
        var included = ActiveLines(config).Select(l => l.Split((char[])[' ', '\t'], StringSplitOptions.RemoveEmptyEntries))
            .Any(t => t[0].Equals("Include", StringComparison.OrdinalIgnoreCase) && t.Skip(1).Contains(IncludeGlob, StringComparer.Ordinal));
        if (!included)
            return Fail($"{SshdConfig} non contiene «Include {IncludeGlob}»: il file aggiuntivo non verrebbe letto, va fatto a mano");

        if (_needsAdminKey && AdminWithKey(h) is null)
            return Fail("nessuna chiave SSH trovata per root o per un utente del gruppo sudo: senza password resteresti fuori. Aggiungi prima una chiave e prova ad entrare con quella");
        return Ok("sshd legge i file di " + DropInDir);
    }

    public StepResult Apply(IHostSystem h, string backupDir)
    {
        var saved = Save(h, backupDir, DropIn);
        if (!saved.Ok) return saved;

        h.WriteFile(DropIn, $"# Written by xrc-remediate ({Id}). Delete this file and reload ssh to undo.\n{_option} no\n");
        var test = h.Run("sshd", "-t");
        if (test.ExitCode != 0)
        {
            var restore = Restore(h, backupDir, DropIn, out _);
            return Fail($"sshd -t rifiuta la configurazione ({Short(test.Output)}); {restore.Detail}");
        }

        var reload = Systemctl(h, "reload", Units);
        return reload.ExitCode == 0
            ? Ok($"{DropIn} scritto, sshd ricaricato")
            : Fail("sshd non si ricarica: " + Short(reload.Output));
    }

    public StepResult Verify(IHostSystem h)
    {
        var dump = h.Run("sshd", "-T");
        if (dump.ExitCode != 0) return Fail("sshd -T non riesce: " + Short(dump.Output));
        var value = Effective(dump.Output, _option);
        if (!string.Equals(value, "no", StringComparison.OrdinalIgnoreCase))
            return Fail($"sshd -T riporta {_option.ToLowerInvariant()} {value ?? "(assente)"}: un'altra impostazione vince sul file aggiunto");
        if (!Active(h, Units)) return Fail("il servizio SSH non risulta attivo");
        return Ok($"sshd -T riporta {_option.ToLowerInvariant()} no, servizio SSH attivo");
    }

    public StepResult Rollback(IHostSystem h, string backupDir) => RestoreAndReload(h, backupDir, DropIn, Units);

    /// <summary>The value <c>sshd -T</c> prints for an option (keys compared without case), or null.</summary>
    private static string? Effective(string dump, string option)
    {
        foreach (var line in dump.Split('\n'))
        {
            var parts = line.Trim().Split((char[])[' ', '\t'], 2, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length == 2 && parts[0].Equals(option, StringComparison.OrdinalIgnoreCase)) return parts[1].Trim();
        }
        return null;
    }

    /// <summary>
    /// An account that can become root and has a public key in its <c>authorized_keys</c>: root (unless sshd already
    /// refuses root) or a member of group sudo. Null when there is none.
    /// </summary>
    private static string? AdminWithKey(IHostSystem h)
    {
        var passwd = h.ReadFile("/etc/passwd") ?? "";
        var admins = new HashSet<string>(AuditParsers.GroupMembers(passwd, h.ReadFile("/etc/group") ?? "", "sudo"), StringComparer.Ordinal);
        var dump = h.Run("sshd", "-T");
        var rootRefused = dump.ExitCode == 0 && string.Equals(Effective(dump.Output, "PermitRootLogin"), "no", StringComparison.OrdinalIgnoreCase);
        if (!rootRefused) admins.Add("root");

        foreach (var (user, home) in AuditParsers.Homes(passwd).Where(u => admins.Contains(u.User)))
            foreach (var file in new[] { $"{home}/.ssh/authorized_keys", $"{home}/.ssh/authorized_keys2" })
                if (h.ReadFile(file) is { } text && AuditParsers.Keys(user, file, text, default).Count > 0)
                    return user;
        return null;
    }
}

using XrCopilotLab.Intrusion.Mcp.Core.Audit;
using static XrCopilotLab.Intrusion.Mcp.Core.Remediation.Actions.ActionSteps;

namespace XrCopilotLab.Intrusion.Mcp.Core.Remediation.Actions;

/// <summary>
/// Sets one sshd option to <c>no</c> with a drop-in of its own, <c>/etc/ssh/sshd_config.d/05-xrc-&lt;id&gt;.conf</c>:
/// sshd keeps the first value it reads, so <c>05-</c> comes before cloud-init's <c>50-</c>. The main sshd_config is
/// never edited. The new file is checked with <c>sshd -t</c> before sshd is reloaded, and read back with <c>sshd -T</c>.
/// Before cutting a way in, the precheck wants proof that an administrator still has a key sshd will accept.
/// </summary>
public sealed class SshSettingAction : IRemediationAction
{
    public const string DropInDir = "/etc/ssh/sshd_config.d";
    private const string SshdConfig = "/etc/ssh/sshd_config";
    private const string IncludeGlob = DropInDir + "/*.conf";
    private const string DefaultKeyFiles = ".ssh/authorized_keys .ssh/authorized_keys2";
    private static readonly string[] Units = ["ssh", "sshd"];
    private static readonly string[] AccessLists = ["allowusers", "allowgroups", "denyusers", "denygroups"];
    private static readonly string[] RootWithKey = ["yes", "prohibit-password", "without-password"];
    private static readonly string[] KeyTypePrefixes = ["ssh-", "ecdsa-", "sk-"];

    private readonly string _option;
    private readonly bool _passwords;

    private SshSettingAction(string id, string option, bool passwords)
    {
        Id = id;
        _option = option;
        _passwords = passwords;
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

        var dump = h.Run("sshd", "-T");
        if (dump.ExitCode != 0)
            return Fail("sshd -T non riesce, non si può leggere la configurazione effettiva di SSH: " + Short(dump.Output));

        if (_passwords)
        {
            var rootMayUseKey = RootWithKey.Contains(Effective(dump.Output, "PermitRootLogin")?.ToLowerInvariant());
            if (AdminKeyProblem(h, dump.Output, rootMayUseKey) is { } problem)
                return Fail(problem + ": senza password resteresti fuori");
            if (PamTakesPasswords(dump.Output)) return Fail(PamProblem);
        }
        else if (Is(dump.Output, "PasswordAuthentication", "no") && AdminKeyProblem(h, dump.Output, includeRoot: false) is { } problem)
            return Fail(problem + " (root escluso): le password sono già spente, senza root resteresti fuori");
        return Ok("sshd legge i file di " + DropInDir);
    }

    public StepResult Apply(IHostSystem h, string backupDir)
    {
        var written = SaveAndWrite(h, backupDir, DropIn, $"# Written by xrc-remediate ({Id}). Delete this file and reload ssh to undo.\n{_option} no\n");
        if (!written.Ok) return written;

        var test = h.Run("sshd", "-t");
        if (test.ExitCode != 0)
        {
            var restore = Restore(h, backupDir, DropIn, out _, out _);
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
        if (_passwords && PamTakesPasswords(dump.Output)) return Fail(PamProblem);
        if (!Active(h, Units)) return Fail("il servizio SSH non risulta attivo");
        return Ok($"sshd -T riporta {_option.ToLowerInvariant()} no, servizio SSH attivo");
    }

    public StepResult Rollback(IHostSystem h, string backupDir) => RestoreAndReload(h, backupDir, DropIn, ["sshd", "-t"], Units);

    /// <summary>The value <c>sshd -T</c> prints for an option (keys compared without case), or null.</summary>
    private static string? Effective(string dump, string option)
    {
        foreach (var line in dump.Split('\n'))
        {
            var parts = line.Trim().Split((char[])[' ', '\t'], 2, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length >= 1 && parts[0].Equals(option, StringComparison.OrdinalIgnoreCase))
                return parts.Length == 2 ? parts[1].Trim() : "";
        }
        return null;
    }

    private const string PamProblem = "le password funzionano ancora tramite PAM (UsePAM yes con KbdInteractiveAuthentication o " +
                                      "ChallengeResponseAuthentication yes): va spento a mano";

    // Keyboard-interactive through PAM asks for the same password PasswordAuthentication no was meant to stop.
    private static bool PamTakesPasswords(string dump) =>
        Is(dump, "UsePAM", "yes") && (Is(dump, "KbdInteractiveAuthentication", "yes") || Is(dump, "ChallengeResponseAuthentication", "yes"));

    private static bool Is(string dump, string option, string value) =>
        string.Equals(Effective(dump, option), value, StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// Null when an account that can become root has a key sshd accepts and that gives a shell: root (when
    /// <paramref name="includeRoot"/>) or a member of group sudo, keys in the default <c>authorized_keys</c> files.
    /// Otherwise why that cannot be shown, in Italian.
    /// </summary>
    private static string? AdminKeyProblem(IHostSystem h, string dump, bool includeRoot)
    {
        if (!Is(dump, "PubkeyAuthentication", "yes"))
            return $"sshd non accetta le chiavi (PubkeyAuthentication {Effective(dump, "PubkeyAuthentication") ?? "(assente)"}): va fatto a mano";
        if (!Is(dump, "AuthenticationMethods", "any"))
            return $"sshd chiede metodi di accesso particolari (AuthenticationMethods {Effective(dump, "AuthenticationMethods") ?? "(assente)"}): non si può verificare che basti la chiave, va fatto a mano";
        // sshd -T without -C ignores Match blocks, so what it prints may not be what a given user gets.
        foreach (var file in new[] { SshdConfig }.Concat(h.ListFiles(DropInDir).Where(f => f.EndsWith(".conf", StringComparison.Ordinal))))
            if (h.ReadFile(file) is { } text && ActiveLines(text).Any(l => l.Split((char[])[' ', '\t'], 2)[0].Equals("Match", StringComparison.OrdinalIgnoreCase)))
                return $"{file} contiene blocchi Match: le regole per i singoli utenti non si possono verificare, va fatto a mano";
        if (AccessLists.FirstOrDefault(o => Effective(dump, o) is not null) is { } list)
            return $"sshd limita chi può entrare ({list} {Effective(dump, list)}): non si può verificare che chi ha la chiave sia ammesso, va fatto a mano";
        var files = string.Join(' ', (Effective(dump, "AuthorizedKeysFile") ?? "").Split((char[])[' ', '\t'], StringSplitOptions.RemoveEmptyEntries));
        if (files != DefaultKeyFiles)
            return $"sshd cerca le chiavi altrove (AuthorizedKeysFile {(files.Length == 0 ? "(assente)" : files)}): non si possono controllare, va fatto a mano";
        if (Effective(dump, "AuthorizedKeysCommand") is { } command && !command.Equals("none", StringComparison.OrdinalIgnoreCase))
            return $"sshd prende le chiavi da un comando (AuthorizedKeysCommand {command}): non si possono controllare, va fatto a mano";

        var passwd = h.ReadFile("/etc/passwd") ?? "";
        var admins = new HashSet<string>(AuditParsers.GroupMembers(passwd, h.ReadFile("/etc/group") ?? "", "sudo"), StringComparer.Ordinal);
        if (includeRoot) admins.Add("root");
        else admins.Remove("root");

        foreach (var (user, home) in AuditParsers.Homes(passwd).Where(u => admins.Contains(u.User)))
            foreach (var file in DefaultKeyFiles.Split(' ').Select(f => $"{home}/{f}"))
                if (h.ReadFile(file) is { } text && text.Split('\n').Any(l => UsableKey(user, file, l)))
                    return null;
        return includeRoot
            ? "nessuna chiave SSH utilizzabile per root o per un utente del gruppo sudo"
            : "nessuna chiave SSH utilizzabile per un utente del gruppo sudo";
    }

    /// <summary>
    /// A valid public key line that opens a shell: not tied to a forced <c>command=</c>, not <c>restrict</c>ed without
    /// <c>pty</c> (cloud images put such a key in root's file only to print "log in as ubuntu").
    /// </summary>
    private static bool UsableKey(string user, string file, string line)
    {
        var text = line.Trim();
        if (text.Length == 0 || text[0] == '#' || AuditParsers.Keys(user, file, text, default).Count == 0) return false;
        if (KeyTypePrefixes.Any(p => text.StartsWith(p, StringComparison.Ordinal))) return true;

        // The options field runs to the first blank outside quotes; options are separated by commas outside quotes.
        var options = new List<string>();
        var current = new System.Text.StringBuilder();
        var quoted = false;
        foreach (var c in text)
        {
            if (c == '"') quoted = !quoted;
            else if (!quoted && c is ' ' or '\t') break;
            else if (!quoted && c == ',') { options.Add(current.ToString()); current.Clear(); continue; }
            current.Append(c);
        }
        options.Add(current.ToString());
        var names = options.Select(o => o.Split('=', 2)[0].Trim().ToLowerInvariant()).ToHashSet(StringComparer.Ordinal);
        return !names.Contains("command") && !(names.Contains("restrict") && !names.Contains("pty"));
    }
}

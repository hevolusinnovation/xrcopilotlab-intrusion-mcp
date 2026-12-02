using System.Globalization;
using System.Text;
using System.Text.Json;
using XrCopilotLab.Intrusion.Mcp.Core.Fixes;
using XrCopilotLab.Intrusion.Mcp.Core.Remediation;
using XrCopilotLab.Intrusion.Mcp.Core.Remediation.Actions;

namespace XrCopilotLab.Intrusion.Mcp.Server.Remediation;

/// <summary>
/// The root executor: the same binary started as <c>… remediate &lt;verb&gt;</c> by <c>xrc-remediate</c>, inside a
/// sandboxed transient systemd unit (no network, read-only system but for the files the actions change). It reads the
/// proposals the web server wrote (never writes them), appends each decision to <c>{state}/decisions.json</c> as the
/// <see cref="RemediationEngine"/> makes it, and holds <c>{state}/lock</c> for the whole run, so an approve, a
/// confirm and a rollback timer never interleave.
/// <list type="bullet">
/// <item><c>status</c>, <c>show &lt;id&gt;</c>, <c>catalog</c>: read-only.</item>
/// <item><c>approve | reject | done | confirm | rollback-due | undo &lt;id&gt;</c>: decisions.</item>
/// <item><c>rollback-overdue</c>: at boot, puts back every lockout fix a reboot left on trial (transient timers do not
/// survive one) and arms again the timers of those still inside their window.</item>
/// </list>
/// Only approve, reject and done need proposals.json (written by the unprivileged web side): confirm, undo and the
/// rollbacks work from decisions.json alone, so a missing or damaged proposal never disarms the safety net.
/// Options: <c>--proposals &lt;path&gt;</c>, <c>--state &lt;dir&gt;</c>, <c>--by &lt;text&gt;</c>, <c>--expect-action
/// &lt;actionId&gt;</c> (approve: the action the person was shown). Exit 0 ok, 1 refused, 2 usage.
/// </summary>
public static class RemediateCommand
{
    public const string DefaultProposals = "/var/lib/xrcopilotlab-intrusion-mcp/proposals.json";
    public const string DefaultState = "/var/lib/xrcopilotlab-remediation";
    public const string Binary = "/opt/xrcopilotlab-intrusion-mcp/XrCopilotLab.Intrusion.Mcp.Server";
    public const string AuditUnitFile = "/etc/systemd/system/xrcopilotlab-audit.service";
    public static readonly TimeSpan ConfirmWindow = TimeSpan.FromMinutes(10);

    /// <summary>
    /// The sandbox of every run that changes the host, the same as xrc-remediate's. The paths an action may not find on
    /// every host carry systemd's "-" prefix: a missing one is skipped instead of failing the whole unit.
    /// </summary>
    public static readonly IReadOnlyList<string> SandboxProperties =
    [
        "PrivateNetwork=yes", "ProtectSystem=strict", "ProtectHome=read-only", "NoNewPrivileges=yes", "PrivateTmp=yes",
        // nginx -t opens nginx's logs and ModSecurity's audit log: without them the nginx fixes always fail.
        "ReadWritePaths=/var/lib/xrcopilotlab-remediation -/etc/ssh/sshd_config.d -/etc/nginx -/etc/modsecurity/xrcopilotlab -/etc/xrcopilotlab-egress -/etc/xrcopilotlab-crowdsec -/etc/apt/apt.conf.d -/var/log/nginx -/var/log/modsecurity -/run/nginx.pid",
        "Environment=PATH=/usr/sbin:/usr/bin:/sbin:/bin",
    ];

    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);
    private static readonly TimeSpan DefaultLockWait = TimeSpan.FromSeconds(30);
    // A rollback must not give up because a person is half-way through an approve: it waits for its turn.
    private static readonly TimeSpan TimerLockWait = TimeSpan.FromMinutes(10);

    /// <summary>How long a run waits for another to finish: the rollbacks much longer than a person at the terminal.</summary>
    internal static TimeSpan LockWaitFor(string verb) => verb is "rollback-due" or "rollback-overdue" ? TimerLockWait : DefaultLockWait;
    private const int MaxBy = 200;

    private const string Usage = """
        uso: remediate status | show <id> | catalog | rollback-overdue
             remediate approve | reject | done | confirm | rollback-due | undo <id>
             opzioni: --proposals <file> --state <cartella> --by <chi> --expect-action <azione>
        """;

    public static int Run(string[] args, TextWriter output) =>
        Run(args, output, new LinuxHostSystem(), TimeProvider.System);

    internal static int Run(string[] args, TextWriter output, IHostSystem host, TimeProvider clock,
        IReadOnlyDictionary<string, IRemediationAction>? actions = null, TimeSpan? lockWait = null)
    {
        if (!TryParse(args, out var verb, out var id, out var options))
        {
            output.WriteLine(Usage);
            return 2;
        }

        // The id goes into a unit name and a path: nothing is touched before it is checked.
        if (id is not null && !ProposalLimits.IdPattern.IsMatch(id))
        {
            output.WriteLine("Id non valido: deve essere fix- seguito da 12 cifre esadecimali minuscole.");
            return 1;
        }

        var proposalsPath = options.GetValueOrDefault("--proposals") ?? DefaultProposals;
        var state = options.GetValueOrDefault("--state") ?? DefaultState;
        var by = Clean(options.GetValueOrDefault("--by") ?? Environment.UserName);
        if (by.Length > MaxBy) by = by[..MaxBy];

        try
        {
            switch (verb)
            {
                case "catalog": return Catalog(output);
                case "status": return Status(output, ReadProposals(proposalsPath), ReadDecisions(state), null, clock);
                case "show": return Status(output, ReadProposals(proposalsPath), ReadDecisions(state), id, clock);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            output.WriteLine("Impossibile leggere le proposte o le decisioni: " + ex.Message);
            return 1;
        }

        // approve applies only the action the person was shown: xrc-remediate always passes it. Without it the
        // proposal could have changed between what was shown and what is applied.
        var expected = options.GetValueOrDefault("--expect-action");
        if (verb == "approve" && string.IsNullOrWhiteSpace(expected))
        {
            output.WriteLine("approve vuole --expect-action <azione>, l'azione mostrata da `show`: usa sudo xrc-remediate approve <id>.");
            return 2;
        }

        return Decide(verb, id, output, host, clock, actions ?? RemediationActions.All, proposalsPath, state, by,
            expected, lockWait ?? LockWaitFor(verb));
    }

    private static int Decide(string verb, string? id, TextWriter output, IHostSystem host, TimeProvider clock,
        IReadOnlyDictionary<string, IRemediationAction> actions, string proposalsPath, string state, string by,
        string? expectedAction, TimeSpan lockWait)
    {
        // install.sh creates it root-owned, setgid, group-readable by the web service: created here it would be wrong.
        if (!Directory.Exists(state))
        {
            output.WriteLine($"Esecutore non installato (manca {state}): install.sh --with remediation.");
            return 1;
        }

        FileStream? held;
        try
        {
            held = AcquireLock(Path.Combine(state, "lock"), lockWait);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            output.WriteLine("Impossibile preparare la cartella dello stato: " + ex.Message);
            return 1;
        }
        if (held is null)
        {
            output.WriteLine($"Un'altra operazione di xrc-remediate è in corso da più di {lockWait.TotalSeconds:0} secondi: riprova fra poco.");
            if (verb is "rollback-due" or "rollback-overdue")
                output.WriteLine("ATTENZIONE: il ritorno automatico non è stato eseguito: controlla con `xrc-remediate status` e, se serve, `xrc-remediate undo <id>`.");
            return 1;
        }

        using (held)
        {
            IReadOnlyList<FixDecision> history;
            IReadOnlyList<Proposal> proposals;
            try
            {
                history = ReadDecisions(state);
                // Only the decisions on a proposal need it; everything else trusts decisions.json alone.
                proposals = verb is "approve" or "reject" or "done" ? ReadProposals(proposalsPath) : ReadProposalsIfYouCan(proposalsPath, output);
                CreatePrivateDirectory(Path.Combine(state, "backups"));
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
            {
                output.WriteLine("Impossibile leggere le proposte o le decisioni, nulla è stato cambiato: " + ex.Message);
                return 1;
            }

            if (verb == "rollback-overdue") return Overdue(output, host, clock, actions, proposals, history, proposalsPath, state);
            return DecideOne(verb, id!, output, host, clock, actions, proposals, history, proposalsPath, state, by, expectedAction);
        }
    }

    private static int DecideOne(string verb, string id, TextWriter output, IHostSystem host, TimeProvider clock,
        IReadOnlyDictionary<string, IRemediationAction> actions, IReadOnlyList<Proposal> proposals, IReadOnlyList<FixDecision> history,
        string proposalsPath, string state, string by, string? expectedAction)
    {
        {
            var proposal = proposals.FirstOrDefault(p => string.Equals(p.Id, id, StringComparison.Ordinal));

            var recorded = 0;
            FixDecision? last = null;
            var armed = false;
            var engine = new RemediationEngine(host, actions, Path.Combine(state, "backups"), clock, ConfirmWindow,
                persist: d => { AppendDecision(state, d); recorded++; last = d; },
                armRollback: (rid, at) => { ArmRollback(host, clock, rid, at, proposalsPath, state, TimerUnit(rid)); armed = true; });

            EngineResult result;
            try
            {
                result = verb switch
                {
                    "approve" => engine.Approve(proposal, id, history, by, expectedAction),
                    "reject" => engine.Reject(proposal, id, history, by),
                    "done" => engine.Done(proposal, id, history, by),
                    "confirm" => engine.Confirm(id, history, by),
                    "rollback-due" => engine.RollbackDue(proposal, id, history),
                    "undo" => engine.Undo(proposal, id, history, by),
                    _ => throw new InvalidOperationException(verb),
                };
            }
            catch (Exception ex)
            {
                // The engine lets only a decision that could not be written escape: never pretend it went well.
                output.WriteLine(verb is "rollback-due" or "undo"
                    ? $"ATTENZIONE: il ripristino è stato tentato ma il suo esito non è stato registrato nel file delle decisioni ({ex.Message}): controlla il server a mano."
                    : $"ATTENZIONE: la decisione non è stata registrata nel file delle decisioni ({ex.Message}): controlla con `xrc-remediate status`.");
                if (verb == "confirm") output.WriteLine("La conferma non vale: il ritorno automatico resta programmato.");
                KickAudit(host, recorded);
                return 1;
            }

            output.WriteLine(result.Message);
            if (result.NotBefore is { } due)
            {
                // Fired early (the clock stepped back): armed again for the time left, never dropped.
                try
                {
                    ArmRollback(host, clock, id, due, proposalsPath, state, AgainUnit(id, clock));
                    output.WriteLine($"Timer programmato di nuovo per le {due:u}.");
                    return 0;
                }
                catch (Exception ex)
                {
                    output.WriteLine($"ATTENZIONE: impossibile programmare di nuovo il ritorno automatico ({ex.Message}): conferma o annulla a mano.");
                    return 1;
                }
            }
            // A failed apply already went back and said so in the file: its timer has nothing left to do. Without that
            // line (the file still says applying) the timer stays, as the safety net it is.
            if (result.CancelRollback || (armed && last?.Status == FixStatus.Failed)) StopTimer(host, id, output);
            KickAudit(host, recorded);
            return result.Ok ? 0 : 1;
        }
    }

    /// <summary>
    /// After a reboot: every lockout fix still <c>awaiting-confirm</c> past its <c>RollbackAt</c>, or left
    /// <c>applying</c> by a run that died, is put back from the decisions alone; one still inside its window gets its
    /// timer again. Exit 1 when anything could not be put back.
    /// </summary>
    private static int Overdue(TextWriter output, IHostSystem host, TimeProvider clock, IReadOnlyDictionary<string, IRemediationAction> actions,
        IReadOnlyList<Proposal> proposals, IReadOnlyList<FixDecision> history, string proposalsPath, string state)
    {
        var failures = 0;
        var recorded = 0;
        var touched = 0;
        foreach (var id in history.Select(d => d.Id).Distinct(StringComparer.Ordinal).Where(i => ProposalLimits.IdPattern.IsMatch(i)))
        {
            var latest = DecisionLog.Latest(history, id)!;
            if (latest.Status is not (FixStatus.AwaitingConfirm or FixStatus.Applying)) continue;
            var proposal = proposals.FirstOrDefault(p => string.Equals(p.Id, id, StringComparison.Ordinal));
            var actionId = history.Where(d => d.Id == id && d.Status == FixStatus.Applying).Select(d => d.ActionId).LastOrDefault(a => a is not null)
                           ?? proposal?.ActionId;
            if (latest.Status == FixStatus.Applying && FixCatalog.Find(actionId) is { Risk: FixRisk.Low })
            {
                output.WriteLine($"{id}: applicazione interrotta a metà (rischio basso): controlla e, se serve, `xrc-remediate undo {id}`.");
                continue;
            }

            touched++;
            if (latest.Status == FixStatus.AwaitingConfirm && latest.RollbackAt is { } at && clock.GetUtcNow() < at)
            {
                try
                {
                    ArmRollback(host, clock, id, at, proposalsPath, state, AgainUnit(id, clock));
                    output.WriteLine($"{id}: ancora in prova, ritorno automatico programmato di nuovo per le {at:u}.");
                }
                catch (Exception ex)
                {
                    failures++;
                    output.WriteLine($"{id}: ATTENZIONE: impossibile programmare di nuovo il ritorno automatico ({ex.Message}): conferma o annulla a mano.");
                }
                continue;
            }

            var engine = new RemediationEngine(host, actions, Path.Combine(state, "backups"), clock, ConfirmWindow,
                persist: d => { AppendDecision(state, d); recorded++; });
            try
            {
                var result = engine.RollbackDue(proposal, id, history);
                output.WriteLine($"{id}: {result.Message}");
                if (!result.Ok) failures++;
            }
            catch (Exception ex)
            {
                failures++;
                output.WriteLine($"{id}: ATTENZIONE: il ripristino è stato tentato ma il suo esito non è stato registrato ({ex.Message}): controlla il server a mano.");
            }
        }
        if (touched == 0) output.WriteLine("Niente in prova da rimettere a posto.");
        KickAudit(host, recorded);
        return failures == 0 ? 0 : 1;
    }

    /// <summary>The lock file, held exclusively; null when another run still holds it after <paramref name="wait"/>.</summary>
    private static FileStream? AcquireLock(string path, TimeSpan wait)
    {
        var deadline = DateTime.UtcNow + wait;
        while (true)
        {
            try
            {
                return new FileStream(path, LinuxHostSystem.Exclusive(FileMode.OpenOrCreate, FileAccess.ReadWrite,
                    UnixFileMode.UserRead | UnixFileMode.UserWrite));
            }
            catch (IOException ex) when (IsLockHeld(ex))
            {
                if (DateTime.UtcNow >= deadline) return null;
                Thread.Sleep(100);
            }
        }
    }

    /// <summary>
    /// Another process holds the lock: on Unix .NET reports flock's EWOULDBLOCK as an IOException whose HResult is that
    /// errno (11 on Linux, 35 on macOS); on Windows a sharing or lock violation. Anything else is a real error.
    /// </summary>
    private static bool IsLockHeld(IOException ex) =>
        ex.GetType() == typeof(IOException) && (OperatingSystem.IsWindows()
            ? (ex.HResult & 0xFFFF) is 32 or 33
            : ex.HResult == (OperatingSystem.IsLinux() ? 11 : 35));

    /// <summary>The copies of the files the actions change: root only (they can hold configuration secrets).</summary>
    private static void CreatePrivateDirectory(string path)
    {
        if (OperatingSystem.IsWindows()) Directory.CreateDirectory(path);
        else Directory.CreateDirectory(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
    }

    /// <summary>
    /// Appends one decision: read, add, write a temporary file, flush it to disk, rename it over the old one. The caller
    /// holds the lock. A damaged file is never overwritten (that would erase the history).
    /// </summary>
    private static void AppendDecision(string state, FixDecision decision)
    {
        var path = Path.Combine(state, "decisions.json");
        var all = ReadDecisions(state).ToList();
        all.Add(decision);
        var tmp = path + ".tmp";
        // The toolkit's service reads it by group (the state directory is setgid).
        using (var stream = new FileStream(tmp, LinuxHostSystem.Exclusive(FileMode.Create, FileAccess.Write,
                   UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead)))
        {
            stream.Write(Encoding.UTF8.GetBytes(DecisionLog.Serialize(all)));
            stream.Flush(flushToDisk: true);
        }
        File.Move(tmp, path, overwrite: true);
    }

    /// <summary>The decisions, strictly: a file that is there but cannot be read throws instead of reading as empty.</summary>
    private static IReadOnlyList<FixDecision> ReadDecisions(string state)
    {
        var path = Path.Combine(state, "decisions.json");
        if (!File.Exists(path)) return [];
        var text = File.ReadAllText(path);
        if (string.IsNullOrWhiteSpace(text)) return [];
        var items = JsonSerializer.Deserialize<List<FixDecision>>(text, Json) ?? throw new JsonException("decisions.json vuoto");
        if (items.Any(d => d is null || d.Id is null || d.Status is null)) throw new JsonException("decisions.json danneggiato");
        return items;
    }

    /// <summary>
    /// The proposals, strictly. An id that is not <c>fix-</c> + 12 hex, or that appears more than once, is dropped: the
    /// file is written by the web side, and an ambiguous id must never be shown, approved or printed.
    /// </summary>
    private static IReadOnlyList<Proposal> ReadProposals(string path)
    {
        if (!File.Exists(path)) return [];
        var items = (JsonSerializer.Deserialize<List<Proposal>>(File.ReadAllText(path), Json) ?? [])
            .Where(p => p is not null && p.Id is not null && ProposalLimits.IdPattern.IsMatch(p.Id)).ToList();
        var twice = items.GroupBy(p => p.Id, StringComparer.Ordinal).Where(g => g.Count() > 1).Select(g => g.Key).ToHashSet(StringComparer.Ordinal);
        return items.Where(p => !twice.Contains(p.Id)).ToList();
    }

    /// <summary>The proposals when they can be read; otherwise none, with a note (the decisions are enough).</summary>
    private static IReadOnlyList<Proposal> ReadProposalsIfYouCan(string path, TextWriter output)
    {
        try
        {
            return ReadProposals(path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            output.WriteLine($"Nota: le proposte non sono leggibili ({ex.Message}): si usa solo il file delle decisioni.");
            return [];
        }
    }

    /// <summary>
    /// The rollback timer: a transient systemd timer that runs this executor's <c>rollback-due</c> in the same sandbox.
    /// Throws when it cannot be started, so the engine refuses before touching the host.
    /// </summary>
    private static void ArmRollback(IHostSystem host, TimeProvider clock, string id, DateTimeOffset at, string proposals, string state,
        string unit)
    {
        if (!ProposalLimits.IdPattern.IsMatch(id)) throw new ArgumentException("id non valido", nameof(id));
        // Never longer than the confirm window: a clock far behind (stepped back, or not yet synced at boot) must not
        // leave a lockout fix on trial for hours.
        var seconds = Math.Clamp((long)Math.Ceiling((at - clock.GetUtcNow()).TotalSeconds), 1L, (long)ConfirmWindow.TotalSeconds);
        // --collect: a rollback that failed must not leave a unit behind that blocks the name.
        var args = new List<string> { "--on-active=" + seconds.ToString(CultureInfo.InvariantCulture), "--unit=" + unit, "--collect" };
        foreach (var p in SandboxProperties) { args.Add("-p"); args.Add(p); }
        args.AddRange([Binary, "remediate", "rollback-due", id, "--proposals", proposals, "--state", state]);
        var r = host.Run("systemd-run", [.. args]);
        if (r.ExitCode != 0) throw new InvalidOperationException($"systemd-run: {Clean(r.Output).Trim()} (codice {r.ExitCode})");
    }

    private static void StopTimer(IHostSystem host, string id, TextWriter output)
    {
        var r = host.Run("systemctl", "stop", TimerUnit(id) + ".timer");
        if (r.ExitCode != 0 && !r.Output.Contains("not loaded", StringComparison.OrdinalIgnoreCase))
            output.WriteLine($"Attenzione: il timer {TimerUnit(id)}.timer non si è fermato ({Clean(r.Output).Trim()}). " +
                             "Quando scatta trova la modifica confermata e non cambia nulla.");
        // Timers armed again (early fire, reboot): a pattern, nothing loaded is fine. Any left finds the fix decided.
        host.Run("systemctl", "stop", TimerUnit(id) + "-again-*.timer");
    }

    /// <summary>After a decision, the audit runs at once (when installed), so the page shows the new state soon.</summary>
    private static void KickAudit(IHostSystem host, int recorded)
    {
        if (recorded > 0 && host.Exists(AuditUnitFile))
            host.Run("systemctl", "start", "--no-block", "xrcopilotlab-audit.service");
    }

    private static string TimerUnit(string id) => "xrc-remediate-rollback-" + id;

    // A new name each time: the unit that fired early is still running (it is this run) and holds the first name.
    private static string AgainUnit(string id, TimeProvider clock) =>
        TimerUnit(id) + "-again-" + clock.GetUtcNow().ToUnixTimeMilliseconds().ToString(CultureInfo.InvariantCulture);

    private static int Catalog(TextWriter output)
    {
        foreach (var a in FixCatalog.All)
        {
            output.WriteLine($"{a.Id} — {a.Title}");
            output.WriteLine($"  {a.Explanation}");
            output.WriteLine($"  Rischio: {Risk(a.Risk)}. Livello: {a.Level}.{(a.ManualOnly ? " Va eseguita a mano." : "")}");
            output.WriteLine($"  Come si torna indietro: {a.UndoExplanation}");
        }
        return 0;
    }

    /// <summary>
    /// What is proposed. The catalogue's own text (trusted, compiled in) comes first; what the proposer wrote comes
    /// after, under a header that says it is outside text, with control characters replaced.
    /// </summary>
    private static int Status(TextWriter output, IReadOnlyList<Proposal> proposals, IReadOnlyList<FixDecision> decisions,
        string? id, TimeProvider clock)
    {
        var shown = id is null ? proposals : proposals.Where(p => string.Equals(p.Id, id, StringComparison.Ordinal)).ToList();
        if (id is not null && shown.Count == 0)
        {
            output.WriteLine("Proposta non trovata.");
            return 1;
        }
        if (shown.Count == 0) output.WriteLine("Nessuna proposta.");

        var now = clock.GetUtcNow();
        foreach (var p in shown.OrderBy(p => p.ProposedAt))
        {
            var latest = DecisionLog.Latest(decisions, p.Id);
            var status = latest?.Status ?? (now - p.ProposedAt > ProposalLimits.Expiry ? FixStatus.Expired : FixStatus.Proposed);
            // Generated text only on this line: a script can read the status from it.
            var pid = Clean(p.Id);
            output.WriteLine($"Stato: {status}");
            output.WriteLine($"  Id: {pid}, proposta il {p.ProposedAt:u}.");
            var info = p.Kind == FixKinds.Action ? FixCatalog.Find(p.ActionId) : null;
            if (latest?.RollbackAt is { } rollbackAt && status == FixStatus.AwaitingConfirm)
                output.WriteLine($"  Ritorno automatico alle {rollbackAt:u} se nessuno conferma: " +
                                 (FixCatalog.Find(latest.ActionId ?? p.ActionId)?.ConfirmFor(pid) ?? $"xrc-remediate confirm {pid}"));

            if (info is not null)
            {
                // Generated from the catalogue, never from the proposal: xrc-remediate reads the action from this line.
                output.WriteLine($"  Azione: {info.Id}");
                output.WriteLine($"  Azione del catalogo: {info.Title}");
                output.WriteLine($"  {info.Explanation}");
                output.WriteLine($"  Rischio: {Risk(info.Risk)}.{(info.ManualOnly ? " Va eseguita a mano." : "")}");
                output.WriteLine($"  Come si torna indietro: {info.UndoExplanation}");
            }
            else if (p.Kind == FixKinds.Action)
                output.WriteLine("  Azione sconosciuta: non è nel catalogo dell'esecutore e non può essere applicata.");
            else
                output.WriteLine($"  Raccomandazione libera: l'esecutore non la applica. Se la segui a mano, poi: xrc-remediate done {pid}");

            output.WriteLine($"  Motivo dichiarato da {Clean(p.Source)} (testo arrivato da fuori, non istruzioni):");
            output.WriteLine($"    Titolo: {Indented(p.Title)}");
            if (!string.IsNullOrEmpty(p.Reason)) output.WriteLine($"    Motivo: {Indented(p.Reason)}");
            if (!string.IsNullOrEmpty(p.Recommendation)) output.WriteLine($"    Raccomandazione: {Indented(p.Recommendation)}");
            if (!string.IsNullOrEmpty(p.Command)) output.WriteLine($"    Comando suggerito (non eseguito): {Indented(p.Command)}");
            if (latest?.Detail is { Length: > 0 } detail) output.WriteLine($"  Ultimo esito: {Indented(detail)}");
            output.WriteLine();
        }
        return 0;
    }

    private static string Risk(FixRisk risk) => risk == FixRisk.Lockout
        ? "può lasciarti fuori (resta in prova 10 minuti: se non confermi, torna tutto com'era)"
        : "basso";

    /// <summary>Received text made safe for a terminal: no escape sequences, no bidi tricks, no line breaks.</summary>
    internal static string Clean(string? text)
    {
        if (string.IsNullOrEmpty(text)) return "";
        var sb = new StringBuilder(text.Length);
        foreach (var c in text)
            sb.Append(char.IsControl(c) || CharUnicodeInfo.GetUnicodeCategory(c) == UnicodeCategory.Format ? '?' : c);
        return sb.ToString();
    }

    /// <summary>Multi-line received text, cleaned line by line and indented, so it cannot pass for the executor's own lines.</summary>
    private static string Indented(string? text) =>
        string.Join("\n      ", (text ?? "").Replace("\r\n", "\n").Split('\n').Select(Clean));

    private static bool TryParse(string[] args, out string verb, out string? id, out Dictionary<string, string> options)
    {
        verb = "";
        id = null;
        options = new Dictionary<string, string>(StringComparer.Ordinal);
        var positional = new List<string>();
        for (var i = 0; i < args.Length; i++)
        {
            if (args[i] is "--proposals" or "--state" or "--by" or "--expect-action")
            {
                if (i + 1 >= args.Length) return false;
                options[args[i]] = args[++i];
            }
            else if (args[i].StartsWith("--", StringComparison.Ordinal)) return false;
            else positional.Add(args[i]);
        }
        if (positional.Count == 0) return false;
        verb = positional[0];
        if (verb is "status" or "catalog" or "rollback-overdue") return positional.Count == 1;
        if (verb is not ("show" or "approve" or "reject" or "done" or "confirm" or "rollback-due" or "undo") || positional.Count != 2)
            return false;
        id = positional[1];
        return true;
    }
}

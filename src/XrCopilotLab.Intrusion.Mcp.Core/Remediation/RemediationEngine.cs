using XrCopilotLab.Intrusion.Mcp.Core.Fixes;

namespace XrCopilotLab.Intrusion.Mcp.Core.Remediation;

/// <param name="Ok">True when the request did what was asked.</param>
/// <param name="NewDecisions">Decisions to append to the decision file, oldest first. Empty on every refusal.</param>
/// <param name="CancelRollback">The caller must stop that timer.</param>
/// <param name="NotBefore">
/// Set when a rollback timer fired before the decision's <c>RollbackAt</c> (the clock stepped back): the caller arms
/// it again for that time instead of giving up.
/// </param>
public sealed record EngineResult(bool Ok, string Message, IReadOnlyList<FixDecision> NewDecisions, bool CancelRollback,
    DateTimeOffset? NotBefore = null);

/// <summary>
/// The only code that changes the host. It trusts nothing it reads from the proposal file: the id is checked against
/// <see cref="ProposalLimits.IdPattern"/> before any use, the action comes from the compiled <see cref="FixCatalog"/>
/// and from <paramref name="actions"/>, and received text is never run. It does no file I/O on the proposal or
/// decision files itself: the caller passes the history in and writes the new decisions out.
/// </summary>
/// <param name="persist">
/// Called with each decision as soon as it is made, before the next step runs, so an <c>applying</c> line reaches the
/// decision file before the host is touched. When given, the caller writes decisions through it and must not write
/// <see cref="EngineResult.NewDecisions"/> a second time. If it throws before Apply the request is refused with the host
/// untouched; if it throws after Apply started, the change is rolled back.
/// </param>
/// <param name="armRollback">
/// Starts the timer that will call <see cref="RollbackDue"/> at the given time. For a Lockout action it is called after
/// the <c>applying</c> line is persisted and before Apply, so a run that dies half-way (dropped SSH session) is still
/// rolled back. Without it, Lockout actions are refused.
/// </param>
public sealed class RemediationEngine(IHostSystem host, IReadOnlyDictionary<string, IRemediationAction> actions,
    string backupRoot, TimeProvider clock, TimeSpan confirmWindow, Action<FixDecision>? persist = null,
    Action<string, DateTimeOffset>? armRollback = null)
{
    public const string TimerBy = "timer";

    public EngineResult Approve(Proposal? p, string id, IReadOnlyList<FixDecision> history, string by,
        string? expectedActionId = null)
    {
        if (!ValidId(id)) return BadId();
        if (!Matches(p, id)) return NotFound();
        if (p!.Kind != FixKinds.Action)
            return Refuse($"È una raccomandazione da seguire a mano, non un'azione dell'esecutore: quando l'hai fatta, lancia `xrc-remediate done {id}`.");

        var info = FixCatalog.Find(p.ActionId);
        if (info is null) return Refuse("Azione sconosciuta: non è nel catalogo dell'esecutore.");
        // The person approved what `show` printed: if the proposal changed meanwhile, nothing happens.
        if (expectedActionId is not null && !string.Equals(expectedActionId, info.Id, StringComparison.Ordinal))
            return Refuse($"La proposta è cambiata dopo che l'hai letta (ora chiede «{info.Id}»): nulla è stato cambiato. Rileggila con `xrc-remediate show {id}`.");
        if (info.ManualOnly) return Refuse("Questa azione va eseguita a mano. Comandi:\n" + string.Join("\n", info.ManualCommands));
        if (!actions.TryGetValue(info.Id, out var action))
            return Refuse("Questa azione non è ancora disponibile nell'esecutore: va eseguita a mano. Comandi:\n" + string.Join("\n", info.ManualCommands));

        var status = Status(p, history);
        if (status == FixStatus.Expired) return Refuse("Proposta scaduta: chiedi una nuova proposta.");
        if (status == FixStatus.Applying)
            return Refuse($"Un'applicazione precedente si è interrotta a metà: controlla il server e lancia `xrc-remediate undo {id}` per tornare indietro.");
        if (status != FixStatus.Proposed) return Refuse($"Proposta già decisa (stato {status}).");

        var pre = Safe(() => action.Precheck(host));
        if (!pre.Ok) return Refuse("Controllo preliminare non superato, nulla è stato cambiato: " + pre.Detail);

        var backupDir = BackupDir(id);
        try
        {
            host.CreateDirectory(backupDir);
        }
        catch (Exception ex)
        {
            return Refuse("Impossibile creare la cartella delle copie, nulla è stato cambiato: " + ex.Message);
        }

        var made = new List<FixDecision>();
        DateTimeOffset? rollbackAt = info.Risk == FixRisk.Lockout ? clock.GetUtcNow() + confirmWindow : null;
        try
        {
            Record(made, history, id, FixStatus.Applying, by, null, null, rollbackAt, info.Id);
        }
        catch (Exception ex)
        {
            return Refuse("Impossibile registrare la decisione, nulla è stato cambiato: " + ex.Message);
        }

        if (rollbackAt is { } due)
        {
            // The safety net goes up before the host is touched: if this run dies, the timer still puts things back.
            try
            {
                if (armRollback is null) throw new InvalidOperationException("nessun timer disponibile");
                armRollback(id, due);
            }
            catch (Exception ex)
            {
                var detail = $"impossibile programmare il ritorno automatico: nulla è stato cambiato ({ex.Message})";
                var recorded = TryRecord(made, history, id, FixStatus.Failed, by, detail, null, null, info.Id, out _);
                return new EngineResult(false, "Non applicata: " + detail + (recorded ? "." : NotRecordedWarning), made, false);
            }
        }

        var apply = Safe(() => action.Apply(host, backupDir));
        if (!apply.Ok) return FailAndRollBack(made, history, action, info.Id, id, by, "Applicazione non riuscita: " + apply.Detail);

        var verify = Safe(() => action.Verify(host));
        if (!verify.Ok) return FailAndRollBack(made, history, action, info.Id, id, by, "Verifica non superata: " + verify.Detail);

        var final = rollbackAt is null
            ? (Status: FixStatus.Done, Verification: Verified)
            : (Status: FixStatus.AwaitingConfirm, Verification: (string?)null);
        if (!TryRecord(made, history, id, final.Status, by, verify.Detail, final.Verification, rollbackAt, info.Id, out var error))
            return FailAndRollBack(made, history, action, info.Id, id, by,
                $"Esito non registrato nel file delle decisioni ({error}): per sicurezza la modifica viene annullata");

        if (rollbackAt is not null)
        {
            var minutes = (int)Math.Round(confirmWindow.TotalMinutes);
            var how = info.ConfirmFor(id) ?? $"Controlla che tutto funzioni, poi lancia `sudo xrc-remediate confirm {id}`.";
            return new EngineResult(true,
                $"Applicata. {how} Se non ci riesci, fra {minutes} minuti torna tutto com'era.",
                made, CancelRollback: false);
        }
        return new EngineResult(true, "Applicata e verificata.", made, false);
    }

    public EngineResult Reject(Proposal? p, string id, IReadOnlyList<FixDecision> history, string by)
    {
        if (!ValidId(id)) return BadId();
        if (!Matches(p, id)) return NotFound();
        var status = Status(p!, history);
        if (status != FixStatus.Proposed) return Refuse($"Si può rifiutare solo una proposta in attesa (stato {status}).");

        var made = new List<FixDecision>();
        Record(made, history, id, FixStatus.Rejected, by, null, null, null, null);
        return new EngineResult(true, "Proposta rifiutata.", made, false);
    }

    /// <summary>A person says they followed a free recommendation (kind advice) by hand.</summary>
    public EngineResult Done(Proposal? p, string id, IReadOnlyList<FixDecision> history, string by)
    {
        if (!ValidId(id)) return BadId();
        if (!Matches(p, id)) return NotFound();
        if (p!.Kind != FixKinds.Advice)
            return Refuse($"Si segna fatta solo una raccomandazione libera: le azioni del catalogo si approvano con `xrc-remediate approve {id}`.");
        var status = Status(p, history);
        if (status != FixStatus.Proposed) return Refuse($"Si può segnare fatta solo una raccomandazione in attesa (stato {status}).");

        var made = new List<FixDecision>();
        Record(made, history, id, FixStatus.Done, by, null, null, null, null);
        return new EngineResult(true, "Raccomandazione segnata come fatta.", made, false);
    }

    /// <summary>The person proved they can still get in: keep the lockout change and stop the rollback timer.</summary>
    public EngineResult Confirm(string id, IReadOnlyList<FixDecision> history, string by)
    {
        if (!ValidId(id)) return BadId();
        var status = DecisionLog.Latest(history, id)?.Status;
        if (status != FixStatus.AwaitingConfirm)
            return Refuse(status == FixStatus.RolledBack
                ? $"Troppo tardi: la modifica è già stata annullata (stato {status}). Se serve ancora, va proposta di nuovo."
                : $"Niente da confermare (stato {status ?? FixStatus.Proposed}).");

        var made = new List<FixDecision>();
        Record(made, history, id, FixStatus.Done, by, "Confermata: chi ha approvato ha verificato di avere ancora accesso.", Verified, null,
            RecordedActionId(null, id, history));
        return new EngineResult(true, "Confermata: la modifica resta.", made, CancelRollback: true);
    }

    /// <summary>
    /// Called by the rollback timer. From <c>awaiting-confirm</c> once <c>RollbackAt</c> has passed (nobody confirmed);
    /// from <c>applying</c> of a Lockout action at any time (the run that armed the timer died half-way). The action
    /// comes from the executor's own decisions, never from the proposal: <paramref name="p"/> is read only for decision
    /// files written before decisions carried the action.
    /// </summary>
    public EngineResult RollbackDue(Proposal? p, string id, IReadOnlyList<FixDecision> history)
    {
        if (!ValidId(id)) return BadId();
        var latest = DecisionLog.Latest(history, id);
        if (latest?.Status is not (FixStatus.AwaitingConfirm or FixStatus.Applying))
            return Refuse($"Niente da annullare (stato {latest?.Status ?? FixStatus.Proposed}).");
        var (info, action, problem) = Applied(p, id, history);
        if (action is null) return Refuse(problem!);

        string why;
        if (latest.Status == FixStatus.AwaitingConfirm)
        {
            if (latest.RollbackAt is { } at && clock.GetUtcNow() < at)
                return new EngineResult(false, $"Non ancora: il ritorno automatico è previsto alle {at:u}.", [], false, NotBefore: at);
            why = "Nessuna conferma in tempo";
        }
        else if (info!.Risk == FixRisk.Lockout)
            why = "Applicazione interrotta a metà";
        else
            return Refuse($"Niente da annullare dal timer (stato {latest.Status}): per tornare indietro lancia `xrc-remediate undo {id}`.");

        var made = new List<FixDecision>();
        var rb = Safe(() => action.Rollback(host, BackupDir(id)));
        if (!rb.Ok)
        {
            Record(made, history, id, FixStatus.Failed, TimerBy, $"{why}: ripristino automatico non riuscito: {rb.Detail}", null, null, info!.Id);
            return new EngineResult(false, "Ripristino non riuscito: controlla il server a mano. " + rb.Detail, made, false);
        }
        Record(made, history, id, FixStatus.RolledBack, TimerBy, $"{why}: {rb.Detail}", null, null, info!.Id);
        return new EngineResult(true, $"{why}: tutto è tornato com'era.", made, false);
    }

    /// <summary>
    /// Go back on purpose after <c>done</c>, or as best effort after a run that stopped while <c>applying</c>.
    /// A failed rollback records nothing, so the person can fix the cause and run it again. Like
    /// <see cref="RollbackDue"/>, the action comes from the decisions.
    /// </summary>
    public EngineResult Undo(Proposal? p, string id, IReadOnlyList<FixDecision> history, string by)
    {
        if (!ValidId(id)) return BadId();
        var status = DecisionLog.Latest(history, id)?.Status;
        if (status is not (FixStatus.Done or FixStatus.Applying))
            return Refuse($"Si annulla solo una modifica applicata (stato {status ?? FixStatus.Proposed}).");
        var (info, action, problem) = Applied(p, id, history);
        if (action is null) return Refuse(problem!);

        var rb = Safe(() => action.Rollback(host, BackupDir(id)));
        if (!rb.Ok) return Refuse("Ripristino non riuscito, lo stato non cambia: controlla il server e riprova. " + rb.Detail);

        var made = new List<FixDecision>();
        Record(made, history, id, FixStatus.Undone, by, rb.Detail, null, null, info!.Id);
        return new EngineResult(true, "Modifica annullata: tutto è tornato com'era.", made, false);
    }

    private const string Verified = "verified";

    private const string NotRecordedWarning =
        ". ATTENZIONE: l'esito non è stato registrato nel file delle decisioni, che potrebbe ancora dire «applying»: controlla il server.";

    private EngineResult FailAndRollBack(List<FixDecision> made, IReadOnlyList<FixDecision> history, IRemediationAction action,
        string actionId, string id, string by, string why)
    {
        var rb = Safe(() => action.Rollback(host, BackupDir(id)));
        var detail = rb.Ok ? $"{why}. Ripristino eseguito: {rb.Detail}" : $"{why}. Ripristino non riuscito: {rb.Detail}";
        var recorded = TryRecord(made, history, id, FixStatus.Failed, by, detail, null, null, actionId, out _);
        var message = rb.Ok
            ? $"{why}. Tutto è tornato com'era"
            : $"{why}. Ripristino non riuscito: controlla il server a mano. {rb.Detail}";
        return new EngineResult(false, message + (recorded ? "." : NotRecordedWarning), made, false);
    }

    /// <summary>
    /// Stamps the decision no earlier than the latest one for this id (history and this call), so a clock stepping back
    /// cannot reorder them; persists it first and keeps it only if that worked.
    /// </summary>
    private void Record(List<FixDecision> made, IReadOnlyList<FixDecision> history, string id, string status, string by,
        string? detail, string? verification, DateTimeOffset? rollbackAt, string? actionId)
    {
        var at = clock.GetUtcNow();
        if (DecisionLog.Latest(history, id) is { } h && h.At > at) at = h.At;
        if (made.Count > 0 && made[^1].At > at) at = made[^1].At;
        var d = new FixDecision(id, status, at, by, detail, verification, rollbackAt, actionId);
        persist?.Invoke(d);
        made.Add(d);
    }

    private bool TryRecord(List<FixDecision> made, IReadOnlyList<FixDecision> history, string id, string status, string by,
        string? detail, string? verification, DateTimeOffset? rollbackAt, string? actionId, out string? error)
    {
        try
        {
            Record(made, history, id, status, by, detail, verification, rollbackAt, actionId);
            error = null;
            return true;
        }
        catch (Exception ex)
        {
            error = ex.Message;
            return false;
        }
    }

    /// <summary>The current status: the latest decision, else proposed or expired by age (as the page shows it).</summary>
    private string Status(Proposal p, IReadOnlyList<FixDecision> history) =>
        DecisionLog.Latest(history, p.Id)?.Status
        ?? (clock.GetUtcNow() - p.ProposedAt > ProposalLimits.Expiry ? FixStatus.Expired : FixStatus.Proposed);

    /// <summary>
    /// The action the executor applied for <paramref name="id"/>, as its own decisions recorded it (the latest
    /// <c>applying</c> line). Decision files written before the action was recorded fall back to the proposal, when it
    /// is still there; otherwise nothing can be rolled back automatically, and the message says so loudly.
    /// </summary>
    private (FixActionInfo? Info, IRemediationAction? Action, string? Problem) Applied(Proposal? p, string id, IReadOnlyList<FixDecision> history)
    {
        if (LatestWith(history, id, FixStatus.Applying) is null)
            return (null, null, "Questa proposta non è mai stata applicata dall'esecutore: non c'è nulla da annullare qui.");
        var actionId = RecordedActionId(p, id, history);
        if (actionId is null)
            return (null, null, "ATTENZIONE: il file delle decisioni non dice quale azione è stata applicata e la proposta non è più " +
                                $"leggibile: il ritorno indietro automatico non è possibile, va fatto a mano (le copie sono in {BackupDir(id)}).");
        var info = FixCatalog.Find(actionId);
        return info is { ManualOnly: false } && actions.TryGetValue(info.Id, out var a)
            ? (info, a, null)
            : (info, null, $"Azione «{actionId}» non disponibile nell'esecutore: va annullata a mano (le copie sono in {BackupDir(id)}).");
    }

    /// <summary>The action on the latest applying decision; for old files without it, the proposal's (when given).</summary>
    private static string? RecordedActionId(Proposal? p, string id, IReadOnlyList<FixDecision> history) =>
        LatestWith(history, id, FixStatus.Applying)?.ActionId
        ?? DecisionLog.Latest(history, id)?.ActionId
        ?? (Matches(p, id) && p!.Kind == FixKinds.Action ? p.ActionId : null);

    private static FixDecision? LatestWith(IReadOnlyList<FixDecision> history, string id, string status) =>
        DecisionLog.Latest(history.Where(d => d.Status == status).ToList(), id);

    private string BackupDir(string id) => Path.Combine(backupRoot, id);

    // .NET '$' also matches before a final newline, so the pattern alone would let "fix-...\n" through.
    private static bool ValidId(string? id) => id is not null && ProposalLimits.IdPattern.IsMatch(id) && !id.EndsWith('\n');

    private static bool Matches(Proposal? p, string id) => p is not null && string.Equals(p.Id, id, StringComparison.Ordinal);

    private static StepResult Safe(Func<StepResult> step)
    {
        try
        {
            return step() ?? new StepResult(false, "nessun esito");
        }
        catch (Exception ex)
        {
            return new StepResult(false, ex.Message);
        }
    }

    private static EngineResult BadId() => Refuse("Id non valido: deve essere fix- seguito da 12 cifre esadecimali minuscole.");
    private static EngineResult NotFound() => Refuse("Proposta non trovata.");
    private static EngineResult Refuse(string message) => new(false, message, [], false);
}

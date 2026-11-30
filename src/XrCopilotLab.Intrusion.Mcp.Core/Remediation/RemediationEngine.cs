using XrCopilotLab.Intrusion.Mcp.Core.Fixes;

namespace XrCopilotLab.Intrusion.Mcp.Core.Remediation;

/// <param name="Ok">True when the request did what was asked.</param>
/// <param name="NewDecisions">Decisions to append to the decision file, oldest first. Empty on every refusal.</param>
/// <param name="ScheduleRollback">The caller must start the timer that calls <see cref="RemediationEngine.RollbackDue"/>.</param>
/// <param name="CancelRollback">The caller must stop that timer.</param>
public sealed record EngineResult(bool Ok, string Message, IReadOnlyList<FixDecision> NewDecisions, bool ScheduleRollback, bool CancelRollback);

/// <summary>
/// The only code that changes the host. It trusts nothing it reads from the proposal file: the id is checked against
/// <see cref="ProposalLimits.IdPattern"/> before any use, the action comes from the compiled <see cref="FixCatalog"/>
/// and from <paramref name="actions"/>, and received text is never run. It does no file I/O on the proposal or
/// decision files itself: the caller passes the history in and writes the new decisions out.
/// </summary>
/// <param name="persist">
/// Called with each decision as soon as it is made, before the next step runs, so an <c>applying</c> line reaches the
/// decision file before the host is touched. When given, the caller writes decisions through it and must not write
/// <see cref="EngineResult.NewDecisions"/> a second time.
/// </param>
public sealed class RemediationEngine(IHostSystem host, IReadOnlyDictionary<string, IRemediationAction> actions,
    string backupRoot, TimeProvider clock, TimeSpan confirmWindow, Action<FixDecision>? persist = null)
{
    public const string TimerBy = "timer";

    public EngineResult Approve(Proposal? p, string id, IReadOnlyList<FixDecision> history, string by)
    {
        if (!ValidId(id)) return BadId();
        if (!Matches(p, id)) return NotFound();
        if (p!.Kind != FixKinds.Action)
            return Refuse($"È una raccomandazione da seguire a mano, non un'azione dell'esecutore: quando l'hai fatta, lancia `xrc-remediate done {id}`.");

        var info = FixCatalog.Find(p.ActionId);
        if (info is null) return Refuse("Azione sconosciuta: non è nel catalogo dell'esecutore.");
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
        Record(made, id, FixStatus.Applying, by, null, null, null);

        var apply = Safe(() => action.Apply(host, backupDir));
        if (!apply.Ok) return FailAndRollBack(made, action, id, by, "Applicazione non riuscita: " + apply.Detail);

        var verify = Safe(() => action.Verify(host));
        if (!verify.Ok) return FailAndRollBack(made, action, id, by, "Verifica non superata: " + verify.Detail);

        if (info.Risk == FixRisk.Lockout)
        {
            var rollbackAt = clock.GetUtcNow() + confirmWindow;
            Record(made, id, FixStatus.AwaitingConfirm, by, verify.Detail, null, rollbackAt);
            var minutes = (int)Math.Round(confirmWindow.TotalMinutes);
            return new EngineResult(true,
                $"Applicata. Apri una NUOVA sessione SSH e lancia `xrc-remediate confirm {id}`. Se non ci riesci, fra {minutes} minuti torna tutto com'era.",
                made, ScheduleRollback: true, CancelRollback: false);
        }

        Record(made, id, FixStatus.Done, by, verify.Detail, Verified, null);
        return new EngineResult(true, "Applicata e verificata.", made, false, false);
    }

    public EngineResult Reject(Proposal? p, string id, IReadOnlyList<FixDecision> history, string by)
    {
        if (!ValidId(id)) return BadId();
        if (!Matches(p, id)) return NotFound();
        var status = Status(p!, history);
        if (status != FixStatus.Proposed) return Refuse($"Si può rifiutare solo una proposta in attesa (stato {status}).");

        var made = new List<FixDecision>();
        Record(made, id, FixStatus.Rejected, by, null, null, null);
        return new EngineResult(true, "Proposta rifiutata.", made, false, false);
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
        Record(made, id, FixStatus.Done, by, null, null, null);
        return new EngineResult(true, "Raccomandazione segnata come fatta.", made, false, false);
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
        Record(made, id, FixStatus.Done, by, "Confermata: accesso verificato da una nuova sessione.", Verified, null);
        return new EngineResult(true, "Confermata: la modifica resta.", made, false, CancelRollback: true);
    }

    /// <summary>Called by the rollback timer: nobody confirmed in time, put everything back.</summary>
    public EngineResult RollbackDue(Proposal? p, string id, IReadOnlyList<FixDecision> history)
    {
        if (!ValidId(id)) return BadId();
        var status = DecisionLog.Latest(history, id)?.Status;
        if (status != FixStatus.AwaitingConfirm) return Refuse($"Niente da annullare (stato {status ?? FixStatus.Proposed}).");
        if (!Matches(p, id) || ActionFor(p!) is not { } action) return NotFound();

        var made = new List<FixDecision>();
        var rb = Safe(() => action.Rollback(host, BackupDir(id)));
        if (!rb.Ok)
        {
            Record(made, id, FixStatus.Failed, TimerBy, "Ripristino automatico non riuscito: " + rb.Detail, null, null);
            return new EngineResult(false, "Ripristino non riuscito: controlla il server a mano. " + rb.Detail, made, false, false);
        }
        Record(made, id, FixStatus.RolledBack, TimerBy, "Nessuna conferma in tempo: " + rb.Detail, null, null);
        return new EngineResult(true, "Nessuna conferma in tempo: tutto è tornato com'era.", made, false, false);
    }

    /// <summary>
    /// Go back on purpose after <c>done</c>, or as best effort after a run that stopped while <c>applying</c>.
    /// A failed rollback records nothing, so the person can fix the cause and run it again.
    /// </summary>
    public EngineResult Undo(Proposal? p, string id, IReadOnlyList<FixDecision> history, string by)
    {
        if (!ValidId(id)) return BadId();
        if (!Matches(p, id)) return NotFound();
        if (p!.Kind != FixKinds.Action) return Refuse("Una raccomandazione libera non si annulla dall'esecutore: è stata eseguita a mano.");
        if (ActionFor(p) is not { } action) return Refuse("Azione non disponibile nell'esecutore: va annullata a mano.");
        var status = Status(p, history);
        if (status is not (FixStatus.Done or FixStatus.Applying))
            return Refuse($"Si annulla solo una modifica applicata (stato {status}).");

        var rb = Safe(() => action.Rollback(host, BackupDir(id)));
        if (!rb.Ok) return Refuse("Ripristino non riuscito, lo stato non cambia: controlla il server e riprova. " + rb.Detail);

        var made = new List<FixDecision>();
        Record(made, id, FixStatus.Undone, by, rb.Detail, null, null);
        return new EngineResult(true, "Modifica annullata: tutto è tornato com'era.", made, false, false);
    }

    private const string Verified = "verified";

    private EngineResult FailAndRollBack(List<FixDecision> made, IRemediationAction action, string id, string by, string why)
    {
        var rb = Safe(() => action.Rollback(host, BackupDir(id)));
        var detail = rb.Ok ? $"{why}. Ripristino eseguito: {rb.Detail}" : $"{why}. Ripristino non riuscito: {rb.Detail}";
        Record(made, id, FixStatus.Failed, by, detail, null, null);
        var message = rb.Ok
            ? $"{why}. Tutto è tornato com'era."
            : $"{why}. Ripristino non riuscito: controlla il server a mano. {rb.Detail}";
        return new EngineResult(false, message, made, false, false);
    }

    private void Record(List<FixDecision> made, string id, string status, string by, string? detail, string? verification,
        DateTimeOffset? rollbackAt)
    {
        var d = new FixDecision(id, status, clock.GetUtcNow(), by, detail, verification, rollbackAt);
        made.Add(d);
        persist?.Invoke(d);
    }

    /// <summary>The current status: the latest decision, else proposed or expired by age (as the page shows it).</summary>
    private string Status(Proposal p, IReadOnlyList<FixDecision> history) =>
        DecisionLog.Latest(history, p.Id)?.Status
        ?? (clock.GetUtcNow() - p.ProposedAt > ProposalLimits.Expiry ? FixStatus.Expired : FixStatus.Proposed);

    private IRemediationAction? ActionFor(Proposal p) =>
        FixCatalog.Find(p.ActionId) is { ManualOnly: false } info && actions.TryGetValue(info.Id, out var a) ? a : null;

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
    private static EngineResult Refuse(string message) => new(false, message, [], false, false);
}

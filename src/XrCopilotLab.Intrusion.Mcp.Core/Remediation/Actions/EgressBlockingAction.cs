using System.Text.Json;
using static XrCopilotLab.Intrusion.Mcp.Core.Remediation.Actions.ActionSteps;

namespace XrCopilotLab.Intrusion.Mcp.Core.Remediation.Actions;

/// <summary>
/// Switches one half of the egress filter (DNS or IP) from observation to blocking: the mode file holds exactly
/// <c>observe</c> or <c>block</c>, and <c>xrcopilotlab-egress-apply.service</c> (root, not this code) applies it, tries
/// it for real and writes <c>state.json</c>. Verify trusts that file: its mode is what the unit really applied, so a
/// stale state reads "observe" and fails.
/// </summary>
public sealed class EgressBlockingAction : IRemediationAction
{
    public const string StateFile = "/var/lib/xrcopilotlab-egress/state.json";
    public const string ApplyUnit = "xrcopilotlab-egress-apply.service";

    public static readonly EgressBlockingAction Dns = new("egress-dns-blocking", "/etc/xrcopilotlab-egress/dns-mode", "dns", 1000);
    public static readonly EgressBlockingAction Ip = new("egress-ip-blocking", "/etc/xrcopilotlab-egress/ip-mode", "ip", 100);

    private readonly string _modeFile;
    private readonly string _key;
    private readonly int _minLoaded;

    private EgressBlockingAction(string id, string modeFile, string key, int minLoaded)
    {
        Id = id;
        _modeFile = modeFile;
        _key = key;
        _minLoaded = minLoaded;
    }

    public string Id { get; }

    public StepResult Precheck(IHostSystem h)
    {
        if (h.ReadFile(_modeFile) is not { } mode) return Fail($"{_modeFile} non trovato: il filtro non è stato installato dal toolkit");
        if (mode.Trim() != "observe") return Fail($"{_modeFile} non contiene «observe» (trovato: «{mode.Trim()}»): il blocco è già acceso o il file va controllato a mano");

        var part = ReadPart(h, out var problem);
        if (part is null) return Fail(problem!);
        if (!part.Value.TryGetProperty("loaded", out var loaded) || !loaded.TryGetInt64(out var count))
            return Fail($"{StateFile} non riporta quante voci sono caricate per «{_key}»");
        if (count < _minLoaded)
            return Fail($"l'elenco caricato ha {count} voci, ne servono almeno {_minLoaded}: aspetta l'aggiornamento (`sudo xrc-egress update`) e riprova");

        if (_key == "dns" && !Active(h, "unbound")) return Fail("Unbound non risulta attivo: il blocco dei siti non può funzionare");
        return Ok($"il filtro osserva, {count} voci caricate");
    }

    public StepResult Apply(IHostSystem h, string backupDir)
    {
        var written = SaveAndWrite(h, backupDir, _modeFile, "block\n");
        if (!written.Ok) return written;
        var restart = Systemctl(h, "restart", ApplyUnit);
        if (restart.ExitCode == 0) return Ok($"{_modeFile} = block, {ApplyUnit} riavviato");

        var restore = Restore(h, backupDir, _modeFile, out _, out _);
        var again = Systemctl(h, "restart", ApplyUnit);
        return Fail($"{ApplyUnit} non riparte ({Short(restart.Output)}); {restore.Detail}" +
                    (again.ExitCode == 0 ? "" : $"; nemmeno il riavvio dopo il ripristino riesce ({Short(again.Output)})"));
    }

    public StepResult Verify(IHostSystem h)
    {
        var part = ReadPart(h, out var problem);
        if (part is null) return Fail(problem!);
        var mode = part.Value.TryGetProperty("mode", out var m) && m.ValueKind == JsonValueKind.String ? m.GetString() : null;
        var probe = part.Value.TryGetProperty("probe", out var p) && p.ValueKind == JsonValueKind.String ? p.GetString() : null;
        if (mode != "block") return Fail($"{StateFile} riporta modalità «{mode}» per «{_key}»: il blocco non è stato applicato");
        if (probe != "ok") return Fail($"la prova dal vivo del blocco non è riuscita (esito «{probe}»): {Detail(part.Value)}");
        return Ok("blocco applicato e prova dal vivo riuscita");
    }

    public StepResult Rollback(IHostSystem h, string backupDir)
    {
        // The safe state is always observation: a block left on could cut the whole office off the internet, and the
        // overdue-rollback timer must be able to recover it. So when the saved copy cannot be put back (none, a first
        // install, or the file changed by hand since Apply) observation is forced.
        var restore = Restore(h, backupDir, _modeFile, out var hadCopy, out _);
        var note = restore.Detail;
        if (!restore.Ok || !hadCopy)
        {
            try { h.WriteFile(_modeFile, "observe\n"); }
            catch (Exception ex) { return Fail($"{_modeFile} non si riesce a rimettere in osservazione: {ex.Message}"); }
            note = restore.Ok ? "nessuna copia da ripristinare, osservazione imposta" : $"osservazione imposta ({restore.Detail})";
        }
        var restart = Systemctl(h, "restart", ApplyUnit);
        return restart.ExitCode == 0
            ? Ok($"{_modeFile} = observe, {ApplyUnit} riavviato; {note}")
            : Fail($"{_modeFile} rimesso in osservazione, ma {ApplyUnit} non riparte: {Short(restart.Output)}");
    }

    private static string Detail(JsonElement part) =>
        part.TryGetProperty("detail", out var d) && d.ValueKind == JsonValueKind.String ? Short(d.GetString()!) : "nessun dettaglio";

    // The section of state.json for this filter, or null with the reason in Italian.
    private JsonElement? ReadPart(IHostSystem h, out string? problem)
    {
        problem = null;
        if (h.ReadFile(StateFile) is not { } text) { problem = $"{StateFile} non trovato: il filtro non ha ancora applicato le liste"; return null; }
        try
        {
            using var doc = JsonDocument.Parse(text);
            if (doc.RootElement.ValueKind == JsonValueKind.Object && doc.RootElement.TryGetProperty(_key, out var part) && part.ValueKind == JsonValueKind.Object)
                return part.Clone();
            problem = $"{StateFile} non ha la sezione «{_key}»";
        }
        catch (JsonException)
        {
            problem = $"{StateFile} non è un JSON valido";
        }
        return null;
    }
}

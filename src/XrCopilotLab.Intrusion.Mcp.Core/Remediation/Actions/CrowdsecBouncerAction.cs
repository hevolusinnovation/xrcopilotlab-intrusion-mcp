using System.Text.Json;
using XrCopilotLab.Intrusion.Mcp.Core.Crowdsec;
using static XrCopilotLab.Intrusion.Mcp.Core.Remediation.Actions.ActionSteps;

namespace XrCopilotLab.Intrusion.Mcp.Core.Remediation.Actions;

/// <summary>
/// Switches CrowdSec's firewall bouncer on: what CrowdSec decides (an attack it recognised, not a scan) is then dropped
/// by the host's firewall. The mode file holds exactly <c>off</c> or <c>on</c>, and
/// <c>xrcopilotlab-crowdsec-bouncer-apply.service</c> (root, not this code: the sandbox has no network and cannot see
/// iptables or CrowdSec's API) enables or disables the bouncer and writes <c>state.json</c> with what it really found.
/// Verify trusts that file, as for the egress filter.
/// </summary>
public sealed class CrowdsecBouncerAction : IRemediationAction
{
    public const string ConfDir = "/etc/xrcopilotlab-crowdsec";
    public const string ModeFile = ConfDir + "/bouncer-mode";
    public const string StateFile = "/var/lib/xrcopilotlab-crowdsec/state.json";
    public const string ApplyUnit = "xrcopilotlab-crowdsec-bouncer-apply.service";
    public const string BouncerUnit = "crowdsec-firewall-bouncer";
    public const string BouncerPackage = "crowdsec-firewall-bouncer-iptables";
    public const string BouncerConfig = "/etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml.local";
    public const string Marker = "Written by xrcopilotlab-intrusion-mcp";

    public string Id => "crowdsec-enable-bouncer";

    public StepResult Precheck(IHostSystem h)
    {
        var pkg = h.Run("dpkg-query", "-W", "-f=${Status}", BouncerPackage);
        if (pkg.ExitCode != 0 || !pkg.Output.Contains("install ok installed", StringComparison.Ordinal))
            return Fail($"{BouncerPackage} non è installato: reinstalla con `sudo ./install.sh --with crowdsec`");
        if (h.ReadFile(BouncerConfig) is not { } conf || !conf.Contains(Marker, StringComparison.Ordinal))
            return Fail($"{BouncerConfig} non è quello scritto dal toolkit: reinstalla con `sudo ./install.sh --with crowdsec`");
        if (h.ReadFile(ModeFile) is not { } mode) return Fail($"{ModeFile} non trovato: il bouncer non è stato installato dal toolkit");
        if (mode.Trim() != "off") return Fail($"{ModeFile} non contiene «off» (trovato: «{mode.Trim()}»): il bouncer è già acceso o il file va controllato a mano");

        if (h.ReadFile(CrowdsecWhitelist.FilePath) is not { } whitelist || !whitelist.Contains("name: " + CrowdsecWhitelist.Name, StringComparison.Ordinal))
            return Fail($"{CrowdsecWhitelist.FilePath} non trovato: senza lista bianca il bouncer potrebbe bloccare chi amministra il server. Reinstalla con `sudo ./install.sh --with crowdsec`");
        var site = h.ReadFile(CrowdsecWhitelist.SiteEnv)?.Split('\n') ?? [];
        if (CrowdsecWhitelist.Missing(site, whitelist) is { Count: > 0 } missing)
            return Fail($"la lista bianca di CrowdSec non contiene {string.Join(", ", missing)} (TRUSTED_SOURCES): reinstalla con `sudo ./install.sh` per riscriverla, poi riprova");

        if (!Active(h, "crowdsec")) return Fail("CrowdSec non risulta attivo: il bouncer non avrebbe decisioni da applicare");
        if (Active(h, BouncerUnit)) return Fail($"{BouncerUnit} è già attivo ma {ModeFile} dice «off»: va controllato a mano");
        var trusted = CrowdsecWhitelist.TrustedFromSiteEnv(site).Count;
        return Ok($"bouncer installato e spento, lista bianca con {(trusted == 0 ? "loopback e VPN (nessuna TRUSTED_SOURCES)" : $"{trusted} indirizzi fidati")}");
    }

    public StepResult Apply(IHostSystem h, string backupDir)
    {
        var written = SaveAndWrite(h, backupDir, ModeFile, "on\n");
        if (!written.Ok) return written;
        var restart = Systemctl(h, "restart", ApplyUnit);
        if (restart.ExitCode == 0) return Ok($"{ModeFile} = on, {ApplyUnit} riavviato");

        var restore = Restore(h, backupDir, ModeFile, out _, out _);
        var again = Systemctl(h, "restart", ApplyUnit);
        return Fail($"{ApplyUnit} non riesce ad accendere il bouncer ({Short(restart.Output)}); {restore.Detail}" +
                    (again.ExitCode == 0 ? "" : $"; nemmeno il riavvio dopo il ripristino riesce ({Short(again.Output)})"));
    }

    public StepResult Verify(IHostSystem h)
    {
        if (h.ReadFile(StateFile) is not { } text) return Fail($"{StateFile} non trovato: l'unità non ha applicato la modalità");
        try
        {
            using var doc = JsonDocument.Parse(text);
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object) return Fail($"{StateFile} non è un oggetto JSON");
            var mode = Str(root, "mode");
            if (mode != "on") return Fail($"{StateFile} riporta modalità «{mode}»: il bouncer non è stato acceso");
            if (!Bool(root, "active")) return Fail($"{BouncerUnit} non risulta attivo: {Str(root, "detail") ?? "nessun dettaglio"}");
            if (!Bool(root, "rules")) return Fail($"le regole del bouncer non sono nel firewall: {Str(root, "detail") ?? "nessun dettaglio"}");
            return Ok($"bouncer attivo, regole nel firewall ({(root.TryGetProperty("blocked", out var b) && b.TryGetInt64(out var n) ? n : 0)} indirizzi bloccati ora)");
        }
        catch (JsonException)
        {
            return Fail($"{StateFile} non è un JSON valido");
        }
    }

    public StepResult Rollback(IHostSystem h, string backupDir)
    {
        // The safe state is off: the overdue-rollback timer must be able to recover an administrator locked out by it.
        // A saved copy that cannot be put back (none, or the file changed by hand) gives way to "off".
        var restore = Restore(h, backupDir, ModeFile, out var hadCopy, out _);
        var note = restore.Detail;
        if (!restore.Ok || !hadCopy)
        {
            try { h.WriteFile(ModeFile, "off\n"); }
            catch (Exception ex) { return Fail($"{ModeFile} non si riesce a rimettere su «off»: {ex.Message}"); }
            note = restore.Ok ? "nessuna copia da ripristinare, «off» imposto" : $"«off» imposto ({restore.Detail})";
        }
        var restart = Systemctl(h, "restart", ApplyUnit);
        return restart.ExitCode == 0
            ? Ok($"{ModeFile} = off, {ApplyUnit} riavviato; {note}")
            : Fail($"{ModeFile} rimesso su «off», ma {ApplyUnit} non riparte: {Short(restart.Output)}");
    }

    private static string? Str(JsonElement e, string name) =>
        e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;

    private static bool Bool(JsonElement e, string name) =>
        e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.True;
}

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
    /// <summary>The consent the bouncer's unit waits for (<c>ConditionPathExists</c>): written only by the apply unit.</summary>
    public const string FlagFile = ConfDir + "/bouncer-enabled";
    public const string StateFile = "/var/lib/xrcopilotlab-crowdsec/state.json";
    public const string ApplyUnit = "xrcopilotlab-crowdsec-bouncer-apply.service";
    public const string BouncerUnit = "crowdsec-firewall-bouncer";
    public const string BouncerPackage = "crowdsec-firewall-bouncer-iptables";
    public const string NftablesPackage = "crowdsec-firewall-bouncer-nftables";
    public const string BouncerConfig = "/etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml.local";
    public const string Marker = "Written by xrcopilotlab-intrusion-mcp";

    public string Id => "crowdsec-enable-bouncer";

    public StepResult Precheck(IHostSystem h)
    {
        // A bouncer the toolkit did not install (no mode file of ours) is the customer's: never taken over.
        if (h.ReadFile(ModeFile) is not { } mode)
            return Installed(h, BouncerPackage) || Installed(h, NftablesPackage)
                ? Fail("bouncer gestito dal cliente: è stato installato senza il toolkit (manca " + ModeFile + "), il toolkit non lo tocca. Accendilo e configuralo tu, con la lista bianca degli indirizzi da cui amministri")
                : Fail($"{BouncerPackage} non è installato: reinstalla con `sudo ./install.sh --with crowdsec`");
        if (!Installed(h, BouncerPackage))
            return Fail($"{BouncerPackage} non è installato: reinstalla con `sudo ./install.sh --with crowdsec`");
        if (h.ReadFile(BouncerConfig) is not { } conf || !conf.Contains(Marker, StringComparison.Ordinal))
            return Fail($"{BouncerConfig} non è quello scritto dal toolkit: reinstalla con `sudo ./install.sh --with crowdsec`");
        if (mode.Trim() != "off") return Fail($"{ModeFile} non contiene «off» (trovato: «{mode.Trim()}»): il bouncer è già acceso o il file va controllato a mano");

        if (h.ReadFile(CrowdsecWhitelist.FilePath) is not { } whitelist || !whitelist.Contains("name: " + CrowdsecWhitelist.Name, StringComparison.Ordinal))
            return Fail($"{CrowdsecWhitelist.FilePath} non trovato: senza lista bianca il bouncer potrebbe bloccare chi amministra il server. Reinstalla con `sudo ./install.sh --with crowdsec`");
        var site = h.ReadFile(CrowdsecWhitelist.SiteEnv)?.Split('\n') ?? [];
        if (CrowdsecWhitelist.Missing(site, whitelist) is { Count: > 0 } missing)
            return Fail($"la lista bianca di CrowdSec non contiene {string.Join(", ", missing)} (TRUSTED_SOURCES): reinstalla con `sudo ./install.sh` per riscriverla, poi riprova");

        // Nothing says where the administrators work from: the bouncer could drop them with nothing to stop it.
        if (CrowdsecWhitelist.TrustedFromSiteEnv(site).Count == 0 && h.ReadFile(CrowdsecWhitelist.VpnEnv) is null)
            return Fail("nessun indirizzo fidato (TRUSTED_SOURCES vuoto) e nessuna VPN: il bouncer potrebbe bloccare anche te. " +
                        "Reinstalla con `sudo TRUSTED_SOURCES=\"<il tuo IP pubblico>\" ./install.sh`, poi riprova");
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
            if (!Bool(root, "flag")) return Fail($"{FlagFile} non c'è: l'unità del bouncer non può partire");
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
        if (restart.ExitCode != 0) return Fail($"{ModeFile} rimesso su «off», ma {ApplyUnit} non riparte: {Short(restart.Output)}");
        // Off means off: the bouncer stopped and none of its rules left in the firewall, as the unit found them.
        var state = ReadState(h, out var problem);
        if (state is null) return Fail($"{ModeFile} = off, ma {problem}: controlla con `sudo xrc-crowdsec status`");
        var (m, flag, active, rules) = state.Value;
        if (m != "off" || flag || active || rules)
            return Fail($"{ModeFile} = off, ma {StateFile} riporta modalità «{m}», consenso {(flag ? "ancora presente" : "tolto")}, bouncer {(active ? "attivo" : "fermo")}, regole {(rules ? "ancora nel firewall" : "tolte")}: controlla con `sudo xrc-crowdsec status`");
        return Ok($"{ModeFile} = off, bouncer fermo e regole tolte dal firewall; {note}");
    }

    private static bool Installed(IHostSystem h, string package) =>
        h.Run("dpkg-query", "-W", "-f=${Status}", package) is { ExitCode: 0 } r && r.Output.Contains("install ok installed", StringComparison.Ordinal);

    private static (string? Mode, bool Flag, bool Active, bool Rules)? ReadState(IHostSystem h, out string? problem)
    {
        problem = null;
        if (h.ReadFile(StateFile) is not { } text) { problem = $"{StateFile} non trovato"; return null; }
        try
        {
            using var doc = JsonDocument.Parse(text);
            if (doc.RootElement.ValueKind == JsonValueKind.Object)
                return (Str(doc.RootElement, "mode"), Bool(doc.RootElement, "flag"), Bool(doc.RootElement, "active"), Bool(doc.RootElement, "rules"));
            problem = $"{StateFile} non è un oggetto JSON";
        }
        catch (JsonException) { problem = $"{StateFile} non è un JSON valido"; }
        return null;
    }

    private static string? Str(JsonElement e, string name) =>
        e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;

    private static bool Bool(JsonElement e, string name) =>
        e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.True;
}

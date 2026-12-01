using static XrCopilotLab.Intrusion.Mcp.Core.Remediation.Actions.ActionSteps;

namespace XrCopilotLab.Intrusion.Mcp.Core.Remediation.Actions;

/// <summary>
/// Turns the toolkit's ModSecurity from detection only to blocking: <c>SecRuleEngine On</c> in the main file that
/// <c>install.sh --with modsecurity</c> writes. Only that line changes; the sites' files, and the <c>modsecurity off;</c>
/// that keeps the toolkit's own API out of the WAF, are not touched. The precheck reads the configuration nginx really
/// uses (<c>nginx -T</c>): that file must be loaded, and every server or location proxying to the toolkit's API must
/// have the WAF off, or blocking would cut XRCopilotLab and the monitoring page off.
/// </summary>
public sealed class WafBlockingAction : IRemediationAction
{
    public const string MainConf = "/etc/modsecurity/xrcopilotlab/main.conf";
    public const string RulesDirective = "modsecurity_rules_file " + MainConf;
    private const string Api = "127.0.0.1:8470 (o localhost, [::1], o un upstream verso di loro)";

    public string Id => "waf-enable-blocking";

    public StepResult Precheck(IHostSystem h)
    {
        if (h.ReadFile(MainConf) is not { } conf) return Fail($"{MainConf} non trovato: ModSecurity non è stato installato dal toolkit");
        var engines = Engines(conf);
        if (engines is not ["DetectionOnly"])
            return Fail($"{MainConf} non ha una sola riga «SecRuleEngine DetectionOnly» (trovato: {(engines.Count == 0 ? "nessuna" : string.Join(", ", engines))}): va controllato a mano");

        var dump = h.Run("nginx", "-T");
        if (dump.ExitCode != 0) return Fail("nginx -T non riesce, non si può leggere la configurazione effettiva: " + Short(dump.Output));
        return ApiExclusionProblem(dump.Output) is { } problem
            ? Fail(problem)
            : Ok("ModSecurity è in sola osservazione, nginx carica le regole del toolkit e l'API del toolkit è esclusa");
    }

    /// <summary>
    /// Null when an <c>nginx -T</c> dump loads <see cref="MainConf"/> and every block proxying to the toolkit's API
    /// gets <c>modsecurity off</c> from itself or the nearest enclosing block that sets it. Otherwise why not, in Italian.
    /// </summary>
    internal static string? ApiExclusionProblem(string dump)
    {
        var root = new NginxBlock(null);
        var current = root;
        var rulesLoaded = false;
        var proxies = new List<(NginxBlock Block, string Host)>();
        var apiUpstreams = new HashSet<string>(StringComparer.Ordinal);
        var words = new List<string>();
        foreach (var raw in dump.Split('\n'))
        {
            var line = raw.TrimEnd('\r');
            // Each file of the dump starts again at the top: an unbalanced file does not shift the next one.
            if (line.StartsWith("# configuration file ", StringComparison.Ordinal)) { current = root; words.Clear(); continue; }
            foreach (var token in Tokens(line))
            {
                switch (token)
                {
                    case ";":
                        if (words is ["modsecurity", var value]) current.ModSecurity = value.ToLowerInvariant();
                        else if (words is ["modsecurity_rules_file", MainConf]) rulesLoaded = true;
                        else if (words is ["proxy_pass", var target]) proxies.Add((current, ProxyHost(target)));
                        else if (words is ["server", var address, ..] && current.Upstream is { } upstream && IsApi(address)) apiUpstreams.Add(upstream);
                        words.Clear();
                        break;
                    case "{":
                        current = new NginxBlock(current) { Upstream = words is ["upstream", var name] ? name : null };
                        words.Clear();
                        break;
                    case "}":
                        current = current.Parent ?? root;
                        words.Clear();
                        break;
                    default:
                        words.Add(token);
                        break;
                }
            }
        }

        if (!rulesLoaded)
            return $"nginx non carica «{RulesDirective}» (nginx -T): il blocco non avrebbe effetto, va controllata a mano l'installazione di ModSecurity (install.sh --with modsecurity)";
        const string How = "aggiungi «modsecurity off;» nel blocco server che pubblica l'API (come fa dashboard.sh per la pagina di monitoraggio), " +
                           "poi `sudo nginx -t && sudo systemctl reload nginx`, e riprova";
        var toApi = proxies.Where(p => IsApi(p.Host) || apiUpstreams.Contains(p.Host)).Select(p => p.Block).ToList();
        if (toApi.Count == 0)
            return $"nessun blocco di nginx inoltra a {Api} (l'API del toolkit): non si può verificare che il WAF la escluda. Se l'API passa da nginx, {How}";
        if (toApi.Any(b => b.Effective() != "off"))
            return $"un blocco di nginx inoltra a {Api} (l'API del toolkit) senza «modsecurity off;»: con il blocco attivo il WAF fermerebbe anche XRCopilotLab e la pagina. Per rimediare {How}";
        return null;
    }

    // The host[:port] of a proxy_pass target: scheme and path dropped (http://localhost:8470/api/ -> localhost:8470).
    private static string ProxyHost(string target)
    {
        var rest = target;
        var scheme = rest.IndexOf("://", StringComparison.Ordinal);
        if (scheme >= 0) rest = rest[(scheme + 3)..];
        var slash = rest.IndexOf('/');
        return slash >= 0 ? rest[..slash] : rest;
    }

    // The toolkit's API: port 8470 on this host, however it is written.
    private static bool IsApi(string hostAndPort) =>
        hostAndPort is "127.0.0.1:8470" or "localhost:8470" or "[::1]:8470";

    // The words, quoted strings and ; { } of one line, comments dropped.
    private static IEnumerable<string> Tokens(string line)
    {
        var word = new System.Text.StringBuilder();
        char quote = '\0';
        for (var i = 0; i < line.Length; i++)
        {
            var c = line[i];
            if (quote != '\0')
            {
                if (c == '\\' && i + 1 < line.Length) word.Append(line[++i]);
                else if (c == quote) quote = '\0';
                else word.Append(c);
                continue;
            }
            if (c == '#') break;
            if (c is '"' or '\'') { quote = c; continue; }
            if (char.IsWhiteSpace(c) || c is ';' or '{' or '}')
            {
                if (word.Length > 0) { yield return word.ToString(); word.Clear(); }
                if (c is ';' or '{' or '}') yield return c.ToString();
                continue;
            }
            word.Append(c);
        }
        if (word.Length > 0) yield return word.ToString();
    }

    private sealed class NginxBlock(NginxBlock? parent)
    {
        public NginxBlock? Parent { get; } = parent;
        public string? ModSecurity { get; set; }
        /// <summary>The name, when this block is <c>upstream &lt;name&gt; { … }</c>.</summary>
        public string? Upstream { get; init; }

        /// <summary>The nearest <c>modsecurity</c> value, this block first; null when nothing sets it.</summary>
        public string? Effective()
        {
            for (var b = this; b is not null; b = b.Parent)
                if (b.ModSecurity is { } v) return v;
            return null;
        }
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

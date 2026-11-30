using System.Text.RegularExpressions;
using XrCopilotLab.Intrusion.Mcp.Core.Audit;
using static XrCopilotLab.Intrusion.Mcp.Core.Remediation.Actions.ActionSteps;

namespace XrCopilotLab.Intrusion.Mcp.Core.Remediation.Actions;

/// <summary>
/// Sets <c>ssl_protocols TLSv1.2 TLSv1.3;</c> at http level in <c>/etc/nginx/nginx.conf</c>, the default every site
/// inherits. A site (or a file it includes, like certbot's options-ssl-nginx.conf) that sets old protocols itself
/// still wins: <see cref="Verify"/> reads the whole configuration with <c>nginx -T</c> and fails naming that file, so
/// the engine rolls the change back and the file is left for a person to fix.
/// </summary>
public sealed partial class NginxModernTlsAction : IRemediationAction
{
    public const string NginxConf = "/etc/nginx/nginx.conf";
    private const string Directive = "ssl_protocols TLSv1.2 TLSv1.3;";

    public string Id => "nginx-modern-tls";

    public StepResult Precheck(IHostSystem h)
    {
        if (h.ReadFile(NginxConf) is not { } conf) return Fail($"{NginxConf} non trovato");
        return Rewrite(conf, out var error) is null ? Fail(error) : Ok("blocco http trovato in " + NginxConf);
    }

    public StepResult Apply(IHostSystem h, string backupDir)
    {
        if (h.ReadFile(NginxConf) is not { } conf) return Fail($"{NginxConf} non trovato");
        if (Rewrite(conf, out var error) is not { } updated) return Fail(error);

        var written = SaveAndWrite(h, backupDir, NginxConf, updated);
        if (!written.Ok) return written;

        var test = h.Run("nginx", "-t");
        if (test.ExitCode != 0)
        {
            var restore = Restore(h, backupDir, NginxConf, out _, out _);
            return Fail($"nginx -t rifiuta la configurazione ({Short(test.Output)}); {restore.Detail}");
        }

        var reload = Systemctl(h, "reload", "nginx");
        return reload.ExitCode == 0 ? Ok($"{NginxConf}: {Directive} a livello http, nginx ricaricato") : Fail("nginx non si ricarica: " + Short(reload.Output));
    }

    public StepResult Verify(IHostSystem h)
    {
        var dump = h.Run("nginx", "-T");
        if (dump.ExitCode != 0) return Fail("nginx -T non riesce: " + Short(dump.Output));
        var old = OldProtocolsByFile(dump.Output);
        if (old.Count > 0)
            return Fail("protocolli vecchi ancora impostati: " + string.Join("; ", old) + ". Quei file vanno cambiati a mano");
        if (!Active(h, "nginx")) return Fail("nginx non risulta attivo");
        return Ok("nginx -T: nessun ssl_protocols con versioni vecchie, nginx attivo");
    }

    public StepResult Rollback(IHostSystem h, string backupDir) => RestoreAndReload(h, backupDir, NginxConf, ["nginx", "-t"], "nginx");

    /// <summary>
    /// "TLSv1 TLSv1.1 in /path" for each file of an <c>nginx -T</c> dump with an ssl_protocols directive naming an old
    /// protocol. The dump puts <c># configuration file &lt;path&gt;:</c> before each file; comments are ignored.
    /// </summary>
    internal static List<string> OldProtocolsByFile(string dump)
    {
        var result = new List<string>();
        var file = "nginx -T";
        var section = new List<string>();
        void Flush()
        {
            var (_, old) = HardeningParsers.NginxTls(string.Join('\n', section));
            if (old.Count > 0) result.Add($"{string.Join(' ', old)} in {file}");
            section.Clear();
        }
        foreach (var line in dump.Split('\n'))
        {
            if (FileHeader().Match(line.TrimEnd('\r')) is { Success: true } m)
            {
                Flush();
                file = m.Groups[1].Value;
            }
            else section.Add(line);
        }
        Flush();
        return result;
    }

    /// <summary>
    /// nginx.conf with every ssl_protocols directly inside <c>http {}</c> replaced, or one inserted after <c>http {</c>
    /// when there is none. Null, with the reason, for any layout this line-based edit cannot be sure about: no or
    /// several http blocks, <c>{</c> not on the <c>http</c> line, a directive spread over several lines.
    /// </summary>
    internal static string? Rewrite(string conf, out string error)
    {
        error = "";
        var lines = conf.Split('\n');
        var depth = 0;
        int httpLine = -1, replaced = 0;
        var insideHttp = false;
        string? indent = null;
        for (var i = 0; i < lines.Length; i++)
        {
            var code = Code(lines[i]).Trim();
            var start = depth;
            if (start == 0 && HttpOpen().IsMatch(code))
            {
                if (httpLine >= 0) { error = $"{NginxConf} ha più di un blocco http: va cambiato a mano"; return null; }
                if (!HttpOnly().IsMatch(code)) { error = $"in {NginxConf} il blocco http ha altro sulla stessa riga: va cambiato a mano"; return null; }
                httpLine = i;
                insideHttp = true;
            }
            else if (start == 0 && Regex.IsMatch(code, @"^http\b"))
            {
                error = $"in {NginxConf} la graffa del blocco http non è sulla stessa riga: va cambiato a mano";
                return null;
            }

            var inHttp = insideHttp && i > httpLine && start == 1;
            if (inHttp && code.Length > 0) indent ??= lines[i][..(lines[i].Length - lines[i].TrimStart().Length)];
            if (inHttp && Regex.IsMatch(code, @"^ssl_protocols\b"))
            {
                if (!code.EndsWith(';') || code.Contains('{') || code.Contains('}') || code.Count(c => c == ';') != 1)
                {
                    error = $"in {NginxConf} la riga ssl_protocols {i + 1} non è una direttiva semplice su una riga: va cambiato a mano";
                    return null;
                }
                var lead = lines[i][..(lines[i].Length - lines[i].TrimStart().Length)];
                lines[i] = lead + Directive + (lines[i].EndsWith('\r') ? "\r" : "");
                replaced++;
            }

            depth += Braces(code);
            if (depth < 0) { error = $"{NginxConf}: graffe non bilanciate"; return null; }
            if (depth == 0) insideHttp = false;
        }
        if (httpLine < 0) { error = $"{NginxConf} non ha un blocco http: va cambiato a mano"; return null; }
        if (depth != 0) { error = $"{NginxConf}: graffe non bilanciate"; return null; }
        if (replaced > 0) return string.Join('\n', lines);

        var list = lines.ToList();
        list.Insert(httpLine + 1, (indent ?? "    ") + Directive);
        return string.Join('\n', list);
    }

    // The line without its comment; a '#' inside quotes is not a comment.
    private static string Code(string line)
    {
        char quote = '\0';
        for (var i = 0; i < line.Length; i++)
        {
            var c = line[i];
            if (quote != '\0') { if (c == '\\') i++; else if (c == quote) quote = '\0'; }
            else if (c is '"' or '\'') quote = c;
            else if (c == '#') return line[..i];
        }
        return line;
    }

    // Opening minus closing braces outside quotes.
    private static int Braces(string code)
    {
        int n = 0;
        char quote = '\0';
        for (var i = 0; i < code.Length; i++)
        {
            var c = code[i];
            if (quote != '\0') { if (c == '\\') i++; else if (c == quote) quote = '\0'; }
            else if (c is '"' or '\'') quote = c;
            else if (c == '{') n++;
            else if (c == '}') n--;
        }
        return n;
    }

    [GeneratedRegex(@"^# configuration file (.+):\s*$", RegexOptions.CultureInvariant)]
    private static partial Regex FileHeader();

    [GeneratedRegex(@"^http\s*\{", RegexOptions.CultureInvariant)]
    private static partial Regex HttpOpen();

    [GeneratedRegex(@"^http\s*\{\s*$", RegexOptions.CultureInvariant)]
    private static partial Regex HttpOnly();
}

using System.Globalization;
using System.IO.Compression;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using XrCopilotLab.Intrusion.Mcp.Core.Actions;
using XrCopilotLab.Intrusion.Mcp.Core.Remediation;
using XrCopilotLab.Intrusion.Mcp.Server.Remediation;
using XrCopilotLab.Intrusion.Mcp.Server.Sources;

namespace XrCopilotLab.Intrusion.Mcp.Server.Actions;

/// <summary>
/// The root executor of the agents' actions: the same binary started as <c>… actions &lt;verb&gt;</c>, by
/// <c>xrcopilotlab-actions.service</c> (a systemd path unit starts it when the web service writes actions.json) or by a
/// person with <c>xrc-actions</c>. It reads the actions the web service accepted (never writes them), checks each one
/// again with its own copy of the rules (a web service that was taken over cannot make an agent's request for a network
/// ban or a report look like one an agent may take alone), applies it with fixed programs and arguments, and appends what happened to
/// <c>{state}/decisions.jsonl</c>, which the web service reads.
/// <list type="bullet">
/// <item><c>run</c>: the actions an agent may take alone (keep-evidence, block-address, unblock), at the level allowed;
/// the others wait for a person. A request older than an hour that was never run expires.</item>
/// <item><c>approve | reject &lt;id&gt;</c>: a person decides an action waiting for approval.</item>
/// <item><c>undo &lt;id&gt;</c>: removes a ban an action put.</item>
/// <item><c>off [--undo-all]</c>: no action from agents any more (a switch file), and with <c>--undo-all</c> every ban they put goes. <c>on</c>: they act again.</item>
/// <item><c>status</c>: the actions and their state.</item>
/// </list>
/// Exit 0 ok, 1 refused or failed, 2 usage.
/// </summary>
public static class ActionsCommand
{
    public const string DefaultActions = "/var/lib/xrcopilotlab-intrusion-mcp/actions.json";
    public const string DefaultState = "/var/lib/xrcopilotlab-actions";
    public const string DefaultSiteEnv = "/etc/xrcopilotlab-intrusion-mcp/site.env";
    public const string CrowdsecTool = "/usr/local/sbin/xrc-crowdsec";
    public static readonly TimeSpan Stale = TimeSpan.FromHours(1);
    public const int MaxEvidenceLines = 50_000;
    public const long MaxEvidenceBytes = 20L * 1024 * 1024;

    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);
    private static readonly Regex SafeReason = new("[^A-Za-z0-9 ._-]", RegexOptions.CultureInvariant);

    private const string Usage = """
        uso: actions run | status | on | off [--undo-all]
             actions approve | reject | undo <id>
             opzioni: --actions <file> --state <cartella> --site-env <file> --by <chi>
        """;

    /// <summary>Where the evidence comes from: the log files the toolkit reads (their rotated copies too).</summary>
    public static IReadOnlyList<string> EvidenceGlobs(LogFileOptions logs) =>
    [
        .. logs.AuthFiles, .. logs.Fail2banFiles, .. logs.FirewallFiles, .. logs.WebAccessFiles, .. logs.CrowdsecFiles,
        .. logs.SuricataFiles, .. logs.ModSecurityFiles,
    ];

    public static int Run(string[] args, TextWriter output) =>
        Run(args, output, new LinuxHostSystem(), TimeProvider.System, EvidenceGlobs(new LogFileOptions()));

    internal static int Run(string[] args, TextWriter output, IHostSystem host, TimeProvider clock, IReadOnlyList<string> evidenceGlobs)
    {
        var positional = new List<string>();
        var options = new Dictionary<string, string>();
        var undoAll = false;
        for (var i = 0; i < args.Length; i++)
        {
            if (args[i] == "--undo-all") undoAll = true;
            else if (args[i].StartsWith("--", StringComparison.Ordinal) && i + 1 < args.Length) options[args[i]] = args[++i];
            else if (args[i].StartsWith("--", StringComparison.Ordinal)) { output.WriteLine(Usage); return 2; }
            else positional.Add(args[i]);
        }
        if (positional.Count == 0) { output.WriteLine(Usage); return 2; }
        var verb = positional[0];
        string? id = positional.Count > 1 ? positional[1] : null;
        var needsId = verb is "approve" or "reject" or "undo";
        if (needsId != (positional.Count == 2) || (!needsId && positional.Count != 1) || (undoAll && verb != "off"))
        {
            output.WriteLine(Usage);
            return 2;
        }
        if (id is not null && !ActionPolicy.IdPattern.IsMatch(id))
        {
            output.WriteLine("Id non valido: act- seguito da 12 cifre esadecimali minuscole.");
            return 1;
        }

        var ctx = new Context(
            options.GetValueOrDefault("--actions") ?? DefaultActions,
            options.GetValueOrDefault("--state") ?? DefaultState,
            options.GetValueOrDefault("--site-env") ?? DefaultSiteEnv,
            Clean(options.GetValueOrDefault("--by") ?? Environment.UserName, 120),
            host, clock, evidenceGlobs, output);

        if (!Directory.Exists(ctx.State))
        {
            output.WriteLine($"Esecutore non installato (manca {ctx.State}): rilancia install.sh.");
            return 1;
        }

        using var held = AcquireLock(Path.Combine(ctx.State, "lock"), TimeSpan.FromSeconds(30));
        if (held is null)
        {
            output.WriteLine("Un'altra operazione di xrc-actions è in corso: riprova fra poco.");
            return 1;
        }

        try
        {
            return verb switch
            {
                "run" => RunQueued(ctx),
                "status" => Status(ctx),
                "approve" => Approve(ctx, id!),
                "reject" => Reject(ctx, id!),
                "undo" => Undo(ctx, id!),
                "off" => Off(ctx, undoAll),
                "on" => On(ctx),
                _ => Bad(output),
            };
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            output.WriteLine("Impossibile leggere o scrivere lo stato delle azioni: " + ex.Message);
            return 1;
        }
    }

    private sealed record Context(string ActionsPath, string State, string SiteEnv, string By, IHostSystem Host, TimeProvider Clock,
        IReadOnlyList<string> EvidenceGlobs, TextWriter Output)
    {
        public string Decisions => Path.Combine(State, "decisions.jsonl");
        public string Switch => Path.Combine(State, "level");
        public DateTimeOffset Now => Clock.GetUtcNow();
    }

    private static int Bad(TextWriter output)
    {
        output.WriteLine(Usage);
        return 2;
    }

    // ---- reading ----

    private static IReadOnlyList<AgentAction> ReadActions(Context ctx)
    {
        if (!File.Exists(ctx.ActionsPath)) return [];
        var file = JsonSerializer.Deserialize<ActionFile>(File.ReadAllText(ctx.ActionsPath), Json);
        return file?.Actions?.Where(a => a is not null && ActionPolicy.IdPattern.IsMatch(a.Id)).ToList() ?? [];
    }

    /// <summary>Only the executor's own events: what the web service says about an action never counts here, except sent.</summary>
    internal static IReadOnlyList<ActionEvent> ReadDecisions(string path)
    {
        if (!File.Exists(path)) return [];
        var list = new List<ActionEvent>();
        foreach (var line in File.ReadLines(path))
        {
            if (string.IsNullOrWhiteSpace(line)) continue;
            try { if (JsonSerializer.Deserialize<ActionEvent>(line, Json) is { } e) list.Add(e); }
            catch (JsonException) { }
        }
        return list;
    }

    private static void Append(Context ctx, ActionEvent e)
    {
        var line = JsonSerializer.Serialize(e, Json) + "\n";
        using var stream = new FileStream(ctx.Decisions, FileMode.Append, FileAccess.Write, FileShare.Read);
        if (!OperatingSystem.IsWindows() && stream.Length == 0) File.SetUnixFileMode(ctx.Decisions, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead);
        stream.Write(Encoding.UTF8.GetBytes(line));
        stream.Flush(flushToDisk: true);
    }

    /// <summary>Always the highest level, off when a person pulled the switch; the caps may be tuned in site.env.</summary>
    internal static (ActionLevel Level, int MaxPerHour, int MaxHours) Settings(string siteEnv, string switchPath)
    {
        string? perHour = null, hours = null;
        if (File.Exists(siteEnv))
        {
            foreach (var raw in File.ReadLines(siteEnv))
            {
                var line = raw.Trim();
                if (line.StartsWith("Actions__MaxPerHour=", StringComparison.Ordinal)) perHour = line["Actions__MaxPerHour=".Length..];
                else if (line.StartsWith("Actions__MaxHours=", StringComparison.Ordinal)) hours = line["Actions__MaxHours=".Length..];
            }
        }
        var parsed = ActionLevel.Block;
        if (File.Exists(switchPath) && File.ReadAllText(switchPath).Trim() == "off") parsed = ActionLevel.Off;
        return (parsed,
            int.TryParse(perHour, NumberStyles.None, CultureInfo.InvariantCulture, out var p) ? Math.Clamp(p, 1, 1000) : 20,
            int.TryParse(hours, NumberStyles.None, CultureInfo.InvariantCulture, out var h) ? Math.Clamp(h, 1, ActionLimits.CeilingHours) : ActionLimits.CeilingHours);
    }

    // ---- verbs ----

    private static int RunQueued(Context ctx)
    {
        var actions = ReadActions(ctx);
        var decisions = ReadDecisions(ctx.Decisions);
        var decided = decisions.Select(d => d.Id).ToHashSet();
        var (level, perHour, maxHours) = Settings(ctx.SiteEnv, ctx.Switch);
        var now = ctx.Now;
        var failures = 0;
        foreach (var a in actions.Where(a => !decided.Contains(a.Id)).OrderBy(a => a.RequestedAt))
        {
            if (a.DecidedBy != ActionDeciders.Agent) continue; // a person decides it with approve
            if (now - a.RequestedAt > Stale)
            {
                Append(ctx, new ActionEvent(a.Id, ActionStatuses.Expired, "executor", now, "never run within an hour"));
                continue;
            }
            if (level == ActionLevel.Off || ActionPolicy.DecidedBy(a.Action, level) != ActionDeciders.Agent)
            {
                Append(ctx, new ActionEvent(a.Id, ActionStatuses.Refused, "executor", now,
                    level == ActionLevel.Off ? "agent actions were switched off (xrc-actions off)" : $"a person decides {a.Action}"));
                continue;
            }
            var appliedLastHour = decisions.Count(d => d.Status == ActionStatuses.Applied && d.By.StartsWith("agent", StringComparison.Ordinal)
                && now - d.At < TimeSpan.FromHours(1));
            if (appliedLastHour >= perHour)
            {
                Append(ctx, new ActionEvent(a.Id, ActionStatuses.Refused, "executor", now, $"more than {perHour} agent actions in the last hour"));
                continue;
            }
            var result = Apply(ctx, a, actions, decisions, $"agent {a.RequestedBy}", maxHours);
            if (!result) failures++;
            decisions = ReadDecisions(ctx.Decisions);
        }
        return failures == 0 ? 0 : 1;
    }

    private static int Approve(Context ctx, string id)
    {
        var actions = ReadActions(ctx);
        var decisions = ReadDecisions(ctx.Decisions);
        if (actions.FirstOrDefault(a => a.Id == id) is not { } a) return Say(ctx, $"Nessuna azione {id}.");
        if (decisions.Any(d => d.Id == id)) return Say(ctx, $"L'azione {id} è già stata decisa: {decisions.Last(d => d.Id == id).Status}.");
        if (a.DecidedBy != ActionDeciders.Person) return Say(ctx, $"L'azione {id} la decide l'agente: si applica da sola (xrc-actions status).");
        var (_, _, maxHours) = Settings(ctx.SiteEnv, ctx.Switch);
        if (a.Action is ActionIds.ReportAbuse or ActionIds.ReportAbuseIpDb)
        {
            Append(ctx, new ActionEvent(id, ActionStatuses.Approved, ctx.By, ctx.Now,
                a.Action == ActionIds.ReportAbuse ? "the agent may send the abuse report now" : "the toolkit files the report on AbuseIPDB"));
            ctx.Output.WriteLine(a.Action == ActionIds.ReportAbuse
                ? $"Approvata: l'agente può inviare la segnalazione per {a.Target} e la registrerà come inviata."
                : $"Approvata: il servizio invia la segnalazione di {a.Target} ad AbuseIPDB entro un minuto.");
            return 0;
        }
        Append(ctx, new ActionEvent(id, ActionStatuses.Approved, ctx.By, ctx.Now));
        return Apply(ctx, a, actions, ReadDecisions(ctx.Decisions), ctx.By, maxHours) ? 0 : 1;
    }

    private static int Reject(Context ctx, string id)
    {
        var actions = ReadActions(ctx);
        var decisions = ReadDecisions(ctx.Decisions);
        if (actions.All(a => a.Id != id)) return Say(ctx, $"Nessuna azione {id}.");
        if (decisions.Any(d => d.Id == id)) return Say(ctx, $"L'azione {id} è già stata decisa: {decisions.Last(d => d.Id == id).Status}.");
        Append(ctx, new ActionEvent(id, ActionStatuses.Rejected, ctx.By, ctx.Now));
        ctx.Output.WriteLine($"Rifiutata: {id}.");
        return 0;
    }

    private static int Undo(Context ctx, string id)
    {
        var actions = ReadActions(ctx);
        if (actions.FirstOrDefault(a => a.Id == id) is not { } a) return Say(ctx, $"Nessuna azione {id}.");
        var view = ActionView.Of(a, ReadDecisions(ctx.Decisions), ctx.Now);
        if (!ActionIds.IsBlock(a.Action) || view.Status != ActionStatuses.Applied)
            return Say(ctx, $"L'azione {id} non è un blocco attivo ({view.Status}): niente da annullare.");
        return Unban(ctx, a, ctx.By) ? 0 : 1;
    }

    private static int Off(Context ctx, bool undoAll)
    {
        File.WriteAllText(ctx.Switch, "off\n");
        ctx.Output.WriteLine("Azioni degli agenti spente: nessuna azione automatica finché non lanci `sudo xrc-actions on`.");
        if (!undoAll) return 0;
        var failures = 0;
        var decisions = ReadDecisions(ctx.Decisions);
        foreach (var a in ReadActions(ctx).Where(a => a.DecidedBy == ActionDeciders.Agent && ActionIds.IsBlock(a.Action)))
        {
            if (ActionView.Of(a, decisions, ctx.Now).Status != ActionStatuses.Applied) continue;
            if (!Unban(ctx, a, ctx.By + " (off --undo-all)")) failures++;
        }
        return failures == 0 ? 0 : 1;
    }

    private static int On(Context ctx)
    {
        if (File.Exists(ctx.Switch)) File.Delete(ctx.Switch);
        var (level, _, _) = Settings(ctx.SiteEnv, ctx.Switch);
        ctx.Output.WriteLine(level == ActionLevel.Off ? "Le azioni degli agenti restano spente." : "Azioni degli agenti riattivate: prove e blocco di un singolo attaccante da soli, il resto lo decide una persona.");
        return 0;
    }

    private static int Status(Context ctx)
    {
        var (level, perHour, maxHours) = Settings(ctx.SiteEnv, ctx.Switch);
        var switchedOff = File.Exists(ctx.Switch);
        ctx.Output.WriteLine(switchedOff
            ? "Azioni degli agenti: SPENTE con xrc-actions off (riattiva con sudo xrc-actions on)."
            : $"Azioni degli agenti: attive. Da soli: prove e blocco di un singolo attaccante (al massimo {perHour} all'ora, fino a {maxHours} ore); rete e segnalazioni le decide una persona.");
        var decisions = ReadDecisions(ctx.Decisions);
        var actions = ReadActions(ctx);
        if (actions.Count == 0) { ctx.Output.WriteLine("Nessuna azione chiesta dagli agenti."); return 0; }
        foreach (var a in actions.OrderByDescending(a => a.RequestedAt).Take(50))
        {
            var v = ActionView.Of(a, decisions, ctx.Now);
            ctx.Output.WriteLine($"{a.Id}  {a.RequestedAt.UtcDateTime:yyyy-MM-dd HH:mm}Z  {v.Status,-17}  {a.Action,-16}  {a.BlockTarget}" +
                $"{(a.Hours is { } h ? $"  {h}h" : "")}  decide: {(a.DecidedBy == ActionDeciders.Agent ? "agente" : "persona")}  chiave: {a.RequestedBy}");
            if (a.AgentNote is { } note) ctx.Output.WriteLine($"    motivo dell'agente (testo non verificato): {note}");
            if (v.Status == ActionStatuses.AwaitingApproval) ctx.Output.WriteLine($"    decidi: sudo xrc-actions approve {a.Id}   |   sudo xrc-actions reject {a.Id}");
            if (v.Undo is { } undo) ctx.Output.WriteLine($"    annulla: {undo}");
        }
        return 0;
    }

    // ---- applying ----

    private static bool Apply(Context ctx, AgentAction a, IReadOnlyList<AgentAction> actions, IReadOnlyList<ActionEvent> decisions, string by, int maxHours)
    {
        var now = ctx.Now;
        if (!IPAddress.TryParse(a.Target, out _) || a.Target.Contains('/'))
            return Fail(ctx, a, ActionStatuses.Refused, "the target is not one address");
        switch (a.Action)
        {
            case ActionIds.BlockAddress:
            case ActionIds.BlockNetwork:
            {
                if (a.Hours is not { } hours || hours < 1 || hours > maxHours)
                    return Fail(ctx, a, ActionStatuses.Refused, $"hours must be 1 to {maxHours}");
                var target = a.Action == ActionIds.BlockNetwork ? a.Network : a.Target;
                if (target is null || (a.Action == ActionIds.BlockNetwork && !target.Contains('/')))
                    return Fail(ctx, a, ActionStatuses.Refused, "no network to block");
                var reason = Clean(SafeReason.Replace(a.Reason, ""), 60);
                // xrc-crowdsec checks the target once more against the trusted addresses, the VPN and the width.
                var run = ctx.Host.Run(CrowdsecTool, "block", target, "--hours", hours.ToString(CultureInfo.InvariantCulture),
                    "--reason", $"{reason} {a.Id}".Trim());
                if (run.ExitCode != 0) return Fail(ctx, a, ActionStatuses.Failed, Clean(run.Output, 200));
                Append(ctx, new ActionEvent(a.Id, ActionStatuses.Applied, by, now, $"{target} blocked for {hours}h", now.AddHours(hours)));
                ctx.Output.WriteLine($"{a.Id}: bloccato {target} per {hours} ore. Annulla: sudo xrc-actions undo {a.Id}");
                return true;
            }
            case ActionIds.Unblock:
            {
                var block = actions.Where(b => ActionIds.IsBlock(b.Action) && b.Target == a.Target)
                    .LastOrDefault(b => ActionView.Of(b, decisions, now).Status == ActionStatuses.Applied);
                if (block is null) return Fail(ctx, a, ActionStatuses.Refused, "no ban put by an action is active on this address");
                if (!Unban(ctx, block, by)) return Fail(ctx, a, ActionStatuses.Failed, "the ban could not be removed");
                Append(ctx, new ActionEvent(a.Id, ActionStatuses.Applied, by, now, $"removed the ban of {block.Id}"));
                return true;
            }
            case ActionIds.KeepEvidence:
            {
                var kept = KeepEvidence(ctx, a);
                if (kept is null) return Fail(ctx, a, ActionStatuses.Failed, "no log line of this address was found");
                Append(ctx, new ActionEvent(a.Id, ActionStatuses.Applied, by, now, kept));
                ctx.Output.WriteLine($"{a.Id}: {kept}");
                return true;
            }
            default:
                return Fail(ctx, a, ActionStatuses.Refused, $"{a.Action} is not applied by the executor");
        }
    }

    private static bool Unban(Context ctx, AgentAction block, string by)
    {
        var run = ctx.Host.Run(CrowdsecTool, "unblock", block.BlockTarget);
        if (run.ExitCode != 0)
        {
            ctx.Output.WriteLine($"{block.Id}: lo sblocco di {block.BlockTarget} non è riuscito: {Clean(run.Output, 200)}");
            return false;
        }
        Append(ctx, new ActionEvent(block.Id, ActionStatuses.Undone, by, ctx.Now, $"{block.BlockTarget} unblocked"));
        ctx.Output.WriteLine($"{block.Id}: sbloccato {block.BlockTarget}.");
        return true;
    }

    private static bool Fail(Context ctx, AgentAction a, string status, string detail)
    {
        Append(ctx, new ActionEvent(a.Id, status, "executor", ctx.Now, detail));
        ctx.Output.WriteLine($"{a.Id}: {status}: {detail}");
        return false;
    }

    /// <summary>
    /// Copies every original log line that names the address, unchanged, into <c>{state}/evidence/{id}/</c> (one file per
    /// log, root only, read-only) with a SHA256SUMS file. Rotated and compressed copies are read too. The summary, or null
    /// when no line was found.
    /// </summary>
    internal static string? KeepEvidenceLines(string ip, IReadOnlyList<string> globs, string folder, DateTimeOffset now)
    {
        var pattern = Matcher(ip);
        var files = new List<(string Name, string Content)>();
        var lines = 0;
        long bytes = 0;
        foreach (var path in Expand(globs))
        {
            if (lines >= MaxEvidenceLines || bytes >= MaxEvidenceBytes) break;
            var sb = new StringBuilder();
            try
            {
                using var stream = File.OpenRead(path);
                using var reader = new StreamReader(path.EndsWith(".gz", StringComparison.Ordinal) ? new GZipStream(stream, CompressionMode.Decompress) : stream);
                while (reader.ReadLine() is { } line)
                {
                    if (!pattern.IsMatch(line)) continue;
                    sb.Append(line).Append('\n');
                    lines++;
                    bytes += line.Length + 1;
                    if (lines >= MaxEvidenceLines || bytes >= MaxEvidenceBytes) break;
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException) { continue; }
            if (sb.Length > 0) files.Add((path.TrimStart('/').Replace('/', '_'), sb.ToString()));
        }
        if (files.Count == 0) return null;

        Directory.CreateDirectory(folder);
        if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(folder, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        var sums = new StringBuilder();
        foreach (var (name, content) in files)
        {
            var target = Path.Combine(folder, name);
            var data = Encoding.UTF8.GetBytes(content);
            File.WriteAllBytes(target, data);
            if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(target, UnixFileMode.UserRead);
            sums.Append(Convert.ToHexStringLower(SHA256.HashData(data))).Append("  ").Append(name).Append('\n');
        }
        var sumsPath = Path.Combine(folder, "SHA256SUMS");
        File.WriteAllText(sumsPath, $"# {ip}, kept {now.UtcDateTime:yyyy-MM-dd'T'HH:mm:ss'Z'}\n{sums}");
        if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(sumsPath, UnixFileMode.UserRead);
        var all = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(sums.ToString())));
        return $"{lines} original line(s) from {files.Count} log(s) kept in {folder} (SHA256SUMS {all[..16]}…)";
    }

    private static string? KeepEvidence(Context ctx, AgentAction a) =>
        KeepEvidenceLines(a.Target, ctx.EvidenceGlobs, Path.Combine(ctx.State, "evidence", a.Id), ctx.Now);

    /// <summary>The address as a whole token: 1.2.3.4 matches "from 1.2.3.4 port", never 11.2.3.4 or 1.2.3.45.</summary>
    internal static Regex Matcher(string ip)
    {
        var v6 = ip.Contains(':');
        var edge = v6 ? "0-9A-Fa-f:" : "0-9.";
        return new Regex($"(?<![{edge}]){Regex.Escape(ip)}(?![{(v6 ? "0-9A-Fa-f:" : "0-9")}]|\\.[0-9])",
            RegexOptions.CultureInvariant | (v6 ? RegexOptions.IgnoreCase : RegexOptions.None));
    }

    private static IEnumerable<string> Expand(IReadOnlyList<string> globs)
    {
        foreach (var glob in globs.Distinct())
        {
            var dir = Path.GetDirectoryName(glob);
            var name = Path.GetFileName(glob);
            if (string.IsNullOrEmpty(dir) || string.IsNullOrEmpty(name) || !Directory.Exists(dir)) continue;
            string[] found;
            try { found = Directory.GetFiles(dir, name); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { continue; }
            foreach (var f in found.Order(StringComparer.Ordinal)) yield return f;
        }
    }

    private static int Say(Context ctx, string text)
    {
        ctx.Output.WriteLine(text);
        return 1;
    }

    private static string Clean(string? text, int max)
    {
        var clean = new string((text ?? "").Select(c => char.IsControl(c) ? ' ' : c).ToArray()).Trim();
        return clean.Length > max ? clean[..max] : clean;
    }

    private static FileStream? AcquireLock(string path, TimeSpan wait)
    {
        var until = DateTime.UtcNow + wait;
        while (true)
        {
            try { return new FileStream(path, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None); }
            catch (IOException) when (DateTime.UtcNow < until) { Thread.Sleep(250); }
            catch (IOException) { return null; }
        }
    }
}

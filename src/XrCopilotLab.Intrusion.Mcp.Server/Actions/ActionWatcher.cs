using System.Net.Http.Headers;
using XrCopilotLab.Intrusion.Mcp.Core.Actions;
using XrCopilotLab.Intrusion.Mcp.Core.Queries;
using XrCopilotLab.Intrusion.Mcp.Server.Alerts;
using XrCopilotLab.Intrusion.Mcp.Server.Investigation;

namespace XrCopilotLab.Intrusion.Mcp.Server.Actions;

/// <summary>
/// Follows what the root executor decided. Each action an agent took alone (applied) is said on Telegram once, with the
/// command that undoes it. An AbuseIPDB report a person approved is filed from here, with the key the investigations
/// already use (the executor has no network and no key); the outcome is recorded as an event. Nothing else is sent.
/// </summary>
public sealed class ActionWatcher(ActionService actions, IntrusionQueries queries, InvestigationOptions investigation, AlertOptions alerts,
    IAlertSender sender, HttpClient http, TimeProvider clock, ILogger<ActionWatcher> log) : BackgroundService
{
    public const string AbuseIpDbUrl = "https://api.abuseipdb.com/api/v2/report";
    private static readonly TimeSpan Every = TimeSpan.FromSeconds(15);
    private readonly HashSet<string> _said = [];
    private bool _primed;

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try { await TickAsync(stoppingToken); }
            catch (Exception ex) when (ex is not OperationCanceledException) { log.LogWarning("Agent actions: {Error}", ex.Message); }
            try { await Task.Delay(Every, clock, stoppingToken); } catch (OperationCanceledException) { return; }
        }
    }

    internal async Task TickAsync(CancellationToken ct)
    {
        var now = clock.GetUtcNow();
        var views = actions.Views(now);
        // What was already applied when the service started was said before: only what happens from now on.
        if (!_primed)
        {
            foreach (var v in views.Where(v => v.Status is ActionStatuses.Applied or ActionStatuses.Expired or ActionStatuses.Undone)) _said.Add(v.Id);
            _primed = true;
        }

        foreach (var v in views)
        {
            if (v.DecidedBy == ActionDeciders.Agent && v.History.Any(e => e.Status == ActionStatuses.Applied) && _said.Add(v.Id) && alerts.Enabled)
            {
                var result = await sender.SendAsync(Notice(v, alerts.Lang), ct);
                if (!result.Ok) log.LogWarning("Agent action {Id}: the Telegram notice failed: {Error}", v.Id, result.Error);
            }
            if (v.Action == ActionIds.ReportAbuseIpDb && v.Status == ActionStatuses.Approved)
                await FileAbuseIpDbAsync(v, now, ct);
        }
    }

    /// <summary>The Telegram notice of an action an agent took alone: what, on whom, for how long, and how to undo it.</summary>
    public static string Notice(ActionView v, string lang)
    {
        var what = (v.Action, lang) switch
        {
            (ActionIds.BlockAddress, "en") => $"blocked {v.Target} for {v.Hours}h",
            (ActionIds.BlockAddress, _) => $"bloccato {v.Target} per {v.Hours} ore",
            (ActionIds.KeepEvidence, "en") => $"kept the original log lines of {v.Target}",
            (ActionIds.KeepEvidence, _) => $"conservate le righe originali dei log di {v.Target}",
            (ActionIds.Unblock, "en") => $"unblocked {v.Target}",
            (ActionIds.Unblock, _) => $"sbloccato {v.Target}",
            _ => $"{v.Action} {v.Target}",
        };
        var undo = v.Undo is { } u ? (lang == "en" ? $"\nUndo: {u}" : $"\nPer annullare: {u}") : "";
        var off = lang == "en" ? "\nStop every agent action: sudo xrc-actions off --undo-all" : "\nPer fermare le azioni degli agenti: sudo xrc-actions off --undo-all";
        return (lang == "en" ? $"🤖 An agent acted alone: {what} ({v.Id}, key {v.RequestedBy}, {v.Source})." : $"🤖 Un agente ha agito da solo: {what} ({v.Id}, chiave {v.RequestedBy}, {v.Source}).")
            + undo + off;
    }

    private async Task FileAbuseIpDbAsync(ActionView v, DateTimeOffset now, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(investigation.AbuseIpDbKey))
        {
            actions.Record(new ActionEvent(v.Id, ActionStatuses.Failed, "toolkit", now, "no AbuseIPDB key on this server"));
            return;
        }
        var detail = queries.IpDetail(now, queries.Resolve(now, 168, null, null), v.Target);
        if (detail.Report is not { } report)
        {
            actions.Record(new ActionEvent(v.Id, ActionStatuses.Failed, "toolkit", now, "no events of this address in the last 7 days"));
            return;
        }
        using var request = new HttpRequestMessage(HttpMethod.Post, AbuseIpDbUrl)
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["ip"] = v.Target,
                ["categories"] = string.Join(',', AbuseIpDbReport.Categories(report.AttackTypes)),
                ["comment"] = AbuseIpDbReport.Comment(report),
            }),
        };
        request.Headers.Add("Key", investigation.AbuseIpDbKey);
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        try
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(TimeSpan.FromSeconds(15));
            using var response = await http.SendAsync(request, cts.Token);
            actions.Record(response.IsSuccessStatusCode
                ? new ActionEvent(v.Id, ActionStatuses.Applied, "toolkit", now, "reported to AbuseIPDB")
                : new ActionEvent(v.Id, ActionStatuses.Failed, "toolkit", now, $"AbuseIPDB answered {(int)response.StatusCode}"));
        }
        catch (Exception ex) when (ex is HttpRequestException or OperationCanceledException)
        {
            // Never the exception's text as it is: no header ends up in it, but a short reason is enough.
            actions.Record(new ActionEvent(v.Id, ActionStatuses.Failed, "toolkit", now, "AbuseIPDB did not answer"));
        }
    }
}

using System.Text.Json;
using XrCopilotLab.Intrusion.Mcp.Core.Alerts;
using XrCopilotLab.Intrusion.Mcp.Core.Analysis;
using XrCopilotLab.Intrusion.Mcp.Core.Guard;
using XrCopilotLab.Intrusion.Mcp.Core.Queries;

namespace XrCopilotLab.Intrusion.Mcp.Server.Alerts;

/// <summary>
/// Every <see cref="AlertOptions.IntervalSeconds"/>, reads the last 24 hours as the page does and sends what
/// <see cref="AlertPlanner"/> says is new, at most <see cref="AlertOptions.MaxPerHour"/> messages an hour: past the cap,
/// one "… and N more". What was said is kept in a JSON file, so a restart does not repeat it. A message that fails is
/// not marked as said: it is tried again at the next run. A failure is logged once per streak, never with the token, and
/// never stops the service. Not configured: nothing is read and nothing is sent.
/// </summary>
public sealed class AlertService(
    AlertOptions options,
    IAlertSender sender,
    Func<DateTimeOffset, SummaryResult> summary,
    Func<DateTimeOffset, IReadOnlyList<PostureFinding>> findings,
    TimeProvider clock,
    ILogger<AlertService> log,
    string? statePath = null) : BackgroundService
{
    public static readonly TimeSpan Window = TimeSpan.FromHours(24);
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web) { WriteIndented = false };

    private readonly string? _path = statePath ?? ResolvePath(options.StatePath);
    private AlertState? _state;
    private bool _failing;
    private bool _stateWarned;

    /// <summary>Builds the service from the toolkit's own queries.</summary>
    public static AlertService Create(IServiceProvider sp)
    {
        var queries = sp.GetRequiredService<IntrusionQueries>();
        var guard = sp.GetRequiredService<GuardQueries>();
        return new AlertService(sp.GetRequiredService<AlertOptions>(), sp.GetRequiredService<IAlertSender>(),
            now => queries.Summary(now, new Period(now - Window, now), IntrusionQueries.MaxTop, ThreatLevel.Dangerous),
            now => guard.Posture(now, new Period(now - Window, now)).Findings,
            sp.GetRequiredService<TimeProvider>(), sp.GetRequiredService<ILogger<AlertService>>());
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (!options.Enabled)
        {
            log.LogInformation("Alerts: off (no Telegram bot configured: sudo xrc-alerts telegram)");
            return;
        }
        log.LogInformation("Alerts: Telegram on, every {Seconds} s, at most {Cap} an hour, in {Language}", (int)options.Interval.TotalSeconds, options.Cap, options.Lang);
        // Let the service start and the logs be read once before the first look.
        try { await Task.Delay(TimeSpan.FromSeconds(20), clock, stoppingToken); }
        catch (OperationCanceledException) { return; }
        while (!stoppingToken.IsCancellationRequested)
        {
            try { await RunOnceAsync(stoppingToken); }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested) { return; }
            catch (Exception ex)
            {
                // Never the service: a bug here only costs the alerts of this run.
                Failure($"run failed: {ex.GetType().Name}: {TelegramAlertSender.Scrub(ex.Message, options.Telegram.BotToken)}");
            }
            try { await Task.Delay(options.Interval, clock, stoppingToken); }
            catch (OperationCanceledException) { return; }
        }
    }

    /// <summary>One run: plan, send within the cap, record. Returns how many messages left.</summary>
    public async Task<int> RunOnceAsync(CancellationToken ct)
    {
        if (!options.Enabled) return 0;
        var now = clock.GetUtcNow();
        var state = _state ??= Load();
        var picture = summary(now);
        var snapshot = AlertPlanner.Plan(picture, findings(now), state, now, options.Lang, options.PageUrl);
        AlertPlanner.Settle(state, snapshot, now);

        var sent = 0;
        var ok = true;
        // Held back earlier by the cap: said first, once there is room.
        if (state.Suppressed > 0 && state.Sent.Count < options.Cap)
        {
            var more = AlertPlanner.More(state.Suppressed, options.Lang, picture.Host, options.PageUrl);
            if (ok = await Send(more, ct)) { state.Sent.Add(now); state.Suppressed = 0; sent++; }
        }
        var messages = snapshot.Messages;
        for (var i = 0; ok && i < messages.Count; i++)
        {
            var room = options.Cap - state.Sent.Count;
            var left = messages.Count - i;
            if (room <= 0)
            {
                foreach (var m in messages.Skip(i)) AlertPlanner.Held(state, m, now);
                state.Suppressed += left;
                break;
            }
            if (room == 1 && left > 1)
            {
                // The last message of the hour says how many more there are.
                var more = AlertPlanner.More(left, options.Lang, picture.Host, options.PageUrl);
                if (ok = await Send(more, ct))
                {
                    foreach (var m in messages.Skip(i)) AlertPlanner.Held(state, m, now);
                    state.Sent.Add(now);
                    sent++;
                }
                break;
            }
            if (ok = await Send(messages[i], ct)) { AlertPlanner.Sent(state, messages[i], now); sent++; }
        }
        Save(state);
        return sent;
    }

    private async Task<bool> Send(AlertMessage message, CancellationToken ct)
    {
        var result = await sender.SendAsync(message.Text, ct);
        if (result.Ok)
        {
            if (_failing) log.LogInformation("Alerts: Telegram reachable again");
            _failing = false;
            return true;
        }
        Failure($"Telegram did not take the message ({TelegramAlertSender.Scrub(result.Error ?? "no reason", options.Telegram.BotToken)}): tried again at the next run");
        return false;
    }

    // Once per streak of failures: a Telegram outage must not fill the journal.
    private void Failure(string what)
    {
        if (_failing) { log.LogDebug("Alerts: {What}", what); return; }
        _failing = true;
        log.LogWarning("Alerts: {What}", what);
    }

    private AlertState Load()
    {
        if (_path is null || !File.Exists(_path)) return new AlertState();
        try { return JsonSerializer.Deserialize<AlertState>(File.ReadAllText(_path), Json) ?? new AlertState(); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            log.LogWarning("Alerts: {Path} unreadable ({Error}): starting from nothing", _path, ex.Message);
            return new AlertState();
        }
    }

    private void Save(AlertState state)
    {
        if (_path is null) return;
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(_path)!);
            var tmp = _path + ".tmp";
            File.WriteAllText(tmp, JsonSerializer.Serialize(state, Json));
            File.Move(tmp, _path, overwrite: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            if (!_stateWarned) log.LogWarning("Alerts: {Path} cannot be written ({Error}): kept in memory only, a restart may repeat alerts", _path, ex.Message);
            _stateWarned = true;
        }
    }

    // The systemd StateDirectory when there is one; otherwise the temp folder.
    private static string ResolvePath(string? configured)
    {
        if (!string.IsNullOrWhiteSpace(configured)) return configured;
        var state = Environment.GetEnvironmentVariable("STATE_DIRECTORY");
        var dir = string.IsNullOrWhiteSpace(state) ? Path.Combine(Path.GetTempPath(), "xrcopilotlab-intrusion-mcp") : state.Split(':')[0];
        return Path.Combine(dir, "alerts-state.json");
    }
}

using XrCopilotLab.Intrusion.Mcp.Core.Alerts;

namespace XrCopilotLab.Intrusion.Mcp.Server.Alerts;

/// <summary>
/// <c>… alerts test [--env-file &lt;file&gt;]</c>: sends one test message with the configuration the service uses
/// (<see cref="DefaultEnvFile"/>, the <c>Alerts__*</c> lines <c>xrc-alerts telegram</c> writes). Used by
/// <c>sudo xrc-alerts test</c>: the service exposes nothing to send one. Never prints the token. Exit 0 sent, 1 not
/// sent (or not configured), 2 usage. Also <c>… alerts chat-id</c> (<see cref="ChatId"/>), for <c>xrc-alerts telegram</c>.
/// </summary>
public static class AlertsCommand
{
    public const string DefaultEnvFile = "/etc/xrcopilotlab-intrusion-mcp/alerts.env";
    private const string Usage = "uso: alerts test [--env-file <file>] | alerts chat-id --since <secondi unix>";

    public static int Run(string[] args, TextWriter output) =>
        args is ["chat-id", ..] ? ChatId(args[1..], Console.In, output, Console.Error) : Run(args, output, o => new TelegramAlertSender(NewClient(), o));

    /// <summary>
    /// <c>… alerts chat-id --since &lt;unix seconds&gt;</c>: reads a <c>getUpdates</c> answer of the Bot API on the input
    /// and prints the private chat that wrote to the bot last, at or after that time, as <c>id TAB name</c> (the name
    /// cleaned: it is whatever that person called themselves). Exit 0 found, 1 none, 2 usage. Used by xrc-alerts, which
    /// asks the person to confirm the name: anyone can write to a bot.
    /// </summary>
    internal static int ChatId(string[] args, TextReader input, TextWriter output, TextWriter error)
    {
        if (args is not ["--since", var sinceText] || !long.TryParse(sinceText, System.Globalization.NumberStyles.None,
                System.Globalization.CultureInfo.InvariantCulture, out var since))
        {
            error.WriteLine("uso: alerts chat-id --since <secondi unix>");
            return 2;
        }
        try
        {
            using var doc = System.Text.Json.JsonDocument.Parse(input.ReadToEnd());
            if (!doc.RootElement.TryGetProperty("result", out var result) || result.ValueKind != System.Text.Json.JsonValueKind.Array) return 1;
            (long Update, long Chat, string Name)? best = null;
            foreach (var u in result.EnumerateArray())
            {
                if (!u.TryGetProperty("update_id", out var uid) || !uid.TryGetInt64(out var update)) continue;
                if (!u.TryGetProperty("message", out var m) || m.ValueKind != System.Text.Json.JsonValueKind.Object) continue;
                if (!m.TryGetProperty("date", out var d) || !d.TryGetInt64(out var date) || date < since) continue;
                if (!m.TryGetProperty("chat", out var chat) || !chat.TryGetProperty("type", out var type) || type.GetString() != "private") continue;
                if (!chat.TryGetProperty("id", out var cid) || !cid.TryGetInt64(out var id)) continue;
                var name = string.Join(" ", new[] { "first_name", "last_name" }
                    .Select(k => chat.TryGetProperty(k, out var v) && v.ValueKind == System.Text.Json.JsonValueKind.String ? v.GetString() : null)
                    .OfType<string>());
                if (name.Length == 0 && chat.TryGetProperty("username", out var un) && un.ValueKind == System.Text.Json.JsonValueKind.String) name = "@" + un.GetString();
                if (best is null || update > best.Value.Update) best = (update, id, name);
            }
            if (best is not { } b) return 1;
            var clean = Core.Parsing.UntrustedText.Clean(b.Name, 60)?.Replace('\t', ' ') ?? "";
            output.WriteLine($"{b.Chat.ToString(System.Globalization.CultureInfo.InvariantCulture)}\t{(clean.Length > 0 ? clean : "?")}");
            return 0;
        }
        catch (System.Text.Json.JsonException)
        {
            error.WriteLine("la risposta di Telegram non è JSON");
            return 1;
        }
    }

    internal static int Run(string[] args, TextWriter output, Func<AlertOptions, IAlertSender> senderFor)
    {
        if (args is not ["test", .. var rest]) { output.WriteLine(Usage); return 2; }
        var file = DefaultEnvFile;
        if (rest is ["--env-file", var f]) file = f;
        else if (rest.Length != 0) { output.WriteLine(Usage); return 2; }

        AlertOptions options;
        try { options = Read(File.ReadAllLines(file)); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            output.WriteLine($"{file} non si legge ({ex.GetType().Name}): configura gli avvisi con sudo xrc-alerts telegram");
            return 1;
        }
        if (!options.Enabled)
        {
            output.WriteLine($"Avvisi non configurati in {file}: sudo xrc-alerts telegram");
            return 1;
        }

        var message = AlertPlanner.Test(options.Lang, Environment.MachineName, options.PageUrl);
        var result = senderFor(options).SendAsync(message.Text, CancellationToken.None).GetAwaiter().GetResult();
        if (result.Ok)
        {
            output.WriteLine("Messaggio di prova inviato: controlla Telegram.");
            return 0;
        }
        output.WriteLine("Messaggio di prova NON inviato: " + TelegramAlertSender.Scrub(result.Error ?? "nessun motivo", options.Telegram.BotToken));
        return 1;
    }

    /// <summary>The <c>Alerts__…</c> lines of an environment file, as the service would bind them.</summary>
    public static AlertOptions Read(IEnumerable<string> lines)
    {
        var o = new AlertOptions();
        foreach (var raw in lines)
        {
            var line = raw.Trim();
            if (line.Length == 0 || line[0] == '#') continue;
            var eq = line.IndexOf('=');
            if (eq <= 0) continue;
            var key = line[..eq].Trim();
            var value = line[(eq + 1)..].Trim();
            if (value.Length >= 2 && value[0] == value[^1] && value[0] is '"' or '\'') value = value[1..^1];
            switch (key)
            {
                case "Alerts__Telegram__BotToken": o.Telegram.BotToken = value; break;
                case "Alerts__Telegram__ChatId": o.Telegram.ChatId = value; break;
                case "Alerts__Language": o.Language = value; break;
                case "Alerts__PageUrl": o.PageUrl = value; break;
            }
        }
        return o;
    }

    private static HttpClient NewClient()
    {
        var client = new HttpClient();
        TelegramAlertSender.Configure(client);
        return client;
    }
}

using System.Net.Http.Json;
using System.Text.Json;

namespace XrCopilotLab.Intrusion.Mcp.Server.Alerts;

/// <summary>The outcome of one send: <c>Error</c> says why it failed, never with the token in it.</summary>
public sealed record AlertSendResult(bool Ok, string? Error = null);

/// <summary>Where the alerts go. A test gives a fake one.</summary>
public interface IAlertSender
{
    Task<AlertSendResult> SendAsync(string text, CancellationToken ct);
}

/// <summary>
/// Telegram's Bot API, <c>sendMessage</c>, plain text (no <c>parse_mode</c>: nothing in the text is markup, so nothing
/// the logs carried can format or hide a link). Only https://api.telegram.org. The token is part of the URL, so neither
/// the URL nor an exception message is ever logged as it is: every error text is scrubbed of the token first.
/// </summary>
public sealed class TelegramAlertSender(HttpClient http, AlertOptions options) : IAlertSender
{
    public const string ClientName = "telegram";
    public const string BaseAddress = "https://api.telegram.org/";

    public static void Configure(HttpClient client)
    {
        client.BaseAddress = new Uri(BaseAddress);
        client.Timeout = TimeSpan.FromSeconds(15);
    }

    public async Task<AlertSendResult> SendAsync(string text, CancellationToken ct)
    {
        var token = options.Telegram.BotToken?.Trim();
        var chat = options.Telegram.ChatId?.Trim();
        if (string.IsNullOrEmpty(token) || string.IsNullOrEmpty(chat)) return new(false, "Telegram is not configured");
        try
        {
            // Absolute: "bot123:AA…" alone would read as a URI scheme.
            using var response = await http.PostAsJsonAsync(new Uri(new Uri(BaseAddress), $"/bot{token}/sendMessage"),
                new { chat_id = chat, text, disable_web_page_preview = true }, ct);
            if (response.IsSuccessStatusCode) return new(true);
            var description = await Description(response, ct);
            return new(false, Scrub($"HTTP {(int)response.StatusCode}{(description is null ? "" : ": " + description)}", token));
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            return new(false, Scrub($"{ex.GetType().Name}: {ex.Message}", token));
        }
    }

    // Telegram's own reason ("Bad Request: chat not found"), short.
    private static async Task<string?> Description(HttpResponseMessage response, CancellationToken ct)
    {
        try
        {
            var body = await response.Content.ReadAsStringAsync(ct);
            using var doc = JsonDocument.Parse(body);
            return doc.RootElement.TryGetProperty("description", out var d) && d.ValueKind == JsonValueKind.String
                ? Core.Parsing.UntrustedText.Clean(d.GetString(), 200)
                : null;
        }
        catch (JsonException) { return null; }
    }

    /// <summary>The text with the token (and the bot id before its colon) replaced by ***.</summary>
    public static string Scrub(string text, string? token)
    {
        if (string.IsNullOrEmpty(token)) return text;
        var scrubbed = text.Replace(token, "***", StringComparison.Ordinal);
        var colon = token.IndexOf(':');
        return colon > 0 ? scrubbed.Replace(token[(colon + 1)..], "***", StringComparison.Ordinal) : scrubbed;
    }
}

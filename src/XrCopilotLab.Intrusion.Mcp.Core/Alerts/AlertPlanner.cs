using System.Globalization;
using XrCopilotLab.Intrusion.Mcp.Core.Analysis;
using XrCopilotLab.Intrusion.Mcp.Core.Guard;
using XrCopilotLab.Intrusion.Mcp.Core.Models;
using XrCopilotLab.Intrusion.Mcp.Core.Parsing;
using XrCopilotLab.Intrusion.Mcp.Core.Queries;

namespace XrCopilotLab.Intrusion.Mcp.Core.Alerts;

/// <summary>
/// What has already been said, kept between runs (and restarts): when each dangerous address was last announced, whether
/// the COMPROMISED badge was on, which incident findings were announced, when the last messages left (for the hourly cap)
/// and how many were held back by it. Plain data, serialised as JSON.
/// </summary>
public sealed class AlertState
{
    public Dictionary<string, DateTimeOffset> Dangerous { get; set; } = new(StringComparer.Ordinal);
    public bool Compromised { get; set; }
    public List<string> Incidents { get; set; } = [];
    public List<DateTimeOffset> Sent { get; set; } = [];
    public int Suppressed { get; set; }
}

public enum AlertKind { Compromised, Incident, Dangerous, More, Test }

/// <summary>One message to send: <c>Key</c> is the address or the finding id it is about.</summary>
public sealed record AlertMessage(AlertKind Kind, string Key, string Text);

/// <summary>What the picture of the period says now, besides the messages: used to forget what is over.</summary>
public sealed record AlertSnapshot(IReadOnlyList<AlertMessage> Messages, bool Compromised, IReadOnlySet<string> Incidents);

/// <summary>
/// Decides which alerts the last 24 hours call for, given what was already said: a dangerous address not announced in
/// the last 24 hours, the COMPROMISED badge turning on (a dangerous address active inside the host, or the host calling
/// a malware controller: the page's own rule), an <c>incident-*</c> posture finding not announced yet. Messages are
/// short plain text in Italian or English, with nothing taken from the logs but the address, its place and the host's
/// name, cleaned (<see cref="UntrustedText.Clean"/>): never a path, an account or a command an attacker wrote. Pure.
/// </summary>
public static class AlertPlanner
{
    public static readonly TimeSpan DedupeWindow = TimeSpan.FromHours(24);
    public static readonly TimeSpan CapWindow = TimeSpan.FromHours(1);

    public static AlertSnapshot Plan(SummaryResult summary, IReadOnlyList<PostureFinding> findings, AlertState state, DateTimeOffset now,
        string language, string? pageUrl)
    {
        var t = AlertTexts.For(language);
        var host = Clean(summary.Host, 60);
        var messages = new List<AlertMessage>();
        var dangerous = summary.TopAttackers.Where(r => r.Level == ThreatLevels.Dangerous).OrderByDescending(r => r.LastSeen).ToList();

        // COMPROMISED: the same rule as the page's badge.
        var inside = dangerous.Where(IsInside).ToList();
        if (inside.Count > 0 && !state.Compromised)
        {
            var c2 = inside.Any(r => Codes(r).Contains("c2") || r.AttackTypes.Contains(nameof(AttackType.CommandAndControl)));
            var activity = inside.Any(r => Codes(r).Contains("host-activity"));
            var what = string.Join(", ", new[] { c2 ? t.WhatC2 : null, activity ? t.WhatHost : null }.OfType<string>());
            var who = string.Join(", ", inside.Take(3).Select(r => Address(r, t)));
            messages.Add(new(AlertKind.Compromised, "compromised",
                Compose(t.CompromisedTitle, host, [string.Format(CultureInfo.InvariantCulture, t.CompromisedBody, what, who), Time(inside[0].LastSeen, t)], t, pageUrl)));
        }

        // Incidents: someone is or was inside, one message per way in.
        var incidents = findings.Where(f => f.Id.StartsWith("incident-", StringComparison.Ordinal)).ToList();
        foreach (var f in incidents.Where(f => !state.Incidents.Contains(f.Id)))
        {
            var title = t.Incidents.GetValueOrDefault(f.Id) ?? string.Format(CultureInfo.InvariantCulture, t.IncidentOther, Clean(f.Id, 60));
            // The finding's evidence is in English and names places from the logs: left out, the page has it.
            messages.Add(new(AlertKind.Incident, f.Id, Compose(t.IncidentTitle, host, [title], t, pageUrl)));
        }

        // Dangerous addresses not announced in the last 24 hours.
        foreach (var r in dangerous)
        {
            if (state.Dangerous.TryGetValue(r.Ip, out var at) && now - at < DedupeWindow) continue;
            var why = string.Join("; ", Codes(r).Select(c => t.Explanations.GetValueOrDefault(c, t.Explanations["other"])).Distinct());
            messages.Add(new(AlertKind.Dangerous, r.Ip, Compose(t.DangerousTitle, host,
                [string.Format(CultureInfo.InvariantCulture, t.DangerousBody, Address(r, t)), $"{t.Why}: {why}", Time(r.LastSeen, t)], t, pageUrl)));
        }

        return new AlertSnapshot(messages, inside.Count > 0, incidents.Select(f => f.Id).ToHashSet(StringComparer.Ordinal));
    }

    /// <summary>Records a message that left.</summary>
    public static void Sent(AlertState state, AlertMessage message, DateTimeOffset now)
    {
        Held(state, message, now);
        state.Sent.Add(now);
    }

    /// <summary>Records a message held back by the hourly cap as said: it is counted in the next "… and N more".</summary>
    public static void Held(AlertState state, AlertMessage message, DateTimeOffset now)
    {
        switch (message.Kind)
        {
            case AlertKind.Compromised: state.Compromised = true; break;
            case AlertKind.Incident: if (!state.Incidents.Contains(message.Key)) state.Incidents.Add(message.Key); break;
            case AlertKind.Dangerous: state.Dangerous[message.Key] = now; break;
        }
    }

    /// <summary>After a run: forgets what is over, so it is announced again if it comes back, and what is too old to matter.</summary>
    public static void Settle(AlertState state, AlertSnapshot snapshot, DateTimeOffset now)
    {
        if (!snapshot.Compromised) state.Compromised = false;
        state.Incidents.RemoveAll(id => !snapshot.Incidents.Contains(id));
        foreach (var ip in state.Dangerous.Where(kv => now - kv.Value > 2 * DedupeWindow).Select(kv => kv.Key).ToList()) state.Dangerous.Remove(ip);
        state.Sent.RemoveAll(at => now - at >= CapWindow || at > now);
    }

    /// <summary>The "… and N more" message for the messages the hourly cap held back.</summary>
    public static AlertMessage More(int count, string language, string? host, string? pageUrl)
    {
        var t = AlertTexts.For(language);
        return new(AlertKind.More, "more", Compose(t.MoreTitle, Clean(host, 60), [string.Format(CultureInfo.InvariantCulture, t.MoreBody, count)], t, pageUrl));
    }

    /// <summary>The test message of <c>xrc-alerts test</c>.</summary>
    public static AlertMessage Test(string language, string? host, string? pageUrl)
    {
        var t = AlertTexts.For(language);
        return new(AlertKind.Test, "test", Compose(t.TestTitle, Clean(host, 60), [t.TestBody], t, pageUrl));
    }

    private static bool IsInside(IpReport r) =>
        Codes(r).Any(c => c is "c2" or "host-activity") || r.AttackTypes.Contains(nameof(AttackType.CommandAndControl));

    private static IEnumerable<string> Codes(IpReport r) => (r.Explanation ?? []).Select(e => e.Code);

    private static string Address(IpReport r, AlertTexts t)
    {
        var place = string.Join(", ", new[] { Clean(r.Location.City, 40), Clean(r.Location.Country, 40) }.Where(s => !string.IsNullOrEmpty(s)));
        return $"{Clean(r.Ip, 45)} ({(place.Length > 0 ? place : t.Unknown)})";
    }

    private static string Time(DateTimeOffset at, AlertTexts t) => $"{t.At}: {at.UtcDateTime.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture)} UTC";

    private static string Compose(string title, string host, IEnumerable<string> lines, AlertTexts t, string? pageUrl)
    {
        var text = $"{title} · {host}\n" + string.Join("\n", lines.Where(l => l.Length > 0));
        if (Url(pageUrl) is { } url) text += $"\n{t.Page}: {url}";
        return text.Length <= 3500 ? text : text[..3499] + "…";
    }

    // Only an http(s) address with no spaces or control characters: it is configuration, but it ends up in a message.
    private static string? Url(string? pageUrl) =>
        Uri.TryCreate(pageUrl?.Trim(), UriKind.Absolute, out var u) && (u.Scheme == Uri.UriSchemeHttps || u.Scheme == Uri.UriSchemeHttp)
            && !pageUrl!.Trim().Any(c => char.IsControl(c) || char.IsWhiteSpace(c))
            ? pageUrl.Trim()
            : null;

    private static string Clean(string? text, int max) => UntrustedText.Clean(text, max) ?? "";
}

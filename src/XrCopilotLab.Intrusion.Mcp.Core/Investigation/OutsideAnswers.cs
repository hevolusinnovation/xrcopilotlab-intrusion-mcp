using System.Globalization;
using System.Text.Json;

namespace XrCopilotLab.Intrusion.Mcp.Core.Investigation;

/// <summary>
/// Reads the answers of the outside services (RDAP, CrowdSec CTI, AbuseIPDB, GreyNoise) into the dossier's records.
/// Pure and defensive: a field that is missing or of another type is left out, never an exception. Every text is
/// cleaned and cut: it comes from outside.
/// </summary>
public static class OutsideAnswers
{
    /// <summary>An RDAP IP network object (RFC 9083): the network, its name, its country, the registrant and the abuse e-mails.</summary>
    public static RegistryInfo? Rdap(JsonElement root, string source)
    {
        if (root.ValueKind != JsonValueKind.Object) return null;
        string? network = null;
        if (root.TryGetProperty("cidr0_cidrs", out var cidrs) && cidrs.ValueKind == JsonValueKind.Array)
            network = string.Join(", ", cidrs.EnumerateArray()
                .Select(c => (Str(c, "v4prefix") ?? Str(c, "v6prefix")) is { } p && c.TryGetProperty("length", out var l) && l.TryGetInt32(out var n) ? $"{p}/{n}" : null)
                .OfType<string>());
        if (string.IsNullOrEmpty(network) && Str(root, "startAddress") is { } s && Str(root, "endAddress") is { } e) network = $"{s} - {e}";

        var abuse = new List<string>();
        string? registrant = null;
        void Walk(JsonElement entities, int depth)
        {
            if (entities.ValueKind != JsonValueKind.Array || depth > 4) return;
            foreach (var entity in entities.EnumerateArray())
            {
                var roles = entity.TryGetProperty("roles", out var r) && r.ValueKind == JsonValueKind.Array
                    ? r.EnumerateArray().Select(x => x.ValueKind == JsonValueKind.String ? x.GetString() : null).OfType<string>().ToList()
                    : [];
                var (fn, emails) = Vcard(entity);
                if (roles.Contains("abuse")) abuse.AddRange(emails);
                if (roles.Contains("registrant") && registrant is null) registrant = fn;
                if (entity.TryGetProperty("entities", out var inner)) Walk(inner, depth + 1);
            }
        }
        if (root.TryGetProperty("entities", out var top)) Walk(top, 0);

        return new RegistryInfo(Clean(network), Clean(Str(root, "name")), Clean(Str(root, "handle")), Clean(Str(root, "country")), Clean(registrant),
            abuse.Select(a => Clean(a)!).Where(a => a.Contains('@') && !a.Any(char.IsWhiteSpace)).Distinct(StringComparer.OrdinalIgnoreCase).Take(3).ToList(),
            source);
    }

    private static (string? Fn, List<string> Emails) Vcard(JsonElement entity)
    {
        var emails = new List<string>();
        string? fn = null;
        if (!entity.TryGetProperty("vcardArray", out var v) || v.ValueKind != JsonValueKind.Array || v.GetArrayLength() < 2) return (null, emails);
        var props = v[1];
        if (props.ValueKind != JsonValueKind.Array) return (null, emails);
        foreach (var p in props.EnumerateArray())
        {
            if (p.ValueKind != JsonValueKind.Array || p.GetArrayLength() < 4 || p[0].ValueKind != JsonValueKind.String) continue;
            var value = p[3].ValueKind == JsonValueKind.String ? p[3].GetString() : null;
            switch (p[0].GetString())
            {
                case "fn": fn ??= value; break;
                case "email" when value is not null: emails.Add(value); break;
            }
        }
        return (fn, emails);
    }

    /// <summary>CrowdSec CTI smoke (<c>/v2/smoke/{ip}</c>): its reputation, score, classifications and behaviours.</summary>
    public static ReputationEntry CrowdsecCti(JsonElement root, string ip)
    {
        var link = $"https://app.crowdsec.net/cti/{ip}";
        var reputation = Str(root, "reputation");
        var verdict = reputation switch
        {
            "malicious" => ReputationVerdicts.Malicious,
            "suspicious" => ReputationVerdicts.Suspicious,
            "known" or "safe" or "benign" => ReputationVerdicts.Benign,
            _ => ReputationVerdicts.Unknown,
        };
        int? score = root.TryGetProperty("scores", out var s) && s.TryGetProperty("overall", out var o) && o.TryGetProperty("total", out var t)
            && t.TryGetInt32(out var n) ? n : null;
        var labels = Labels(root, "behaviors")
            .Concat(root.TryGetProperty("classifications", out var c) ? Labels(c, "classifications").Concat(Labels(c, "false_positives")) : [])
            .Distinct().Take(8).ToList();
        DateTimeOffset? last = root.TryGetProperty("history", out var h) ? Date(Str(h, "last_seen")) : null;
        return new ReputationEntry("crowdsec-cti", verdict, score, Clean(reputation is null ? null : $"reputation {reputation}"), labels, last, link);
    }

    /// <summary>AbuseIPDB check (<c>/api/v2/check</c>): the confidence of abuse (0-100) from the reports of others.</summary>
    public static ReputationEntry AbuseIpDb(JsonElement root, string ip)
    {
        var link = $"https://www.abuseipdb.com/check/{ip}";
        if (!root.TryGetProperty("data", out var d)) return new("abuseipdb", ReputationVerdicts.Unknown, null, null, [], null, link);
        int? score = d.TryGetProperty("abuseConfidenceScore", out var s) && s.TryGetInt32(out var n) ? n : null;
        var reports = d.TryGetProperty("totalReports", out var r) && r.TryGetInt32(out var rn) ? rn : 0;
        var whitelisted = d.TryGetProperty("isWhitelisted", out var w) && w.ValueKind == JsonValueKind.True;
        var verdict = whitelisted ? ReputationVerdicts.Benign
            : score >= 50 ? ReputationVerdicts.Malicious
            : score > 0 || reports > 0 ? ReputationVerdicts.Suspicious
            : ReputationVerdicts.Unknown;
        var labels = new[] { Str(d, "usageType"), Str(d, "isp"), Str(d, "domain"), d.TryGetProperty("isTor", out var tor) && tor.ValueKind == JsonValueKind.True ? "Tor" : null }
            .Select(Clean).OfType<string>().ToList();
        return new("abuseipdb", verdict, score, $"{reports} report(s), confidence {score ?? 0}%", labels, Date(Str(d, "lastReportedAt")), link);
    }

    /// <summary>GreyNoise community (<c>/v3/community/{ip}</c>): whether it scans the whole internet, and whether that is benign.</summary>
    public static ReputationEntry GreyNoise(JsonElement root, string ip)
    {
        var link = $"https://viz.greynoise.io/ip/{ip}";
        var classification = Str(root, "classification");
        var riot = root.TryGetProperty("riot", out var r) && r.ValueKind == JsonValueKind.True;
        var noise = root.TryGetProperty("noise", out var n) && n.ValueKind == JsonValueKind.True;
        var verdict = classification switch
        {
            "malicious" => ReputationVerdicts.Malicious,
            "benign" => ReputationVerdicts.Benign,
            _ when riot => ReputationVerdicts.Benign,
            _ when noise => ReputationVerdicts.Suspicious,
            _ => ReputationVerdicts.Unknown,
        };
        var summary = noise ? "scans the whole internet" : riot ? "a known common business service" : "not seen scanning the internet";
        return new("greynoise", verdict, null, summary, new[] { Str(root, "name"), classification }.Select(Clean).OfType<string>().ToList(),
            Date(Str(root, "last_seen")), link);
    }

    private static IEnumerable<string> Labels(JsonElement parent, string name) =>
        parent.TryGetProperty(name, out var a) && a.ValueKind == JsonValueKind.Array
            ? a.EnumerateArray().Select(x => Clean(Str(x, "label") ?? Str(x, "name"))).OfType<string>()
            : [];

    private static string? Str(JsonElement e, string name) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;

    private static DateTimeOffset? Date(string? text) =>
        DateTimeOffset.TryParse(text, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var d) ? d : null;

    /// <summary>Outside text: no control characters, at most 200 characters, null when empty.</summary>
    public static string? Clean(string? text)
    {
        if (text is null) return null;
        var clean = new string(text.Select(c => char.IsControl(c) ? ' ' : c).ToArray()).Trim();
        if (clean.Length == 0) return null;
        return clean.Length > 200 ? clean[..200] : clean;
    }
}

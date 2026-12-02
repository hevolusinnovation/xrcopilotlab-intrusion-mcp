using XrCopilotLab.Intrusion.Mcp.Core.Analysis;
using XrCopilotLab.Intrusion.Mcp.Core.Geo;
using XrCopilotLab.Intrusion.Mcp.Core.Models;
using XrCopilotLab.Intrusion.Mcp.Core.Sources;

namespace XrCopilotLab.Intrusion.Mcp.Core.Queries;

/// <summary>The answers behind the MCP tools. Read-only: nothing here bans, unbans or writes. <paramref name="trusted"/>:
/// the administrators' own addresses (<c>Site:TrustedSources</c>); <paramref name="records"/>: what the toolkit's
/// installer recorded on this host (when it ran).</summary>
public sealed class IntrusionQueries(ILogSource source, IGeoLocator geo, IntrusionPolicy policy, TrustedNetworks? trusted = null,
    IToolkitRecords? records = null)
{
    public const int DefaultHours = 24;
    public const int MaxTop = 100;
    public const int MaxTimeline = 200;
    public const int MaxMapPoints = 150;
    public const int MaxSummaryHostAlerts = 20;
    public const int MaxSummaryActors = 20;

    private readonly TrustedNetworks _trusted = trusted ?? TrustedNetworks.None;
    private readonly IToolkitRecords _records = records ?? NoToolkitRecords.Instance;
    private readonly ThreatAnalyzer _analyzer = new(policy, geo, trusted);

    public string Host => source.Hostname;

    public bool Simulated => source.Simulated;

    /// <summary>Where an address is and whose network it is in.</summary>
    public GeoLocation Locate(string ip) => geo.Locate(ip);

    /// <summary>
    /// The period of a call. <paramref name="slotMinutes"/> wins: the last complete slot aligned to the clock (with 30, at
    /// 10:47 it is 10:00-10:30), so a scheduled round every 30 minutes sees each event exactly once, with no overlap and no
    /// gap. Then explicit bounds, then the last <paramref name="hours"/> hours.
    /// </summary>
    public Period Resolve(DateTimeOffset now, int? hours, DateTimeOffset? since, DateTimeOffset? until, int? slotMinutes = null)
    {
        if (slotMinutes is > 0)
        {
            var slot = TimeSpan.FromMinutes(Math.Min(slotMinutes.Value, 24 * 60));
            var utc = now.ToUniversalTime();
            var end = new DateTimeOffset(utc.Ticks - utc.Ticks % slot.Ticks, TimeSpan.Zero);
            return new Period(end - slot, end);
        }

        var to = until is { } u && u < now ? u : now;
        var maxHours = source.MaxDays * 24;
        var from = since ?? to.AddHours(-Math.Clamp(hours ?? DefaultHours, 1, maxHours));
        if (from < now.AddDays(-source.MaxDays)) from = now.AddDays(-source.MaxDays);
        if (from > to) from = to;
        return new Period(from, to);
    }

    public StatusResult Status(DateTimeOffset now)
    {
        var history = source.Read(now.AddDays(-source.MaxDays), now);
        var bans = ThreatAnalyzer.CurrentBans(history);
        var day = history.Where(e => e.Time >= now.AddHours(-24)).ToList();
        var authAvailable = day.Any(e => e.Origin == LogOrigin.Auth);

        var jails = history.Where(e => e.Jail is not null).Select(e => e.Jail!).Distinct().Order()
            .Select(j => new JailStatus(
                j,
                AttackCatalog.FromJail(j).ToString(),
                bans.Count(b => b.Jail == j),
                day.Count(e => e.Jail == j && e.Kind == LogEventKind.Ban),
                string.Equals(j, AttackCatalog.SshJail, StringComparison.OrdinalIgnoreCase) && authAvailable
                    ? day.Count(e => e.Kind == LogEventKind.FailedLogin)
                    : AttackCatalog.CountsAttempts(j) ? day.Count(e => e.Jail == j && e.Kind == LogEventKind.Found) : 0))
            .ToList();

        var detectors = history.GroupBy(e => e.Origin)
            .Select(g => new DetectorStatus(DetectorName(g.Key), g.Count(e => e.Time >= now.AddHours(-24)), g.Max(e => e.Time)))
            .OrderBy(d => d.Detector, StringComparer.Ordinal)
            .ToList();

        return new StatusResult(source.Hostname, source.Simulated, source.Describe(), now,
            history.Count > 0 ? history[0].Time : null,
            history.Count > 0 ? history[^1].Time : null,
            day.Count,
            bans.Select(b => b.Ip).Distinct().Count(),
            detectors,
            jails,
            geo.Attribution,
            source.Hosts);
    }

    public BannedResult Banned(DateTimeOffset now, string? jail)
    {
        var bans = ThreatAnalyzer.CurrentBans(source.Read(now.AddDays(-source.MaxDays), now))
            .Where(b => jail is null || string.Equals(b.Jail, jail, StringComparison.OrdinalIgnoreCase))
            .Select(b => new BannedIp(b.Ip, b.Jail, AttackCatalog.FromJail(b.Jail).ToString(), b.Since, geo.Locate(b.Ip)))
            .ToList();
        return new BannedResult(source.Hostname, source.Simulated, now, bans.Count, bans, geo.Attribution);
    }

    /// <summary>The rows at <paramref name="minLevel"/> or above (all of them by default), filtered; <c>ByLevel</c>
    /// counts the filtered rows at every level, so a caller knows what it left out.</summary>
    public AttemptsResult Attempts(DateTimeOffset now, Period period, string? jail, string? attackType, string? country, int top,
        ThreatLevel minLevel = ThreatLevel.Noise)
    {
        var reports = Reports(now, period)
            .Where(r => jail is null || r.Jails.Contains(jail, StringComparer.OrdinalIgnoreCase))
            .Where(r => attackType is null || r.AttackTypes.Contains(attackType, StringComparer.OrdinalIgnoreCase))
            .Where(r => country is null || string.Equals(r.Location.CountryCode, country, StringComparison.OrdinalIgnoreCase))
            .ToList();
        var shown = reports.Where(r => ThreatLevels.Of(r.Level) >= minLevel).ToList();
        return new AttemptsResult(source.Hostname, source.Simulated, period, shown.Count, shown.Take(Math.Clamp(top, 1, MaxTop)).ToList(), geo.Attribution,
            CountLevels(reports));
    }

    /// <summary>How many reports are at each level.</summary>
    public static LevelCounts CountLevels(IReadOnlyCollection<IpReport> reports) =>
        new(reports.Count(r => r.Level == ThreatLevels.Dangerous), reports.Count(r => r.Level == ThreatLevels.Targeted),
            reports.Count(r => r.Level == ThreatLevels.Noise));

    public IpDetailResult IpDetail(DateTimeOffset now, Period period, string ip)
    {
        var events = Window(now, period);
        // The 24 hours before the period only serve to judge its logins: the timeline is the period.
        var own = events.Where(e => e.SourceIp == ip && e.Time >= period.From).ToList();
        var report = Reports(now, period).FirstOrDefault(r => r.Ip == ip);
        var timeline = own
            .Where(e => e.Kind != LogEventKind.InvalidUser)
            .OrderByDescending(e => e.Time)
            .Take(MaxTimeline)
            .Select(e => new TimelineEntry(e.Time, e.Kind.ToString(), DetectorName(e.Origin), e.Jail, e.User, e.Port, e.Method,
                e.TargetPort, e.Path, e.Status, e.Rule, e.Detail, e.Outbound, e.Command, e.LinkedBy, e.Score, e.Injection, e.Host, e.Maintenance))
            .ToList();
        return new IpDetailResult(source.Hostname, source.Simulated, period, report,
            _analyzer.SuspiciousLogins(events).Where(s => s.Ip == ip && s.Time >= period.From).ToList(),
            own.Count(e => e.Kind != LogEventKind.InvalidUser), timeline, geo.Attribution, _trusted.Contains(ip));
    }

    public SuspiciousLoginsResult SuspiciousLogins(DateTimeOffset now, Period period)
    {
        var events = Window(now, period);
        return new SuspiciousLoginsResult(source.Hostname, source.Simulated, period,
            events.Count(e => e.Kind == LogEventKind.AcceptedLogin && e.Time >= period.From),
            _analyzer.SuspiciousLogins(events).Where(s => s.Time >= period.From).ToList(), geo.Attribution);
    }

    /// <summary>The picture of the period. <paramref name="minLevel"/> leaves the addresses below it out of
    /// <c>TopAttackers</c> and <c>MapPoints</c> only: the totals, the counts by type and country, <c>ByLevel</c> and
    /// <c>NoiseSummary</c> always hold every address.</summary>
    public SummaryResult Summary(DateTimeOffset now, Period period, int top, ThreatLevel minLevel = ThreatLevel.Noise)
    {
        var events = Window(now, period);
        var inPeriod = events.Where(e => e.Time >= period.From).ToList();
        var bans = ThreatAnalyzer.CurrentBans(source.Read(now.AddDays(-source.MaxDays), now));
        var reports = _analyzer.Reports(inPeriod, bans);
        var suspicious = _analyzer.SuspiciousLogins(events).Where(s => s.Time >= period.From).ToList();
        var campaigns = _analyzer.Campaigns(inPeriod, inPeriod.Where(e => e.Kind == LogEventKind.Ban).Select(e => e.SourceIp).ToHashSet());
        // The attack counts leave the administrators out; bans, logins and host alerts are the host's, whoever they were.
        var attacks = inPeriod.Where(e => !_trusted.Contains(e.SourceIp)).ToList();

        var byType = reports
            .SelectMany(r => r.AttackTypes.Select(t => (Type: t, r.Attempts)))
            .GroupBy(x => x.Type)
            .Select(g => new AttackTypeCount(g.Key, AttackCatalog.Describe(Enum.Parse<AttackType>(g.Key)), g.Count(), g.Sum(x => x.Attempts)))
            .OrderByDescending(x => x.Attempts)
            .ToList();
        var byCountry = reports
            .GroupBy(r => r.Location.CountryCode)
            .Select(g => new CountryCount(g.Key, g.First().Location.Country, g.Count(), g.Sum(r => r.Attempts)))
            .OrderByDescending(c => c.Attempts)
            .Take(20)
            .ToList();
        var shown = reports.Where(r => ThreatLevels.Of(r.Level) >= minLevel).ToList();
        var noise = reports.Where(r => r.Level == ThreatLevels.Noise).ToList();
        var points = shown
            .Where(r => r.Location.Latitude is not null && r.Location.Longitude is not null)
            .Take(MaxMapPoints)
            .Select(r => new MapPoint(r.Ip, r.Location.Latitude!.Value, r.Location.Longitude!.Value, r.Location.Country, r.Location.City, r.Severity, r.Attempts, r.AttackTypes, r.Level))
            .ToList();

        var totals = new SummaryTotals(
            reports.Sum(r => r.Attempts),
            reports.Count,
            inPeriod.Count(e => e.Kind == LogEventKind.Ban),
            bans.Select(b => b.Ip).Distinct().Count(),
            inPeriod.Count(e => e.Kind == LogEventKind.AcceptedLogin),
            suspicious.Count,
            attacks.Count(e => e.Kind == LogEventKind.FirewallBlock),
            attacks.Count(e => e.Kind == LogEventKind.WebRequest),
            attacks.Count(e => e.Kind == LogEventKind.CrowdsecAlert),
            attacks.Count(e => e.Kind == LogEventKind.IdsAlert),
            inPeriod.Count(e => e.Kind == LogEventKind.HostAlert),
            attacks.Count(e => e.Kind == LogEventKind.WafAlert),
            attacks.Count(e => e.Injection is not null && e.Kind != LogEventKind.InvalidUser),
            inPeriod.Count(e => e.Kind == LogEventKind.EgressBlock));

        return new SummaryResult(source.Hostname, source.Simulated, period, totals, byType, byCountry, ThreatAnalyzer.TargetedPorts(attacks, 15),
            shown.Take(Math.Clamp(top, 1, MaxTop)).ToList(), campaigns, suspicious, points,
            inPeriod.Where(e => e.Kind == LogEventKind.HostAlert).OrderByDescending(e => e.Time).Take(MaxSummaryHostAlerts)
                .Select(ThreatAnalyzer.ToHostAlert).ToList(),
            geo.Attribution, _analyzer.AdminActivity(inPeriod),
            CountLevels(reports),
            new NoiseSummary(noise.Count, noise.Sum(r => r.FirewallBlocks), noise.Sum(r => r.Attempts), 0),
            ActorGrouper.Group(reports.Where(r => ThreatLevels.Of(r.Level) >= minLevel), MaxSummaryActors),
            inPeriod.Count > 0 ? inPeriod.Min(e => e.Time) : null);
    }

    /// <summary>The actors of the period (<see cref="ActorGrouper"/>) at <paramref name="minLevel"/> or above.</summary>
    public ActorsResult Actors(DateTimeOffset now, Period period, int top, ThreatLevel minLevel = ThreatLevel.Noise)
    {
        var all = ActorGrouper.Group(Reports(now, period), ActorGrouper.MaxActors);
        var shown = all.Where(a => ThreatLevels.Of(a.Level) >= minLevel).ToList();
        return new ActorsResult(source.Hostname, source.Simulated, period, shown.Count, shown.Take(Math.Clamp(top, 1, ActorGrouper.MaxActors)).ToList(), geo.Attribution);
    }

    /// <summary>The actor an address belongs to in the period, with its other addresses, or null.</summary>
    public Actor? ActorOf(DateTimeOffset now, Period period, string ip)
    {
        var reports = Reports(now, period);
        var own = reports.FirstOrDefault(r => r.Ip == ip);
        if (own is null) return null;
        var key = ActorGrouper.Key(own);
        return ActorGrouper.Group(reports.Where(r => ActorGrouper.Key(r) == key), 1).FirstOrDefault()
            // An address alone and of noise is no actor for the list, but it is its own when asked about.
            ?? ActorGrouper.Group([own with { Level = ThreatLevels.Targeted }], 1).Select(a => a with { Level = own.Level }).FirstOrDefault();
    }

    /// <summary>The latest sites and addresses blocked (or, in observe mode, seen) on their way out, newest first.</summary>
    public IReadOnlyList<EgressBlockEntry> EgressBlocks(DateTimeOffset now, Period period, int top) =>
        source.Read(period.From, period.To)
            .Where(e => e.Kind == LogEventKind.EgressBlock)
            .OrderByDescending(e => e.Time)
            .Take(Math.Clamp(top, 1, MaxTop))
            .Select(e => new EgressBlockEntry(e.Time, e.Path ?? "", e.SourceIp, e.Rule ?? "", e.Detail ?? "", e.TargetPort, e.Protocol))
            .ToList();

    public HostActivityResult HostActivity(DateTimeOffset now, Period period, string? attackType, bool unlinkedOnly)
    {
        var alerts = Window(now, period)
            .Where(e => e.Kind == LogEventKind.HostAlert && e.Time >= period.From)
            .ToList();
        var byType = alerts
            .GroupBy(AttackCatalog.FromHostAlert)
            .Select(g => new AttackTypeCount(g.Key.ToString(), AttackCatalog.Describe(g.Key), g.Where(e => e.HasAddress).Select(e => e.SourceIp).Distinct().Count(), g.Count()))
            .OrderByDescending(x => x.Attempts)
            .ToList();
        var shown = alerts
            .Where(e => attackType is null || string.Equals(AttackCatalog.FromHostAlert(e).ToString(), attackType, StringComparison.OrdinalIgnoreCase))
            .Where(e => !unlinkedOnly || !e.HasAddress)
            .OrderByDescending(e => e.Time)
            .Take(MaxTimeline)
            .Select(ThreatAnalyzer.ToHostAlert)
            .ToList();
        return new HostActivityResult(source.Hostname, source.Simulated, period, alerts.Count, alerts.Count(e => !e.HasAddress), byType, shown, geo.Attribution);
    }

    public static string DetectorName(LogOrigin origin) => origin switch
    {
        LogOrigin.Fail2ban => "fail2ban",
        LogOrigin.Auth => "sshd",
        LogOrigin.Firewall => "ufw",
        LogOrigin.WebAccess => "nginx",
        LogOrigin.Suricata => "suricata",
        LogOrigin.Falco => "falco",
        LogOrigin.ModSecurity => "modsecurity",
        LogOrigin.Egress => "egress",
        _ => "crowdsec",
    };

    private List<IpReport> Reports(DateTimeOffset now, Period period)
    {
        var inPeriod = Window(now, period).Where(e => e.Time >= period.From).ToList();
        var bans = ThreatAnalyzer.CurrentBans(source.Read(now.AddDays(-source.MaxDays), now));
        return _analyzer.Reports(inPeriod, bans).ToList();
    }

    /// <summary>
    /// The period plus the 24 hours before it: a login at the start of the period is judged on the failures that
    /// preceded it, and a Falco alert is tied to the login that opened its session (a trusted source's is an
    /// administrator's) and marked when the toolkit's own install caused it.
    /// </summary>
    private List<LogEvent> Window(DateTimeOffset now, Period period) =>
        HostAlertLinker.Link(source.Read(period.From.AddHours(-24), period.To), _trusted, _records.Maintenance()).ToList();
}

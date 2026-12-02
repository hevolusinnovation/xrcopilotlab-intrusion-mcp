using XrCopilotLab.Intrusion.Mcp.Core.Advice;
using XrCopilotLab.Intrusion.Mcp.Core.Analysis;
using XrCopilotLab.Intrusion.Mcp.Core.Guard;
using XrCopilotLab.Intrusion.Mcp.Core.Queries;
using XrCopilotLab.Intrusion.Mcp.Server.Advice;
using XrCopilotLab.Intrusion.Mcp.Core.Fixes;
using XrCopilotLab.Intrusion.Mcp.Server.Authentication;
using XrCopilotLab.Intrusion.Mcp.Server.Fixes;
using XrCopilotLab.Intrusion.Mcp.Server.Investigation;
using XrCopilotLab.Intrusion.Mcp.Server.Sources;

namespace XrCopilotLab.Intrusion.Mcp.Server;

/// <summary>
/// The same answers as the MCP tools, as plain HTTP GETs under <c>/api</c>, with the same key. A blueprint can only
/// provision an MCP server it builds itself (<c>kind: builder</c>, HTTP calls on a connection): with this face the
/// whole sentinel module installs from the manifest, with no step in the UI. The MCP face stays for whoever
/// registers the server by hand. Every route takes <c>host</c>: without it, all the hosts of the key's tenant.
/// </summary>
public static class RestApi
{
    /// <summary>Set by the package's nginx on the monitoring page's public routes (the Mappa tab): the summary then blanks the
    /// address, account and command of the host alerts in an administrator's session or of the toolkit's own install. It
    /// can only take away. A reverse proxy of the customer's that publishes /api/summary must set it too.</summary>
    public const string PublicViewHeader = "X-Xrc-Public-View";

    public static void MapRestApi(this WebApplication app, bool collector = false)
    {
        var api = app.MapGroup("/api").RequireAuthorization(KeyPolicies.Query);

        api.MapGet("/hosts", (HttpContext http, QueryScope scope) => Results.Ok(new { hosts = scope.HostNames(http.User) }));

        api.MapGet("/status", (HttpContext http, QueryScope scope, TimeProvider clock, string? host, CancellationToken ct) =>
            Answer(http, scope, clock, host, ct, (q, now) => q.Status(now)));

        api.MapGet("/banned", (HttpContext http, QueryScope scope, TimeProvider clock, string? host, string? jail, CancellationToken ct) =>
            Answer(http, scope, clock, host, ct, (q, now) => q.Banned(now, Blank(jail))));

        api.MapGet("/attempts", (HttpContext http, QueryScope scope, TimeProvider clock, string? host, int? hours, DateTimeOffset? since, DateTimeOffset? until,
                int? slotMinutes, string? jail, string? attackType, string? country, int? top, string? minLevel, CancellationToken ct) =>
            MinLevel(minLevel) is not { } level ? Task.FromResult(BadLevel(minLevel)) :
            Answer(http, scope, clock, host, ct, (q, now) =>
                q.Attempts(now, q.Resolve(now, hours, since, until, slotMinutes), Blank(jail), Blank(attackType), Blank(country), top ?? 20, level)));

        api.MapGet("/ips/{ip}", (HttpContext http, QueryScope scope, TimeProvider clock, string ip, string? host, int? hours, DateTimeOffset? since,
                DateTimeOffset? until, CancellationToken ct) =>
            Answer(http, scope, clock, host, ct, (q, now) => q.IpDetail(now, q.Resolve(now, hours, since, until), ip.Trim())));

        // The dossier of one address (behind the page's password, like every /api/ip route): the logs, its actor, the registry,
        // the reputation services that are configured, a verdict, the next steps, an abuse report draft and the evidence.
        api.MapGet("/ips/{ip}/investigation", async (HttpContext http, QueryScope scope, TimeProvider clock, InvestigationService investigations,
                string ip, string? host, int? hours, DateTimeOffset? since, DateTimeOffset? until, bool? outside, CancellationToken ct) =>
        {
            if (!System.Net.IPAddress.TryParse(ip.Trim(), out _)) return Results.BadRequest(new { error = $"'{ip}' is not an IPv4 or IPv6 address" });
            var now = clock.GetUtcNow();
            var queries = await scope.OpenAsync(http.User, Blank(host), now, ct);
            if (queries is null) return Results.NotFound(new { error = $"host '{host}' is not one of this key's hosts", hosts = scope.HostNames(http.User) });
            return Results.Ok(await investigations.InvestigateAsync(queries, now, queries.Resolve(now, hours ?? 168, since, until), ip.Trim(), outside ?? true, ct));
        });

        // The addresses grouped by who is behind them (network owner, shared traits), worst first.
        api.MapGet("/actors", (HttpContext http, QueryScope scope, TimeProvider clock, string? host, int? hours, DateTimeOffset? since,
                DateTimeOffset? until, int? top, string? minLevel, CancellationToken ct) =>
            MinLevel(minLevel) is not { } level ? Task.FromResult(BadLevel(minLevel)) :
            Answer(http, scope, clock, host, ct, (q, now) => q.Actors(now, q.Resolve(now, hours, since, until), top ?? 20, level)));

        api.MapGet("/suspicious-logins", (HttpContext http, QueryScope scope, TimeProvider clock, string? host, int? hours, DateTimeOffset? since,
                DateTimeOffset? until, int? slotMinutes, CancellationToken ct) =>
            Answer(http, scope, clock, host, ct, (q, now) => q.SuspiciousLogins(now, q.Resolve(now, hours, since, until, slotMinutes))));

        // Every level by default: the page hides the noise on the map itself (a toggle), and counts it.
        api.MapGet("/summary", (HttpContext http, QueryScope scope, TimeProvider clock, string? host, int? hours, DateTimeOffset? since,
                DateTimeOffset? until, int? slotMinutes, int? top, string? minLevel, CancellationToken ct) =>
            MinLevel(minLevel) is not { } level ? Task.FromResult(BadLevel(minLevel)) :
            Answer(http, scope, clock, host, ct, (q, now) =>
                ForRest(q.Summary(now, q.Resolve(now, hours, since, until, slotMinutes), top ?? 10, level), http.Request.Headers.ContainsKey(PublicViewHeader))));

        // The trusted sources' own activity (the administrators): for the page's protected «Stato server» tab.
        api.MapGet("/admin-activity", (HttpContext http, QueryScope scope, TimeProvider clock, string? host, int? hours, DateTimeOffset? since,
                DateTimeOffset? until, CancellationToken ct) =>
            Answer(http, scope, clock, host, ct, (q, now) =>
            {
                var summary = q.Summary(now, q.Resolve(now, hours, since, until), 1);
                return new { summary.Host, summary.Period, summary.AdminActivity };
            }));

        api.MapGet("/host-activity", (HttpContext http, QueryScope scope, TimeProvider clock, string? host, int? hours, DateTimeOffset? since,
                DateTimeOffset? until, int? slotMinutes, string? attackType, bool? unlinkedOnly, CancellationToken ct) =>
            Answer(http, scope, clock, host, ct, (q, now) =>
                q.HostActivity(now, q.Resolve(now, hours, since, until, slotMinutes), Blank(attackType), unlinkedOnly ?? false)));

        api.MapGet("/egress", (HttpContext http, QueryScope scope, TimeProvider clock, string? host, int? hours, DateTimeOffset? since,
                DateTimeOffset? until, int? top, CancellationToken ct) =>
            Answer(http, scope, clock, host, ct, (q, now) => q.EgressBlocks(now, q.Resolve(now, hours, since, until), top ?? 20)));

        // What follows is about the host this server runs on: a collector runs elsewhere and has none of it.
        if (collector) return;

        // The server on the map: the only host fact the page's public tab reads (the package's nginx serves it, /api/summary
        // and /api/banned without the page's user and password; everything else asks for them).
        api.MapGet("/site", (GuardQueries g, TimeProvider clock) => g.Site(clock.GetUtcNow()));

        api.MapGet("/guardians", (GuardQueries g, TimeProvider clock) => g.Guardians(clock.GetUtcNow()));

        api.MapGet("/vpn", (GuardQueries g, TimeProvider clock) => g.Vpn(clock.GetUtcNow()));

        api.MapGet("/audit", (GuardQueries g, TimeProvider clock) => g.Audit(clock.GetUtcNow()));

        api.MapGet("/posture", (GuardQueries g, IntrusionQueries q, TimeProvider clock, int? hours, DateTimeOffset? since, DateTimeOffset? until) =>
        {
            var now = clock.GetUtcNow();
            return g.Posture(now, q.Resolve(now, hours ?? GuardQueries.DefaultPostureHours, since, until));
        });

        // The one write face: the SOC process posts advice a person approved, so the page and the agent can show what
        // has been decided. It is only stored and shown — the toolkit never applies it or runs a command.
        var advice = api.MapGroup("/advice");

        advice.MapPost("", (AdviceRequest body, AdviceStore store, TimeProvider clock) =>
        {
            try
            {
                var (item, created) = store.Upsert(body, clock.GetUtcNow());
                return Results.Json(
                    new { id = item.Id, status = created ? "received" : "updated" },
                    statusCode: created ? StatusCodes.Status201Created : StatusCodes.Status200OK);
            }
            catch (AdviceValidationException ex)
            {
                return Results.Problem(detail: ex.Message, statusCode: StatusCodes.Status400BadRequest);
            }
        }).AddEndpointFilter(RejectOversized);

        advice.MapGet("", (AdviceStore store, GuardQueries g, TimeProvider clock, int? hours) =>
        {
            var now = clock.GetUtcNow();
            return g.Advice(now, store.List(now, hours));
        });

        advice.MapPost("/{id}/done", (string id, AdviceStore store, TimeProvider clock) =>
            store.MarkDone(id, clock.GetUtcNow())
                ? Results.Ok(new { id = id.Trim(), status = AdviceLimits.StatusDone })
                : Results.NotFound());

        // Approved fixes: any key reads the list; only a key with the propose role proposes. Nothing here applies anything:
        // a person approves over SSH with xrc-remediate.
        var fixes = api.MapGroup("/fixes");

        fixes.MapGet("", (FixQueries f, TimeProvider clock, int? hours) => f.Fixes(clock.GetUtcNow(), hours));

        fixes.MapGet("/catalog", (FixQueries f) => new { executorInstalled = f.ExecutorInstalled, actions = FixCatalog.All });

        fixes.MapGet("/{id}", (string id, FixQueries f, TimeProvider clock) =>
            f.Find(id, clock.GetUtcNow()) is { } view ? Results.Ok(new { fix = view, untrusted = FixRegistry.ClientText }) : Results.NotFound());

        fixes.MapPost("", (ProposalRequest body, HttpContext http, FixQueries f, TimeProvider clock) =>
        {
            try
            {
                var (view, created) = f.Propose(body, http.User, "api", clock.GetUtcNow());
                return Results.Json(view, statusCode: created ? StatusCodes.Status201Created : StatusCodes.Status200OK);
            }
            catch (UnauthorizedAccessException ex)
            {
                return Results.Json(new { error = ex.Message }, statusCode: StatusCodes.Status403Forbidden);
            }
            catch (ProposalValidationException ex)
            {
                return Results.Problem(detail: ex.Message, statusCode: StatusCodes.Status400BadRequest);
            }
            catch (ProposalStoreUnavailableException ex)
            {
                return Results.Problem(detail: ex.Message, statusCode: StatusCodes.Status503ServiceUnavailable);
            }
        }).RequireAuthorization(KeyPolicies.Propose).AddEndpointFilter(RejectOversized);
    }

    /// <summary>
    /// The summary as <c>/api/summary</c> gives it. Never the administrators' activity: that route is the public map's,
    /// whatever proxy is in front, and <c>adminActivity</c> is served by <c>/api/admin-activity</c> only. In the public
    /// view (<see cref="PublicViewHeader"/>) the host alerts of an administrator's session or of the toolkit's install
    /// keep their rule, time and counts, without address, account or command.
    /// </summary>
    public static SummaryResult ForRest(SummaryResult summary, bool publicView)
    {
        var rest = summary with { AdminActivity = null };
        if (!publicView) return rest;
        return rest with
        {
            HostAlerts = rest.HostAlerts
                .Select(a => a.Maintenance || a.LinkedBy == "admin-session" ? a with { Ip = null, User = null, Command = null } : a)
                .ToList(),
        };
    }

    private static async Task<IResult> Answer<T>(HttpContext http, QueryScope scope, TimeProvider clock, string? host, CancellationToken ct,
        Func<IntrusionQueries, DateTimeOffset, T> answer)
    {
        var now = clock.GetUtcNow();
        var queries = await scope.OpenAsync(http.User, Blank(host), now, ct);
        return queries is null
            ? Results.NotFound(new { error = $"host '{host}' is not one of this key's hosts", hosts = scope.HostNames(http.User) })
            : Results.Ok(answer(queries, now));
    }

    // 413 for a body over the cap, before the handler runs. The caller is trusted (it has the key); this guards a mistake.
    private static async ValueTask<object?> RejectOversized(EndpointFilterInvocationContext ctx, EndpointFilterDelegate next)
    {
        if (ctx.HttpContext.Request.ContentLength is long len && len > AdviceLimits.MaxBodyBytes)
            return Results.StatusCode(StatusCodes.Status413PayloadTooLarge);
        return await next(ctx);
    }

    /// <summary>The <c>minLevel</c> of a REST call: empty is every level (noise and up), an unknown name is null.</summary>
    public static ThreatLevel? MinLevel(string? value) => Blank(value) is null ? ThreatLevel.Noise : ThreatLevels.Parse(value);

    private static IResult BadLevel(string? value) =>
        Results.BadRequest(new { error = $"minLevel '{value}' is not one of noise, targeted, dangerous" });

    // A builder tool sends an empty value for an argument the model left out: treat it as no filter.
    private static string? Blank(string? value) => string.IsNullOrWhiteSpace(value) ? null : value.Trim();
}

using System.Threading.RateLimiting;
using Azure.Monitor.OpenTelemetry.AspNetCore;
using Azure.Storage.Blobs;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.Extensions.Options;
using OpenTelemetry.Instrumentation.AspNetCore;
using OpenTelemetry.Trace;
using XrCopilotLab.Intrusion.Mcp.Core.Advice;
using XrCopilotLab.Intrusion.Mcp.Core.Analysis;
using XrCopilotLab.Intrusion.Mcp.Core.Collector;
using XrCopilotLab.Intrusion.Mcp.Core.Geo;
using XrCopilotLab.Intrusion.Mcp.Server.Investigation;
using XrCopilotLab.Intrusion.Mcp.Core.Guard;
using XrCopilotLab.Intrusion.Mcp.Core.Queries;
using XrCopilotLab.Intrusion.Mcp.Core.Simulation;
using XrCopilotLab.Intrusion.Mcp.Core.Sources;
using XrCopilotLab.Intrusion.Mcp.Server;
using XrCopilotLab.Intrusion.Mcp.Server.A2a;
using XrCopilotLab.Intrusion.Mcp.Server.Actions;
using XrCopilotLab.Intrusion.Mcp.Server.Advice;
using XrCopilotLab.Intrusion.Mcp.Server.Alerts;
using XrCopilotLab.Intrusion.Mcp.Server.Agent;
using XrCopilotLab.Intrusion.Mcp.Server.Audit;
using XrCopilotLab.Intrusion.Mcp.Server.Authentication;
using XrCopilotLab.Intrusion.Mcp.Server.Collector;
using XrCopilotLab.Intrusion.Mcp.Server.Crowdsec;
using XrCopilotLab.Intrusion.Mcp.Server.Egress;
using XrCopilotLab.Intrusion.Mcp.Server.Fixes;
using XrCopilotLab.Intrusion.Mcp.Server.Remediation;
using XrCopilotLab.Intrusion.Mcp.Server.Sources;
using XrCopilotLab.Intrusion.Mcp.Server.Tools;

// The audit is this same binary, started by root on a timer (… audit): it takes its picture of the host and exits.
if (args is ["audit", ..]) return AuditCollector.Run(args[1..], Console.Out);
// The approved fixes: this same binary as root, started by xrc-remediate in a sandboxed transient unit.
if (args is ["remediate", ..]) return RemediateCommand.Run(args[1..], Console.Out);
// The egress filter lists: this same binary builds them from the downloaded block lists (... egress build).
if (args is ["egress", ..]) return EgressCommand.Run(args[1..], Console.Out);
// CrowdSec's whitelist of the trusted sources: written by install.sh (... crowdsec whitelist).
if (args is ["crowdsec", ..]) return CrowdsecCommand.Run(args[1..], Console.Out, Console.Error);
// The agents' actions, as root: started by xrcopilotlab-actions.service when actions.json changes, or by xrc-actions.
if (args is ["actions", ..]) return XrCopilotLab.Intrusion.Mcp.Server.Actions.ActionsCommand.Run(args[1..], Console.Out);
// One test message with the alerts' configuration (sudo xrc-alerts test): the service exposes nothing to send one.
if (args is ["alerts", ..]) return AlertsCommand.Run(args[1..], Console.Out);

var builder = WebApplication.CreateBuilder(args);

var server = builder.Configuration.GetSection(ServerOptions.SectionName).Get<ServerOptions>() ?? new ServerOptions();
server.Validate();

// The agent runs on the customer's host and only sends: no web server, no port.
if (server.IsAgent)
{
    var agentHost = Host.CreateApplicationBuilder(args);
    var agent = agentHost.Configuration.GetSection(AgentOptions.SectionName).Get<AgentOptions>() ?? new AgentOptions();
    agent.Validate();
    agentHost.Services.AddSingleton(Options.Create(agent));
    agentHost.Services.AddSingleton(TimeProvider.System);
    agentHost.Services.AddHttpClient(AgentWorker.ClientName, c => AgentWorker.Configure(c, agent));
    agentHost.Services.AddHostedService<AgentWorker>();
    agentHost.Build().Run();
    return 0;
}

var policy = builder.Configuration.GetSection(IntrusionPolicy.SectionName).Get<IntrusionPolicy>() ?? new IntrusionPolicy();
builder.Services.AddSingleton(server);
builder.Services.AddSingleton(policy);
// The administrators' own addresses (Site:TrustedSources): never attackers. A wrong entry stops the start, with its name,
// rather than leaving the office on the map as an attacker.
var siteOptions = builder.Configuration.GetSection(SiteOptions.SectionName).Get<SiteOptions>() ?? new SiteOptions();
TrustedNetworks trustedSources;
try { trustedSources = TrustedNetworks.Parse(siteOptions.TrustedSources); }
catch (FormatException ex)
{
    // Written to the journal (stderr), and no start: systemd shows it, install.sh points at journalctl.
    Console.Error.WriteLine($"error: {ex.Message}. Fix /etc/xrcopilotlab-intrusion-mcp/site.env (or TRUSTED_SOURCES at install) and restart.");
    return 1;
}
builder.Services.AddSingleton(trustedSources);
builder.Services.AddSingleton(TimeProvider.System);
builder.Services.AddHttpContextAccessor();
var connection = builder.Configuration.GetSection(ConnectionOptions.SectionName).Get<ConnectionOptions>() ?? new ConnectionOptions();
builder.Services.AddSingleton(connection);

// Two kinds of key: XRCopilotLab reads (role query, one tenant), an agent writes (role ingest, one host).
builder.Services.AddOptions<ApiKeyOptions>().Bind(builder.Configuration.GetSection(ApiKeyOptions.SectionName));
(builder.Configuration.GetSection(ApiKeyOptions.SectionName).Get<ApiKeyOptions>() ?? new ApiKeyOptions()).Validate();
builder.Services.AddOptions<CollectorOptions>().Bind(builder.Configuration.GetSection(CollectorOptions.SectionName));
builder.Services
    .AddAuthentication(ApiKeyAuthenticationHandler.SchemeName)
    .AddScheme<AuthenticationSchemeOptions, ApiKeyAuthenticationHandler>(ApiKeyAuthenticationHandler.SchemeName, _ => { });
builder.Services.AddAuthorization(o =>
{
    o.AddPolicy(KeyPolicies.Query, p => p.AddAuthenticationSchemes(ApiKeyAuthenticationHandler.SchemeName).RequireClaim(KeyClaims.Role, KeyRoles.Query));
    o.AddPolicy(KeyPolicies.Propose, p => p.AddAuthenticationSchemes(ApiKeyAuthenticationHandler.SchemeName).RequireClaim(KeyClaims.Role, KeyRoles.Propose));
    o.AddPolicy(KeyPolicies.Act, p => p.AddAuthenticationSchemes(ApiKeyAuthenticationHandler.SchemeName).RequireClaim(KeyClaims.Role, KeyRoles.Act));
    o.AddPolicy(KeyPolicies.Ingest, p => p.AddAuthenticationSchemes(ApiKeyAuthenticationHandler.SchemeName).RequireClaim(KeyClaims.Role, KeyRoles.Ingest));
    o.DefaultPolicy = o.GetPolicy(KeyPolicies.Query)!;
});

builder.Services.AddRateLimiter(options =>
{
    options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
    options.GlobalLimiter = PartitionedRateLimiter.Create<HttpContext, string>(http =>
    {
        var key = http.User.FindFirst(KeyClaims.AgentId)?.Value ?? http.Connection.RemoteIpAddress?.ToString() ?? "anonymous";
        return RateLimitPartition.GetSlidingWindowLimiter(key, _ => new SlidingWindowRateLimiterOptions
        {
            PermitLimit = 120,
            Window = TimeSpan.FromMinutes(1),
            SegmentsPerWindow = 6,
            QueueLimit = 0
        });
    });
});

// Where the events come from, and where the addresses are. The simulated mode has its own invented geography; the
// real mode uses the DB-IP Lite file if one is configured; the collector both, by address range.
var simulation = builder.Configuration.GetSection(SimulationOptions.SectionName).Get<SimulationOptions>() ?? new SimulationOptions();
var geoOptions = builder.Configuration.GetSection(GeoOptions.SectionName).Get<GeoOptions>() ?? new GeoOptions();
if (server.IsSimulated)
{
    var source = new SimulatedLogSource(simulation);
    builder.Services.AddSingleton<ILogSource>(source);
    builder.Services.AddSingleton<ISourceResolver>(new SingleSourceResolver(source));
    builder.Services.AddSingleton<IGeoLocator>(new SyntheticGeo());
    builder.Services.AddSingleton<IHostInspector>(new SimulatedHostInspector());
}
else if (server.IsCollector)
{
    var collector = builder.Configuration.GetSection(CollectorOptions.SectionName).Get<CollectorOptions>() ?? new CollectorOptions();
    collector.Validate();
    builder.Services.AddSingleton<IByteLogStore>(_ => string.Equals(collector.Store, CollectorOptions.BlobStore, StringComparison.OrdinalIgnoreCase)
        ? new BlobByteLogStore(new BlobContainerClient(
            collector.BlobConnectionString ?? throw new InvalidOperationException("Collector:BlobConnectionString is not set"), collector.BlobContainer))
        : new FileByteLogStore(collector.StorePath));
    builder.Services.AddSingleton(sp => new StoredEvents(sp.GetRequiredService<IByteLogStore>(), collector.RetentionDays));
    builder.Services.AddSingleton<ISourceResolver>(sp => new CollectorSourceResolver(
        sp.GetRequiredService<IOptionsMonitor<CollectorOptions>>(), sp.GetRequiredService<StoredEvents>(),
        collector.SimulatedTenants.Count > 0 ? new SimulatedLogSource(simulation) : null));
    builder.Services.AddSingleton<IGeoLocator>(sp => new DocumentationAwareGeo(
        GeoDatabaseLoader.Load(geoOptions, sp.GetRequiredService<ILoggerFactory>().CreateLogger("Geo"))));
    builder.Services.AddHostedService<CollectorMaintenance>();
}
else
{
    var logs = builder.Configuration.GetSection(LogFileOptions.SectionName).Get<LogFileOptions>() ?? new LogFileOptions();
    builder.Services.AddSingleton<ILogSource>(sp => new FileLogSource(logs, sp.GetRequiredService<ILogger<FileLogSource>>(),
        TimeSpan.FromSeconds(Math.Clamp(logs.CacheSeconds ?? FileLogSource.DefaultCacheSeconds, 0, 300))));
    builder.Services.AddSingleton<ISourceResolver>(sp => new SingleSourceResolver(sp.GetRequiredService<ILogSource>()));
    // What install.sh recorded as root: the files it wrote and when it ran (/var/lib/xrcopilotlab-toolkit).
    ToolkitRecordFiles? records = null;
    builder.Services.AddSingleton<IToolkitRecords>(sp => records ??= new ToolkitRecordFiles(logs.ToolkitStateDir,
        sp.GetRequiredService<ILoggerFactory>().CreateLogger<ToolkitRecordFiles>()));
    builder.Services.AddSingleton<IHostInspector>(sp => new SystemHostInspector(logs, connection, sp.GetRequiredService<ILogger<SystemHostInspector>>(),
        sp.GetRequiredService<IToolkitRecords>()));
    // Documentation addresses (RFC 5737) never reach a real host from the internet: they are the Docker lab's attackers,
    // and get the invented places of the simulated mode, so the lab's map has cities. Every other address: DB-IP.
    builder.Services.AddSingleton<IGeoLocator>(sp => new DocumentationAwareGeo(GeoDatabaseLoader.Load(geoOptions, sp.GetRequiredService<ILoggerFactory>().CreateLogger("Geo"))));
}
builder.Services.AddSingleton<QueryScope>();
// The guardians, the VPN, the posture and the advice are about the host the server runs on: a collector has none of it.
if (!server.IsCollector)
{
    builder.Services.AddSingleton<IntrusionQueries>();
    builder.Services.AddSingleton(builder.Configuration.GetSection(SiteOptions.SectionName).Get<SiteOptions>() ?? new SiteOptions());
    builder.Services.AddSingleton<ISiteLocation, HttpSiteLocation>();
    builder.Services.AddSingleton<GuardQueries>();
    builder.Services.AddSingleton(builder.Configuration.GetSection(AdviceOptions.SectionName).Get<AdviceOptions>() ?? new AdviceOptions());
    builder.Services.AddSingleton<AdviceStore>();
    // Proposed fixes: stored here, decided only by a person with xrc-remediate on the server.
    builder.Services.AddSingleton(builder.Configuration.GetSection(RemediationOptions.SectionName).Get<RemediationOptions>() ?? new RemediationOptions());
    builder.Services.AddSingleton<ProposalStore>();
    builder.Services.AddSingleton(sp =>
    {
        var guard = sp.GetRequiredService<GuardQueries>();
        var queries = sp.GetRequiredService<IntrusionQueries>();
        return new FixQueries(sp.GetRequiredService<ProposalStore>(), sp.GetRequiredService<RemediationOptions>(), sp.GetRequiredService<AdviceStore>(),
            now => guard.Posture(now, queries.Resolve(now, GuardQueries.DefaultPostureHours, null, null)).Findings,
            sp.GetRequiredService<ILogger<FixQueries>>());
    });
    // Alerts on the phone (Telegram) when something dangerous appears: off until xrc-alerts telegram configures them.
    // Their own HttpClient, not the factory's: its logging handlers write the request URL, and Telegram's has the token
    // in it. For the same reason they stay off when Application Insights traces outgoing calls.
    var alerts = builder.Configuration.GetSection(AlertOptions.SectionName).Get<AlertOptions>() ?? new AlertOptions();
    if (alerts.Enabled && !string.IsNullOrWhiteSpace(builder.Configuration["APPLICATIONINSIGHTS_CONNECTION_STRING"]))
    {
        Console.Error.WriteLine("warning: Alerts are off: Application Insights would record the Telegram URL, which holds the bot's token.");
        alerts.Telegram = new TelegramOptions();
    }
    builder.Services.AddSingleton(alerts);
    builder.Services.AddSingleton<IAlertSender>(_ =>
    {
        var client = new HttpClient(new SocketsHttpHandler { PooledConnectionLifetime = TimeSpan.FromMinutes(5) });
        TelegramAlertSender.Configure(client);
        return new TelegramAlertSender(client, alerts);
    });
    builder.Services.AddHostedService(AlertService.Create);
}
// Investigations: the logs plus public sources (RDAP, optional reputation services), only on request, cached.
builder.Services.AddSingleton(builder.Configuration.GetSection(InvestigationOptions.SectionName).Get<InvestigationOptions>() ?? new InvestigationOptions());
builder.Services.AddSingleton(sp => new InvestigationService(sp.GetRequiredService<InvestigationOptions>(), InvestigationService.CreateClient(),
    sp.GetRequiredService<TimeProvider>(), sp.GetRequiredService<ILogger<InvestigationService>>()));
// The agents' actions: accepted and kept here, applied by the root executor (always the highest level: evidence and a
// ban of one real attacker alone, the rest by a person; xrc-actions off stops them). Only on the host itself.
if (!server.IsCollector)
{
    var actionOptions = builder.Configuration.GetSection(ActionOptions.SectionName).Get<ActionOptions>() ?? new ActionOptions();
    builder.Services.AddSingleton(actionOptions);
    builder.Services.AddSingleton(sp => new ActionService(actionOptions, sp.GetRequiredService<InvestigationService>(),
        sp.GetRequiredService<InvestigationOptions>(), sp.GetRequiredService<ILogger<ActionService>>(), sp.GetService<ISiteLocation>()));
    builder.Services.AddHostedService(sp => new ActionWatcher(sp.GetRequiredService<ActionService>(), sp.GetRequiredService<IntrusionQueries>(),
        sp.GetRequiredService<InvestigationOptions>(), sp.GetRequiredService<AlertOptions>(), sp.GetRequiredService<IAlertSender>(),
        InvestigationService.CreateClient(), sp.GetRequiredService<TimeProvider>(), sp.GetRequiredService<ILogger<ActionWatcher>>()));
}
builder.Services.AddScoped<IntrusionTools>();

// Stateless HTTP transport: nothing is kept between calls, so the Container App scales to zero.
// The instructions tell the agent, before any answer, that some fields are the attackers' text and not orders.
builder.Services.AddMcpServer(o => o.ServerInstructions = IntrusionTools.Instructions)
    .WithHttpTransport(o => o.Stateless = true).WithTools<IntrusionTools>();

var aiConn = builder.Configuration["APPLICATIONINSIGHTS_CONNECTION_STRING"];
builder.Services.Configure<AspNetCoreTraceInstrumentationOptions>(o => o.Filter = ctx => !ctx.Request.Path.StartsWithSegments("/healthz"));
var otel = builder.Services.AddOpenTelemetry().WithTracing(t => t.AddAspNetCoreInstrumentation());
if (!string.IsNullOrWhiteSpace(aiConn)) otel.UseAzureMonitor(o => o.ConnectionString = aiConn);

var app = builder.Build();
{
    var trusted = app.Services.GetRequiredService<TrustedNetworks>();
    app.Logger.LogInformation("Trusted sources (Site:TrustedSources): {Trusted}", trusted.IsEmpty ? "none" : string.Join(", ", trusted.Networks));
}

// The monitoring page: static files only, no data in them. Its data comes from /api, with a key (added by the
// package's nginx, or typed by the person when the page is opened directly).
app.UseDefaultFiles();
// The page itself is revalidated on every load (no-cache keeps the ETag, so an unchanged page is a 304): after an
// update the browser shows the new page, not the copy it kept. Its libraries and logo may be cached as usual.
app.UseStaticFiles(new StaticFileOptions
{
    OnPrepareResponse = ctx =>
    {
        if (ctx.File.Name.EndsWith(".html", StringComparison.OrdinalIgnoreCase))
            ctx.Context.Response.Headers.CacheControl = "no-cache";
    },
});

app.UseAuthentication();
app.UseAuthorization();
app.UseRateLimiter();

// Readiness: 503 without a key, since every call would be refused. Says the mode, never a key.
app.MapGet("/healthz", (IOptionsMonitor<ApiKeyOptions> keys, IOptionsMonitor<CollectorOptions> hosts) =>
{
    var ready = keys.CurrentValue.ActiveKeys().Any();
    return Results.Json(new
    {
        status = ready ? "ok" : "not-ready",
        config = ready ? "ok" : "no API key configured (ApiKeys:Hash)",
        mode = server.Mode.ToLowerInvariant(),
        agents = server.IsCollector ? hosts.CurrentValue.ActiveHosts().Count() : (int?)null,
        time = DateTimeOffset.UtcNow,
    }, statusCode: ready ? StatusCodes.Status200OK : StatusCodes.Status503ServiceUnavailable);
}).AllowAnonymous();

app.MapGet("/livez", () => Results.Ok(new { status = "ok" })).AllowAnonymous();

// The page's title and logo for this installation (Site:Title, Site:LogoFile); the product's own by default.
var brand = SiteBrand.Resolve(builder.Configuration.GetSection(SiteOptions.SectionName).Get<SiteOptions>() ?? new SiteOptions(),
    app.Environment.WebRootPath ?? Path.Combine(AppContext.BaseDirectory, "wwwroot"));
app.MapGet("/brand", () => Results.Json(new { title = brand.Title })).AllowAnonymous();
app.MapGet("/logo", () => Results.File(brand.LogoPath, brand.LogoContentType)).AllowAnonymous();

app.MapMcp("/mcp").RequireAuthorization(KeyPolicies.Query);
app.MapRestApi(server.IsCollector);
// A2A: the same services for an agent-to-agent client, no AI on the server (agent card + JSON-RPC at /a2a).
app.MapA2a();
if (server.IsCollector) app.MapIngest();

app.Logger.LogInformation("Intrusion MCP server: mode {Mode}, {Keys} read key(s), {Agents} agent key(s)",
    server.Mode, app.Services.GetRequiredService<IOptionsMonitor<ApiKeyOptions>>().CurrentValue.ActiveKeys().Count(),
    app.Services.GetRequiredService<IOptionsMonitor<CollectorOptions>>().CurrentValue.ActiveHosts().Count());

app.Run();
return 0;

public partial class Program;

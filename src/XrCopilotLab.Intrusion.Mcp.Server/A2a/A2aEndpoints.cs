using System.Reflection;
using System.Text.Json;
using System.Text.Json.Nodes;
using XrCopilotLab.Intrusion.Mcp.Core.Guard;
using XrCopilotLab.Intrusion.Mcp.Server.Actions;
using XrCopilotLab.Intrusion.Mcp.Server.Authentication;
using XrCopilotLab.Intrusion.Mcp.Server.Investigation;
using XrCopilotLab.Intrusion.Mcp.Server.Sources;

namespace XrCopilotLab.Intrusion.Mcp.Server.A2a;

/// <summary>
/// The A2A face: the agent card at <c>/.well-known/agent-card.json</c> and the JSON-RPC endpoint at <c>/a2a</c>, both with
/// the same <c>X-API-Key</c> as MCP and REST: not even who the agent is and what it can do is told without a key.
/// </summary>
public static class A2aEndpoints
{
    public const int MaxBodyBytes = 64 * 1024;

    public static void MapA2a(this WebApplication app)
    {
        var version = typeof(A2aHandler).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion?.Split('+')[0] ?? "0";

        app.MapGet("/.well-known/agent-card.json", (HttpContext http, ConnectionOptions connection) =>
            Results.Json(A2aHandler.Card(BaseUrl(http, connection), version))).RequireAuthorization(KeyPolicies.Query);

        app.MapPost("/a2a", async (HttpContext http, QueryScope scope, TimeProvider clock, CancellationToken ct) =>
        {
            if (http.Request.ContentLength is > MaxBodyBytes) return Results.StatusCode(StatusCodes.Status413PayloadTooLarge);
            JsonNode? request;
            try
            {
                using var reader = new StreamReader(http.Request.Body);
                var text = await reader.ReadToEndAsync(ct);
                if (text.Length > MaxBodyBytes) return Results.StatusCode(StatusCodes.Status413PayloadTooLarge);
                request = JsonNode.Parse(text);
            }
            catch (JsonException) { return Results.Json(A2aHandler.Error(null, A2aHandler.ParseError, "the body is not JSON")); }
            var handler = new A2aHandler(scope, clock, http.RequestServices.GetService<InvestigationService>(), http.RequestServices.GetService<ActionService>());
            return Results.Json(await handler.HandleAsync(request, http.User, ct));
        }).RequireAuthorization(KeyPolicies.Query);
    }

    /// <summary>
    /// Where the agent answers: the customer's public address when set, else the address the card was asked on. Behind
    /// the host's own nginx (a request from loopback) the scheme is the one nginx saw (<c>X-Forwarded-Proto</c>): the
    /// toolkit itself speaks plain HTTP on 127.0.0.1, the client used HTTPS. From anywhere else the header is ignored.
    /// </summary>
    public static string BaseUrl(HttpContext http, ConnectionOptions connection)
    {
        if (!string.IsNullOrWhiteSpace(connection.PublicUrl)) return connection.PublicUrl.Trim().TrimEnd('/');
        var scheme = http.Request.Scheme;
        var forwarded = http.Request.Headers["X-Forwarded-Proto"].ToString().Split(',')[0].Trim();
        if (http.Connection.RemoteIpAddress is { } remote && System.Net.IPAddress.IsLoopback(remote) && forwarded is "https" or "http")
            scheme = forwarded;
        return $"{scheme}://{http.Request.Host}{http.Request.PathBase}";
    }
}

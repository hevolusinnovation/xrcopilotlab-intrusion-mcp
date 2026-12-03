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
/// The A2A face: the agent card at <c>/.well-known/agent-card.json</c> (no key: it says only who the agent is and how to
/// call it) and the JSON-RPC endpoint at <c>/a2a</c> (the same <c>X-API-Key</c> as MCP and REST).
/// </summary>
public static class A2aEndpoints
{
    public const int MaxBodyBytes = 64 * 1024;

    public static void MapA2a(this WebApplication app)
    {
        var version = typeof(A2aHandler).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion?.Split('+')[0] ?? "0";

        app.MapGet("/.well-known/agent-card.json", (HttpContext http, ConnectionOptions connection) =>
            Results.Json(A2aHandler.Card(BaseUrl(http, connection), version))).AllowAnonymous();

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

    /// <summary>Where the agent answers: the customer's public address when set, else the address the card was asked on.</summary>
    public static string BaseUrl(HttpContext http, ConnectionOptions connection) =>
        !string.IsNullOrWhiteSpace(connection.PublicUrl) ? connection.PublicUrl.Trim().TrimEnd('/')
            : $"{http.Request.Scheme}://{http.Request.Host}{http.Request.PathBase}";
}

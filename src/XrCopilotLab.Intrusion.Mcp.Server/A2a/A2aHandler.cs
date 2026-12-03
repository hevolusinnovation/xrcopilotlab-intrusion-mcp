using System.Collections.Concurrent;
using System.Security.Claims;
using System.Text.Json;
using System.Text.Json.Nodes;
using XrCopilotLab.Intrusion.Mcp.Core.Actions;
using XrCopilotLab.Intrusion.Mcp.Core.Analysis;
using XrCopilotLab.Intrusion.Mcp.Server.Actions;
using XrCopilotLab.Intrusion.Mcp.Server.Authentication;
using XrCopilotLab.Intrusion.Mcp.Server.Investigation;
using XrCopilotLab.Intrusion.Mcp.Server.Sources;

namespace XrCopilotLab.Intrusion.Mcp.Server.A2a;

/// <summary>
/// The toolkit as an A2A agent (protocol 0.3, JSON-RPC over HTTP): the same deterministic services as MCP and REST,
/// <b>no AI on the server</b>. A client sends a message whose data part names a skill and its arguments
/// (<c>{"skill":"act","action":"block-address","target":"203.0.113.7"}</c>); the answer is a task. Read skills
/// (investigate, actors, abuse-report) complete at once with the result as an artifact. An <c>act</c> task is the action
/// itself (its id is the action's): <c>working</c> while the executor applies it, <c>input-required</c> while it waits
/// for a person (<c>sudo xrc-actions approve</c>), then <c>completed</c>, <c>failed</c>, <c>rejected</c> or
/// <c>canceled</c> (undone); <c>tasks/get</c> reads its state live. The message id is the action's request id, so a
/// message sent again returns the same task. Same key as MCP and REST (<c>X-API-Key</c>); acting needs the act role.
/// </summary>
public sealed class A2aHandler(QueryScope scope, TimeProvider clock, InvestigationService? investigations = null, ActionService? actions = null)
{
    public const string ProtocolVersion = "0.3.0";
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);
    private static readonly ConcurrentDictionary<string, (DateTimeOffset At, JsonObject Task)> ReadTasks = new();
    private static readonly TimeSpan ReadTaskLife = TimeSpan.FromHours(1);

    public static readonly IReadOnlyList<string> Skills = ["investigate", "actors", "act", "abuse-report", "abuse-report-sent"];

    // JSON-RPC and A2A error codes.
    public const int ParseError = -32700, InvalidRequest = -32600, MethodNotFound = -32601, InvalidParams = -32602, InternalError = -32603;
    public const int TaskNotFound = -32001, TaskNotCancelable = -32002;

    /// <summary>The agent card (<c>/.well-known/agent-card.json</c>): who the agent is, its skills, how to authenticate.</summary>
    public static JsonObject Card(string baseUrl, string version) => new()
    {
        ["protocolVersion"] = ProtocolVersion,
        ["name"] = "XRCopilotLab intrusion toolkit",
        ["description"] = "The security logs of one server, read and acted on without AI on the server: investigate an attacker's address, " +
            "group the attackers by who is behind them, and ask for bounded actions (keep evidence and ban one real attacker alone; network " +
            "bans and abuse reports wait for a person on the server). Send a data part {\"skill\": ..., ...}: no free text is interpreted.",
        ["url"] = baseUrl.TrimEnd('/') + "/a2a",
        ["preferredTransport"] = "JSONRPC",
        ["version"] = version,
        ["capabilities"] = new JsonObject { ["streaming"] = false, ["pushNotifications"] = false, ["stateTransitionHistory"] = true },
        ["securitySchemes"] = new JsonObject { ["apiKey"] = new JsonObject { ["type"] = "apiKey", ["in"] = "header", ["name"] = ApiKeyOptions.HeaderName } },
        ["security"] = new JsonArray(new JsonObject { ["apiKey"] = new JsonArray() }),
        ["defaultInputModes"] = new JsonArray("application/json"),
        ["defaultOutputModes"] = new JsonArray("application/json"),
        ["skills"] = new JsonArray(
            Skill("investigate", "Investigate an address",
                "The dossier of one address: owner, registry and abuse desk, actor, what it did, reputation, verdict, steps, evidence with SHA-256 and actions[] (what may be asked, who decides). Data: {skill, ip, hours?}. Passive only.",
                """{"skill":"investigate","ip":"203.0.113.7"}"""),
            Skill("actors", "Who is behind the attacks",
                "The attacking addresses grouped by network owner and shared traits, worst first. Data: {skill, hours?, top?, minLevel?}.",
                """{"skill":"actors","hours":24}"""),
            Skill("act", "Act on an attacker",
                "Ask for one action on an attacker's address: keep-evidence, block-address, unblock (the agent alone), block-network, report-abuse, report-abuseipdb (a person approves). The toolkit picks the network, recipient and text, and accepts only an address it counts as an attacker. Data: {skill, action, target, hours?, reason?}; the message id is the request id.",
                """{"skill":"act","action":"block-address","target":"203.0.113.7"}"""),
            Skill("abuse-report", "The abuse report to send",
                "The abuse report of an attacker's address as a package (to, subject, body, evidence attachment with SHA-256) and the state of its report-abuse action: send it only once approved. Data: {skill, ip}.",
                """{"skill":"abuse-report","ip":"203.0.113.7"}"""),
            Skill("abuse-report-sent", "Record a sent abuse report",
                "Record that an approved abuse report was sent. Data: {skill, ip, actionId, sentBy?, messageId?}.",
                """{"skill":"abuse-report-sent","ip":"203.0.113.7","actionId":"act-0123456789ab","sentBy":"soc@example.com"}""")),
    };

    private static JsonObject Skill(string id, string name, string description, string example) => new()
    {
        ["id"] = id, ["name"] = name, ["description"] = description,
        ["tags"] = new JsonArray("security", "intrusion"), ["examples"] = new JsonArray(example),
        ["inputModes"] = new JsonArray("application/json"), ["outputModes"] = new JsonArray("application/json"),
    };

    /// <summary>One JSON-RPC request in, one JSON-RPC response out (never throws for the caller's mistakes).</summary>
    public async Task<JsonObject> HandleAsync(JsonNode? request, ClaimsPrincipal user, CancellationToken ct)
    {
        if (request is not JsonObject rpc || rpc["jsonrpc"]?.GetValue<string>() != "2.0" || rpc["method"] is not JsonValue methodNode)
            return Error((request as JsonObject)?["id"], InvalidRequest, "not a JSON-RPC 2.0 request");
        var id = rpc["id"]?.DeepClone();
        var method = methodNode.TryGetValue<string>(out var m) ? m : "";
        var parameters = rpc["params"] as JsonObject;
        try
        {
            return method switch
            {
                "message/send" => Result(id, await SendAsync(parameters, user, ct)),
                "tasks/get" => Result(id, GetTask(parameters, user)),
                "tasks/cancel" => CancelTask(id, parameters),
                _ => Error(id, MethodNotFound, $"method '{Short(method)}' is not supported: message/send, tasks/get, tasks/cancel (no streaming)"),
            };
        }
        catch (A2aException ex) { return Error(id, ex.Code, ex.Message); }
        catch (ActionRefusedException ex) { return Error(id, InvalidParams, $"{ex.Code}: {ex.Message}"); }
    }

    private async Task<JsonObject> SendAsync(JsonObject? p, ClaimsPrincipal user, CancellationToken ct)
    {
        var message = p?["message"] as JsonObject ?? throw new A2aException(InvalidParams, "params.message is missing");
        var messageId = Str(message, "messageId") ?? Guid.NewGuid().ToString("N");
        var contextId = Str(message, "contextId") ?? Guid.NewGuid().ToString("N");
        var data = DataOf(message) ?? throw new A2aException(InvalidParams,
            "send a data part {\"kind\":\"data\",\"data\":{\"skill\":...}}: this agent has no AI and reads no free text. Skills: " + string.Join(", ", Skills));
        var skill = Str(data, "skill")?.ToLowerInvariant() ?? throw new A2aException(InvalidParams, "data.skill is missing: " + string.Join(", ", Skills));
        var now = clock.GetUtcNow();
        var host = Str(data, "host");

        switch (skill)
        {
            case "investigate":
            {
                var ip = Ip(data, "ip");
                var queries = await Open(user, host, now, ct);
                var inv = await Investigations.InvestigateAsync(queries, now, queries.Resolve(now, Int(data, "hours") ?? 168, null, null), ip, Bool(data, "outside") ?? true, ct);
                if (actions is not null) inv = actions.Enrich(inv, now);
                return Done(contextId, "investigation", inv, now, $"Verdict {inv.Verdict.Code}: {inv.Verdict.Summary}");
            }
            case "actors":
            {
                var queries = await Open(user, host, now, ct);
                var level = Str(data, "minLevel") is { } l ? ThreatLevels.Parse(l) ?? throw new A2aException(InvalidParams, "minLevel: noise, targeted or dangerous") : ThreatLevel.Targeted;
                var result = queries.Actors(now, queries.Resolve(now, Int(data, "hours"), null, null), Math.Clamp(Int(data, "top") ?? 20, 1, 100), level);
                return Done(contextId, "actors", result, now, $"{result.Actors} actor(s)");
            }
            case "abuse-report":
            {
                var ip = Ip(data, "ip");
                var queries = await Open(user, host, now, ct);
                var inv = await Investigations.InvestigateAsync(queries, now, queries.Resolve(now, 168, null, null), ip, true, ct);
                var package = Acts.Package(inv, now) ?? throw new A2aException(InvalidParams,
                    $"no abuse report for {ip}: verdict {inv.Verdict.Code}, no abuse desk in the registry or nothing to report");
                return Done(contextId, "abuse-report", package, now, package.Status == ActionStatuses.Approved
                    ? "Approved: send it as it is, then record it with the skill abuse-report-sent."
                    : "Not approved yet: ask for it with the skill act (action report-abuse) and wait for a person.");
            }
            case "abuse-report-sent":
            {
                var view = Acts.MarkSent(user, Ip(data, "ip"), new AbuseSentRequest(Str(data, "actionId"), Str(data, "sentBy"), Str(data, "messageId")), now);
                return ActionTask(view, contextId, now);
            }
            case "act":
            {
                var queries = await Open(user, host, now, ct);
                var request = new ActionRequest(Str(data, "action"), Str(data, "target"), Int(data, "hours"), RequestId(messageId), Str(data, "reason"));
                var (view, _) = await Acts.RequestAsync(user, queries, request, "a2a", now, ct);
                return ActionTask(view, contextId, now);
            }
            default:
                throw new A2aException(InvalidParams, $"skill '{Short(skill)}' is not one of {string.Join(", ", Skills)}");
        }
    }

    private JsonObject GetTask(JsonObject? p, ClaimsPrincipal user)
    {
        var id = Str(p, "id") ?? throw new A2aException(InvalidParams, "params.id is missing");
        var now = clock.GetUtcNow();
        if (ActionPolicy.IdPattern.IsMatch(id) && actions?.Find(id, now) is { } view) return ActionTask(view, null, now);
        if (ReadTasks.TryGetValue(id, out var kept) && now - kept.At < ReadTaskLife) return (JsonObject)kept.Task.DeepClone();
        throw new A2aException(TaskNotFound, $"no task {Short(id)} (read tasks are kept an hour)");
    }

    private static JsonObject CancelTask(JsonNode? id, JsonObject? p)
    {
        var taskId = Str(p, "id") ?? "";
        return Error(id, TaskNotCancelable, ActionPolicy.IdPattern.IsMatch(taskId)
            ? $"an action is not canceled from here: ask for unblock (skill act) to remove a ban, or a person runs sudo xrc-actions reject|undo {taskId}"
            : "a read task is already completed");
    }

    /// <summary>An action as an A2A task: the state follows what the executor and the person did.</summary>
    public static JsonObject ActionTask(ActionView v, string? contextId, DateTimeOffset now)
    {
        var (state, text) = v.Status switch
        {
            ActionStatuses.Queued => ("working", "Accepted: the server applies it within a minute."),
            ActionStatuses.AwaitingApproval => ("input-required", $"Waiting for a person on the server: sudo xrc-actions approve {v.Id}."),
            ActionStatuses.Approved when v.Action == ActionIds.ReportAbuse => ("input-required",
                "Approved: get the package (skill abuse-report), send it unchanged, then record it (skill abuse-report-sent)."),
            ActionStatuses.Approved => ("working", "Approved by a person: being applied."),
            ActionStatuses.Applied => ("completed", v.Detail ?? "Applied."),
            ActionStatuses.Sent => ("completed", "The abuse report was sent and recorded."),
            ActionStatuses.Expired when v.History.Any(e => e.Status == ActionStatuses.Applied) => ("completed", "The ban has ended."),
            ActionStatuses.Expired => ("failed", "Never applied: it expired."),
            ActionStatuses.Undone => ("canceled", v.Detail ?? "Undone."),
            ActionStatuses.Rejected => ("rejected", "A person said no."),
            _ => ("failed", v.Detail ?? v.Status),
        };
        var task = new JsonObject
        {
            ["kind"] = "task",
            ["id"] = v.Id,
            ["contextId"] = contextId ?? v.RequestId,
            ["status"] = Status(state, text, v.History.LastOrDefault()?.At ?? v.RequestedAt),
            ["artifacts"] = new JsonArray(Artifact("action", v)),
            ["metadata"] = new JsonObject { ["action"] = v.Action, ["decidedBy"] = v.DecidedBy, ["status"] = v.Status },
        };
        task["history"] = new JsonArray([.. v.History.Select(e => (JsonNode)new JsonObject
        {
            ["kind"] = "message", ["role"] = "agent", ["messageId"] = $"{v.Id}-{e.At.ToUnixTimeMilliseconds()}-{e.Status}",
            ["parts"] = new JsonArray(new JsonObject { ["kind"] = "data", ["data"] = JsonSerializer.SerializeToNode(e, Json) }),
        })]);
        return task;
    }

    private static JsonObject Done(string contextId, string name, object result, DateTimeOffset now, string text)
    {
        var id = "task-" + Guid.NewGuid().ToString("N");
        var task = new JsonObject
        {
            ["kind"] = "task", ["id"] = id, ["contextId"] = contextId,
            ["status"] = Status("completed", text, now),
            ["artifacts"] = new JsonArray(Artifact(name, result)),
        };
        ReadTasks[id] = (now, (JsonObject)task.DeepClone());
        if (ReadTasks.Count > 500)
            foreach (var old in ReadTasks.Where(t => now - t.Value.At > ReadTaskLife).Select(t => t.Key).ToList()) ReadTasks.TryRemove(old, out _);
        return task;
    }

    private static JsonObject Status(string state, string text, DateTimeOffset at) => new()
    {
        ["state"] = state,
        ["timestamp"] = at.UtcDateTime.ToString("O"),
        ["message"] = new JsonObject
        {
            ["kind"] = "message", ["role"] = "agent", ["messageId"] = Guid.NewGuid().ToString("N"),
            ["parts"] = new JsonArray(new JsonObject { ["kind"] = "text", ["text"] = text }),
        },
    };

    private static JsonObject Artifact(string name, object value) => new()
    {
        ["artifactId"] = name + "-" + Guid.NewGuid().ToString("N")[..8],
        ["name"] = name,
        ["parts"] = new JsonArray(new JsonObject { ["kind"] = "data", ["data"] = JsonSerializer.SerializeToNode(value, value.GetType(), Json) }),
    };

    private async Task<Core.Queries.IntrusionQueries> Open(ClaimsPrincipal user, string? host, DateTimeOffset now, CancellationToken ct) =>
        await scope.OpenAsync(user, host, now, ct)
        ?? throw new A2aException(InvalidParams, $"host '{host}' is not one of this key's hosts: {string.Join(", ", scope.HostNames(user))}");

    private InvestigationService Investigations => investigations ?? throw new A2aException(InternalError, "investigations are not available on this server");

    private ActionService Acts => actions ?? throw new A2aException(InvalidParams,
        "actions are only on the server installed on the host (not on a collector)");

    /// <summary>The first data part of the message; a text part that is a JSON object is read the same way.</summary>
    internal static JsonObject? DataOf(JsonObject message)
    {
        if (message["parts"] is not JsonArray parts) return null;
        foreach (var part in parts.OfType<JsonObject>())
        {
            var kind = Str(part, "kind") ?? Str(part, "type");
            if (kind == "data" && part["data"] is JsonObject data) return data;
            if (kind == "text" && Str(part, "text") is { } text && text.TrimStart().StartsWith('{'))
            {
                try { if (JsonNode.Parse(text) is JsonObject parsed) return parsed; }
                catch (JsonException) { }
            }
        }
        return null;
    }

    // The message id becomes the action's request id: the same message sent again is the same action.
    private static string RequestId(string messageId)
    {
        var clean = new string(messageId.Where(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '_' or '-' or ':').ToArray());
        return clean.Length is > 0 and <= 64 ? clean : Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(messageId)))[..32];
    }

    private static string Ip(JsonObject data, string name)
    {
        var ip = Str(data, name)?.Trim();
        if (ip is null || !System.Net.IPAddress.TryParse(ip, out _)) throw new A2aException(InvalidParams, $"data.{name} must be an IPv4 or IPv6 address");
        return ip;
    }

    private static string? Str(JsonObject? o, string name) =>
        o?[name] is JsonValue v && v.TryGetValue<string>(out var s) && !string.IsNullOrWhiteSpace(s) ? s.Trim() : null;

    private static int? Int(JsonObject o, string name) => o[name] switch
    {
        JsonValue v when v.TryGetValue<int>(out var i) => i,
        JsonValue v when v.TryGetValue<string>(out var s) && int.TryParse(s, out var i) => i,
        null => null,
        _ => throw new A2aException(InvalidParams, $"data.{name} must be a number"),
    };

    private static bool? Bool(JsonObject o, string name) => o[name] is JsonValue v && v.TryGetValue<bool>(out var b) ? b : null;

    private static JsonObject Result(JsonNode? id, JsonObject result) => new() { ["jsonrpc"] = "2.0", ["id"] = id?.DeepClone(), ["result"] = result };

    public static JsonObject Error(JsonNode? id, int code, string message) =>
        new() { ["jsonrpc"] = "2.0", ["id"] = id?.DeepClone(), ["error"] = new JsonObject { ["code"] = code, ["message"] = message } };

    private static string Short(string text) => text.Length > 40 ? text[..40] : text;
}

public sealed class A2aException(int code, string message) : Exception(message)
{
    public int Code { get; } = code;
}

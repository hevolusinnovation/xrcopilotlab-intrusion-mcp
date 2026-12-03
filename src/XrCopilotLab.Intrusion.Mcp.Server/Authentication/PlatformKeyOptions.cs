using XrCopilotLab.Intrusion.Mcp.Server.Collector;

namespace XrCopilotLab.Intrusion.Mcp.Server.Authentication;

/// <summary>
/// The keys that let XRCopilotLab read. One configuration value is enough — <c>ApiKeys:Hash</c>, the SHA-256 hex
/// lowercase of the key, for the tenant <c>ApiKeys:Tenant</c> (<c>default</c>). The clear key is kept by whoever
/// registers the server in XRCopilotLab (Key Vault for our deployments) and is never written here nor logged. Further
/// keys (<c>ApiKeys:Keys:n:Hash</c>, with optional <c>Id</c>, <c>Tenant</c>, <c>Active</c>) serve a rotation or another
/// tenant of the collector. A key reads only its own tenant's hosts.
/// </summary>
public sealed class ApiKeyOptions
{
    public const string SectionName = "ApiKeys";
    public const string HeaderName = "X-API-Key";

    public const string DefaultId = "platform";

    /// <summary>SHA-256 hex lowercase of the platform key (<c>ApiKeys:Hash</c>). The one value DevOps sets.</summary>
    public string? Hash { get; set; }

    /// <summary>The tenant of <see cref="Hash"/>.</summary>
    public string Tenant { get; set; } = TenantNames.Default;

    /// <summary>
    /// Roles of the main key besides query (<c>ApiKeys:Roles:0</c>). install.sh writes <c>act</c> here when
    /// AGENT_ACTIONS is not off, so the key XRCopilotLab already uses may ask for the agents' actions: no second key.
    /// </summary>
    public List<string> Roles { get; set; } = [];

    /// <summary>Further keys, for a rotation or another tenant: <c>ApiKeys:Keys:n:Hash</c> (and optionally <c>Id</c>, <c>Tenant</c>, <c>Active</c>).</summary>
    public List<ApiKeyEntry> Keys { get; set; } = [];

    /// <summary>Refuses a role that is not a read-key role, so a typo never silently grants or drops a permission.</summary>
    public void Validate()
    {
        foreach (var role in Roles)
        {
            if (!KeyRoles.ReadKeyRoles.Contains(role.Trim().ToLowerInvariant()))
                throw new InvalidOperationException($"ApiKeys: unknown role '{role}' for the main key (allowed: {string.Join(", ", KeyRoles.ReadKeyRoles)})");
        }
        foreach (var key in Keys)
        {
            foreach (var role in key.Roles)
            {
                if (!KeyRoles.ReadKeyRoles.Contains(role.Trim().ToLowerInvariant()))
                    throw new InvalidOperationException($"ApiKeys: unknown role '{role}' for key '{key.Id}' (allowed: {string.Join(", ", KeyRoles.ReadKeyRoles)})");
            }
        }
    }

    /// <summary>Every active key: the single hash first, then the list.</summary>
    public IEnumerable<ApiKeyEntry> ActiveKeys()
    {
        if (!string.IsNullOrWhiteSpace(Hash))
        {
            yield return new ApiKeyEntry { Id = DefaultId, Hash = Hash.Trim(), Tenant = Tenant, Active = true, Roles = Roles };
        }
        foreach (var key in Keys)
        {
            if (key.Active && !string.IsNullOrWhiteSpace(key.Hash))
            {
                yield return key;
            }
        }
    }
}

public sealed class ApiKeyEntry
{
    public string Id { get; set; } = ApiKeyOptions.DefaultId;
    public string Hash { get; set; } = "";
    public string Tenant { get; set; } = TenantNames.Default;
    public bool Active { get; set; } = true;

    /// <summary>Roles of the key (<c>ApiKeys:Keys:n:Roles:0</c>). Empty means query only, as before roles existed.</summary>
    public List<string> Roles { get; set; } = [];

    /// <summary>
    /// The roles the key really has: <c>query</c> always, plus the others listed that are read-key roles (no
    /// duplicates). Unknown roles grant nothing even when a configuration reload skipped <see cref="ApiKeyOptions.Validate"/>.
    /// </summary>
    public IReadOnlyList<string> EffectiveRoles() =>
        [KeyRoles.Query, .. Roles.Select(r => r.Trim().ToLowerInvariant())
            .Where(r => r != KeyRoles.Query && KeyRoles.ReadKeyRoles.Contains(r)).Distinct()];
}

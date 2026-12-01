using XrCopilotLab.Intrusion.Mcp.Core.Guard;

namespace XrCopilotLab.Intrusion.Mcp.Server;

/// <summary>
/// The monitoring page's title and logo for this installation (<c>Site:Title</c>, <c>Site:LogoFile</c>, written by
/// <c>install.sh</c> from <c>SITE_TITLE</c> and <c>SITE_LOGO</c>). Without them, or with a logo that is missing or not an
/// image, the product's own: the page always shows something.
/// </summary>
public sealed record SiteBrand(string Title, string LogoPath, string LogoContentType)
{
    public const string DefaultTitle = "Hevolus Intrusion MCP";
    public const string DefaultLogo = "hevolus-logo.svg";
    public const int MaxTitle = 60;

    private static readonly Dictionary<string, string> Images = new(StringComparer.OrdinalIgnoreCase)
    {
        [".svg"] = "image/svg+xml", [".png"] = "image/png", [".webp"] = "image/webp", [".jpg"] = "image/jpeg", [".jpeg"] = "image/jpeg",
    };

    public static SiteBrand Resolve(SiteOptions site, string webRoot)
    {
        var title = string.IsNullOrWhiteSpace(site.Title) ? DefaultTitle : site.Title.Trim();
        if (title.Length > MaxTitle) title = title[..MaxTitle];

        if (site.LogoFile is { } file && File.Exists(file) && Images.TryGetValue(Path.GetExtension(file), out var type))
            return new SiteBrand(title, file, type);
        return new SiteBrand(title, Path.Combine(webRoot, DefaultLogo), Images[".svg"]);
    }
}

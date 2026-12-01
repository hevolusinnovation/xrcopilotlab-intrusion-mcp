using XrCopilotLab.Intrusion.Mcp.Core.Guard;
using XrCopilotLab.Intrusion.Mcp.Server;
using Xunit;

namespace XrCopilotLab.Intrusion.Mcp.Core.Tests;

public sealed class SiteBrandTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "brand-" + Guid.NewGuid().ToString("N"));

    public SiteBrandTests() => Directory.CreateDirectory(_dir);

    public void Dispose() { try { Directory.Delete(_dir, true); } catch { /* best effort */ } }

    private string WebRoot()
    {
        var root = Path.Combine(_dir, "wwwroot");
        Directory.CreateDirectory(root);
        File.WriteAllText(Path.Combine(root, SiteBrand.DefaultLogo), "<svg/>");
        return root;
    }

    [Fact]
    public void Without_settings_it_is_hevolus()
    {
        var brand = SiteBrand.Resolve(new SiteOptions(), WebRoot());

        Assert.Equal(SiteBrand.DefaultTitle, brand.Title);
        Assert.EndsWith(SiteBrand.DefaultLogo, brand.LogoPath);
        Assert.Equal("image/svg+xml", brand.LogoContentType);
    }

    [Fact]
    public void A_configured_title_and_png_logo_are_used()
    {
        var logo = Path.Combine(_dir, "logo.png");
        File.WriteAllBytes(logo, [0x89, 0x50, 0x4E, 0x47]);

        var brand = SiteBrand.Resolve(new SiteOptions { Title = "  Example Guard ", LogoFile = logo }, WebRoot());

        Assert.Equal("Example Guard", brand.Title);
        Assert.Equal(logo, brand.LogoPath);
        Assert.Equal("image/png", brand.LogoContentType);
    }

    [Theory]
    [InlineData("logo.exe")]   // not an image
    [InlineData("missing.png")] // not there
    public void A_bad_logo_falls_back_to_the_default(string name)
    {
        var path = Path.Combine(_dir, name);
        if (name.EndsWith(".exe", StringComparison.Ordinal)) File.WriteAllText(path, "x");

        var brand = SiteBrand.Resolve(new SiteOptions { LogoFile = path }, WebRoot());

        Assert.EndsWith(SiteBrand.DefaultLogo, brand.LogoPath);
    }

    [Fact]
    public void A_title_too_long_is_cut()
    {
        var brand = SiteBrand.Resolve(new SiteOptions { Title = new string('x', 200) }, WebRoot());

        Assert.Equal(SiteBrand.MaxTitle, brand.Title.Length);
    }
}

using XrCopilotLab.Intrusion.Mcp.Core.Crowdsec;

namespace XrCopilotLab.Intrusion.Mcp.Server.Crowdsec;

/// <summary>
/// <c>… crowdsec whitelist [--site-env &lt;file&gt;] [--vpn-env &lt;file&gt;]</c>: prints CrowdSec's whitelist parser
/// (<see cref="CrowdsecWhitelist"/>) built from the trusted sources of site.env, the VPN's networks of vpn.env (when the
/// file exists) and loopback. install.sh writes it to <see cref="CrowdsecWhitelist.FilePath"/>. An entry that does not
/// parse is left out and named on the error stream. Exit 0 ok, 2 usage. Reads only; no network.
/// </summary>
public static class CrowdsecCommand
{
    private const string Usage = "uso: crowdsec whitelist [--site-env <file>] [--vpn-env <file>]";

    public static int Run(string[] args, TextWriter output, TextWriter error)
    {
        if (args is not ["whitelist", .. var rest]) { error.WriteLine(Usage); return 2; }
        string site = CrowdsecWhitelist.SiteEnv, vpn = CrowdsecWhitelist.VpnEnv;
        for (var i = 0; i < rest.Length; i++)
        {
            switch (rest[i])
            {
                case "--site-env" when i + 1 < rest.Length: site = rest[++i]; break;
                case "--vpn-env" when i + 1 < rest.Length: vpn = rest[++i]; break;
                default: error.WriteLine(Usage); return 2;
            }
        }

        var trusted = CrowdsecWhitelist.TrustedFromSiteEnv(Lines(site));
        var networks = File.Exists(vpn) ? CrowdsecWhitelist.VpnFromEnv(Lines(vpn)) : [];
        output.Write(CrowdsecWhitelist.Render(trusted, networks, out var skipped));
        foreach (var s in skipped) error.WriteLine($"crowdsec whitelist: '{s}' is not an address or network: left out");
        return 0;
    }

    private static IEnumerable<string> Lines(string path)
    {
        try { return File.Exists(path) ? File.ReadAllLines(path) : []; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return []; }
    }
}

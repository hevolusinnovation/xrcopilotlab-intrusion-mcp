using XrCopilotLab.Intrusion.Mcp.Core.Crowdsec;

namespace XrCopilotLab.Intrusion.Mcp.Server.Crowdsec;

/// <summary>
/// <c>… crowdsec whitelist [--site-env &lt;file&gt;] [--vpn-env &lt;file&gt;] [--peers-dir &lt;dir&gt;]
/// [--endpoints &lt;file&gt;] [--list]</c>: prints CrowdSec's whitelist parser (<see cref="CrowdsecWhitelist"/>) built
/// from the trusted sources of site.env, the VPN's networks of vpn.env (when the file exists), the internal networks
/// behind the VPN's routers (the peer files' <c>LAN=</c>), the addresses the VPN's peers connect from (the output of
/// <c>wg show wgxrc endpoints</c>, saved in a file) and loopback. With <c>--list</c>, one entry per line instead: for
/// CrowdSec's allowlist and for removing old decisions against them. xrc-crowdsec writes and applies both. An entry that
/// does not parse is left out and named on the error stream. <c>check-block &lt;target&gt;</c>: checks an address or
/// network a person wants blocked against the same entries (<see cref="BlockTarget"/>): prints it normalised, or exits 3
/// with the reason. Exit 0 ok, 2 usage. Reads only; no network.
/// </summary>
public static class CrowdsecCommand
{
    private const string Usage = "uso: crowdsec whitelist [--site-env <file>] [--vpn-env <file>] [--peers-dir <dir>] [--endpoints <file>] [--list]\n" +
        "     crowdsec check-block <address|network> [--site-env <file>] [--vpn-env <file>] [--peers-dir <dir>] [--endpoints <file>]";
    public const string PeersDir = "/etc/xrcopilotlab-vpn/peers";

    public static int Run(string[] args, TextWriter output, TextWriter error)
    {
        string? blockTarget = null;
        string[] rest;
        if (args is ["whitelist", .. var w]) rest = w;
        else if (args is ["check-block", var t, .. var c]) { blockTarget = t; rest = c; }
        else { error.WriteLine(Usage); return 2; }
        string site = CrowdsecWhitelist.SiteEnv, vpn = CrowdsecWhitelist.VpnEnv, peers = PeersDir;
        string? endpoints = null;
        var list = false;
        for (var i = 0; i < rest.Length; i++)
        {
            switch (rest[i])
            {
                case "--site-env" when i + 1 < rest.Length: site = rest[++i]; break;
                case "--vpn-env" when i + 1 < rest.Length: vpn = rest[++i]; break;
                case "--peers-dir" when i + 1 < rest.Length: peers = rest[++i]; break;
                case "--endpoints" when i + 1 < rest.Length: endpoints = rest[++i]; break;
                case "--list" when blockTarget is null: list = true; break;
                default: error.WriteLine(Usage); return 2;
            }
        }

        var trusted = CrowdsecWhitelist.TrustedFromSiteEnv(Lines(site));
        var networks = new List<string>();
        if (File.Exists(vpn))
        {
            networks.AddRange(CrowdsecWhitelist.VpnFromEnv(Lines(vpn)));
            networks.AddRange(PeerFiles(peers).SelectMany(f => CrowdsecWhitelist.PeersLan(Lines(f))));
        }
        if (endpoints is not null) networks.AddRange(CrowdsecWhitelist.Endpoints(Lines(endpoints)));

        IReadOnlyList<string> skipped;
        if (blockTarget is not null)
        {
            // What xrc-crowdsec block may hand to cscli: printed normalised, or refused (exit 3) with the reason.
            var entries = CrowdsecWhitelist.Entries(trusted, networks, out _);
            if (BlockTarget.Check(blockTarget, entries, out var normalized) is { } refused) { error.WriteLine(refused); return 3; }
            output.WriteLine(normalized);
            return 0;
        }
        if (list) foreach (var e in CrowdsecWhitelist.Entries(trusted, networks, out skipped)) output.WriteLine(e);
        else output.Write(CrowdsecWhitelist.Render(trusted, networks, out skipped));
        foreach (var s in skipped) error.WriteLine($"crowdsec whitelist: '{s}' is not an address or network: left out");
        return 0;
    }

    private static IEnumerable<string> PeerFiles(string dir)
    {
        try { return Directory.Exists(dir) ? Directory.GetFiles(dir).Order(StringComparer.Ordinal) : []; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return []; }
    }

    private static IEnumerable<string> Lines(string path)
    {
        try { return File.Exists(path) ? File.ReadAllLines(path) : []; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return []; }
    }
}

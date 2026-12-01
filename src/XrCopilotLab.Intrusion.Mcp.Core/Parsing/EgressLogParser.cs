using System.Globalization;
using System.Net;
using System.Text.RegularExpressions;
using XrCopilotLab.Intrusion.Mcp.Core.Models;

namespace XrCopilotLab.Intrusion.Mcp.Core.Parsing;

/// <summary>
/// Lines of the egress filter log (<c>/var/log/xrcopilotlab-egress.log</c>, written by rsyslog): what the VPN's
/// resolver and firewall stopped on its way out.
/// <code>
/// Dec  1 15:40:02 host unbound: [1234:0] info: rpz: applied [xrc-threats] *.evil.example. rpz-local-data 192.168.10.20@53122 www.evil.example. A IN
/// Dec  1 15:41:10 host kernel: [12345.678901] XRC-EGRESS block IN=wgxrc OUT=enx3 … SRC=192.168.10.21 DST=203.0.113.9 … PROTO=TCP SPT=50000 DPT=443 …
/// </code>
/// <c>local-data</c> (Unbound) and <c>block</c> (kernel) are a block; <c>disabled</c> and <c>observe</c> are observation
/// mode, where the traffic went through. The event's <see cref="LogEvent.SourceIp"/> is our own device, not an attacker.
/// </summary>
public static partial class EgressLogParser
{
    [GeneratedRegex(@"rpz: applied \[xrc-threats\]\s+\S+\s+(?:rpz-)?(?<action>local-data|disabled)\s+(?<client>[0-9A-Fa-f:.]+)@\d+\s+(?<q>\S+)\s+(?<type>[A-Z0-9]+)\s+IN\b", RegexOptions.CultureInvariant)]
    private static partial Regex DnsRegex();

    [GeneratedRegex(@"XRC-EGRESS (?<mode>block|observe)\b.*?\bSRC=(?<src>[0-9A-Fa-f:.]+)\s.*?\bDST=(?<dst>[0-9A-Fa-f:.]+)\s.*?\bPROTO=(?<proto>\w+)(?:.*?\bDPT=(?<dpt>\d+))?", RegexOptions.CultureInvariant)]
    private static partial Regex IpRegex();

    // A DNS name the resolver applied: labels of letters, digits and hyphens, nothing else, so that it is safe to show.
    [GeneratedRegex(@"^(?!.*\.\.)[A-Za-z0-9_](?:[A-Za-z0-9_.-]{0,251}[A-Za-z0-9_])?\z", RegexOptions.CultureInvariant)]
    private static partial Regex NameRegex();

    public static bool TryParse(string line, TimeZoneInfo zone, DateTimeOffset now, out LogEvent? parsed)
    {
        parsed = null;
        if (!SyslogLine.TryParse(line, zone, now, out var time, out var program, out var msg)) return false;

        if (program == "unbound")
        {
            var m = DnsRegex().Match(msg);
            if (!m.Success || !IPAddress.TryParse(m.Groups["client"].Value, out var client)) return false;
            var name = m.Groups["q"].Value.TrimEnd('.');
            if (!NameRegex().IsMatch(name)) return false;
            parsed = new LogEvent(time, LogEventKind.EgressBlock, LogOrigin.Egress, client.ToString(), Path: name.ToLowerInvariant(),
                Rule: "dns", Detail: m.Groups["action"].Value == "local-data" ? "block" : "observe", Protocol: m.Groups["type"].Value, Outbound: true);
            return true;
        }

        if (program == "kernel")
        {
            var m = IpRegex().Match(msg);
            if (!m.Success || !IPAddress.TryParse(m.Groups["src"].Value, out var src) || !IPAddress.TryParse(m.Groups["dst"].Value, out var dst)) return false;
            int? port = m.Groups["dpt"].Success && int.TryParse(m.Groups["dpt"].Value, NumberStyles.None, CultureInfo.InvariantCulture, out var p) ? p : null;
            parsed = new LogEvent(time, LogEventKind.EgressBlock, LogOrigin.Egress, src.ToString(), Path: dst.ToString(), TargetPort: port,
                Protocol: m.Groups["proto"].Value, Rule: "ip", Detail: m.Groups["mode"].Value, Outbound: true);
            return true;
        }
        return false;
    }
}

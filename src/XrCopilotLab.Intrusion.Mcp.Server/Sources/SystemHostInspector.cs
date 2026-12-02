using System.Diagnostics;
using System.Globalization;
using System.Net;
using XrCopilotLab.Intrusion.Mcp.Core.Audit;
using XrCopilotLab.Intrusion.Mcp.Core.Guard;
using XrCopilotLab.Intrusion.Mcp.Core.Sources;

namespace XrCopilotLab.Intrusion.Mcp.Server.Sources;

/// <summary>
/// Reads the host's protection without privileges and without changing anything: package versions from dpkg, service
/// states from systemd (over D-Bus, as any user may), the configuration files that are world-readable, the listening
/// sockets from <c>/proc/net</c>, and whether the toolkit can open each log. What needs root (accounts, SSH keys, jobs,
/// processes) it does not read: it takes the file the audit wrote, and the toolkit's own manifest of the files its
/// installer wrote. Kept for 30 seconds: the page asks often.
/// </summary>
public sealed class SystemHostInspector(LogFileOptions logs, ConnectionOptions connection, ILogger<SystemHostInspector> logger,
    IToolkitRecords? records = null) : IHostInspector
{
    private static readonly TimeSpan CacheFor = TimeSpan.FromSeconds(30);
    private readonly Lock _lock = new();
    private HostFacts? _cached;

    private const string ModSecurityNginx = "/etc/nginx/conf.d/xrcopilotlab-modsecurity.conf";
    private const string ModSecurityMain = "/etc/modsecurity/xrcopilotlab/main.conf";
    private const string VpnUnit = "wg-quick@wgxrc";
    private const string VpnSettings = "/etc/xrcopilotlab-vpn";
    private const string EgressDir = "/etc/xrcopilotlab-egress";
    private const string EgressState = "/var/lib/xrcopilotlab-egress";
    private const string EgressLog = "/var/log/xrcopilotlab-egress.log";
    private const string BouncerUnit = "crowdsec-firewall-bouncer";
    private const string BouncerMode = "/etc/xrcopilotlab-crowdsec/bouncer-mode";
    private const string BouncerState = "/var/lib/xrcopilotlab-crowdsec/state.json";

    public HostFacts Inspect(DateTimeOffset now)
    {
        lock (_lock)
        {
            if (_cached is not null && now - _cached.Time < CacheFor && now >= _cached.Time) return _cached;
            _cached = Read(now);
            return _cached;
        }
    }

    private HostFacts Read(DateTimeOffset now)
    {
        var packages = Packages("openssh-server", "nginx", "ufw", "fail2ban", "crowdsec", "crowdsec-firewall-bouncer-nftables",
            "crowdsec-firewall-bouncer-iptables", "suricata", "falco", "libnginx-mod-http-modsecurity", "modsecurity-crs", "wireguard-tools");
        string? V(string p) => packages.GetValueOrDefault(p);
        var active = ActiveUnits("ssh", "sshd", "nginx", "fail2ban", "crowdsec", "suricata", "falco-modern-bpf", "falco-kmod", "falco-bpf", "falco", "unbound", VpnUnit, BouncerUnit);
        bool? Running(bool installed, params string[] units) => installed ? units.Any(active.Contains) : null;

        var nginxOn = V("nginx") is not null;
        var bouncer = V("crowdsec-firewall-bouncer-nftables") ?? V("crowdsec-firewall-bouncer-iptables");
        var bouncerOn = bouncer is not null && active.Contains(BouncerUnit);
        var ufwEnabled = Lines("/etc/ufw/ufw.conf").Any(l => l.Trim().Equals("ENABLED=yes", StringComparison.OrdinalIgnoreCase));

        var guardians = new List<GuardianFacts>
        {
            Guardian("sshd", V("openssh-server"), Running(V("openssh-server") is not null, "ssh", "sshd"), null, false, logs.AuthFiles),
            Guardian("nginx", V("nginx"), Running(nginxOn, "nginx"), null, false, logs.WebAccessFiles),
            Ufw(V("ufw"), ufwEnabled, now),
            Guardian("fail2ban", V("fail2ban"), Running(V("fail2ban") is not null, "fail2ban"), "blocking",
                File.Exists("/etc/fail2ban/jail.d/xrcopilotlab.conf"), logs.Fail2banFiles),
            Guardian("crowdsec", V("crowdsec"), Running(V("crowdsec") is not null, "crowdsec"), bouncerOn ? "blocking" : "detection", File.Exists(BouncerMode),
                logs.CrowdsecFiles, note: bouncer is null ? "no bouncer: its decisions are not enforced"
                    : bouncerOn ? $"firewall bouncer {bouncer} on" : $"firewall bouncer {bouncer} installed, off: its decisions are not enforced"),
            Bouncer(bouncer, active.Contains(BouncerUnit)),
            Guardian("suricata", V("suricata"), Running(V("suricata") is not null, "suricata"), "detection", File.Exists("/etc/suricata/.xrcopilotlab-managed"),
                logs.SuricataFiles, rules: Modified("/var/lib/suricata/rules/suricata.rules")),
            Guardian("falco", V("falco"), Running(V("falco") is not null, "falco-modern-bpf", "falco-kmod", "falco-bpf", "falco"), "detection",
                File.Exists("/etc/falco/.xrcopilotlab-managed"), logs.FalcoFiles),
            ModSecurity(V("libnginx-mod-http-modsecurity"), V("modsecurity-crs"), active.Contains("nginx")),
            Egress("egress-dns", EgressDir + "/dns-mode", EgressState + "/threats.rpz", active.Contains("unbound")),
            // The IP half is a firewall chain, not a daemon: no cheap unprivileged way to tell it is loaded.
            Egress("egress-ip", EgressDir + "/ip-mode", EgressState + "/bad4.ipset", null),
        };
        var vpn = Vpn();
        // The VPN counts once xrc-vpn is set up: wireguard-tools alone may be the customer's own tunnel.
        var managed = Directory.Exists(VpnSettings);
        var wireguard = Guardian("wireguard", managed ? V("wireguard-tools") : null, Running(managed && V("wireguard-tools") is not null, VpnUnit), null, managed,
            [logs.VpnStateFile], note: vpn is null ? null : VpnNote(vpn, now));
        guardians.Add(wireguard);
        return new HostFacts(now, guardians, Listening(), Ssh(), TunnelUrl(), vpn, Lab(), Audit(), File.Exists("/.dockerenv") || File.Exists("/run/.containerenv"),
            records?.Managed());
    }

    private GuardianFacts Guardian(string name, string? version, bool? running, string? mode, bool managed, List<string> patterns,
        DateTimeOffset? rules = null, string? note = null)
    {
        var log = patterns.Select(p => p.TrimEnd('*')).FirstOrDefault();
        var (exists, readable, updated) = Probe(log);
        return new GuardianFacts(name, version is not null, version, running, version is null ? null : mode, managed, log, exists, readable, updated, rules,
            version is null ? null : note);
    }

    // UFW is not a daemon. Without it, a firewall that writes UFW-style lines (the lab's iptables rules) still counts.
    private GuardianFacts Ufw(string? version, bool enabled, DateTimeOffset now)
    {
        var g = Guardian("ufw", version, null, enabled ? "blocking" : "off", false, logs.FirewallFiles);
        if (version is null && g.LogUpdated is { } at && now - at < TimeSpan.FromDays(7))
            return g with { Installed = true, Mode = "blocking", Note = "UFW is not installed: another firewall writes UFW-style lines" };
        return g;
    }

    private GuardianFacts ModSecurity(string? module, string? crs, bool nginxRunning)
    {
        var log = logs.ModSecurityFiles.Select(p => p.TrimEnd('*')).FirstOrDefault();
        var (exists, readable, updated) = Probe(log);
        if (module is null) return new GuardianFacts("modsecurity", false, null, null, null, false, log, exists, readable, updated);
        var managed = File.Exists(ModSecurityNginx);
        var engine = Lines(ModSecurityMain).Select(l => l.Trim()).FirstOrDefault(l => l.StartsWith("SecRuleEngine", StringComparison.Ordinal))?.Split(' ', 2)[^1];
        var on = managed || NginxMentions("modsecurity on");
        var mode = !on ? null : engine switch { "On" => "blocking", "DetectionOnly" => "detection", "Off" => "off", _ => "detection" };
        return new GuardianFacts("modsecurity", true, module, on && nginxRunning, mode, managed, log, exists, readable, updated,
            Note: !on ? "module installed but not switched on in nginx" : crs is null ? null : $"OWASP CRS {crs}");
    }

    // One half of the egress filter: installed when its mode file exists, watching for "observe", blocking for "block".
    private GuardianFacts Egress(string name, string modeFile, string listFile, bool? running)
    {
        var (exists, readable, updated) = Probe(EgressLog);
        if (!File.Exists(modeFile)) return new GuardianFacts(name, false, null, null, null, false, EgressLog, exists, readable, updated);
        var mode = Lines(modeFile).Select(l => l.Trim()).FirstOrDefault(l => l.Length > 0) == "block" ? "blocking" : "detection";
        return new GuardianFacts(name, true, null, running, mode, true, EgressLog, exists, readable, updated, Modified(listFile));
    }

    // CrowdSec's firewall bouncer: installed off by the toolkit, switched on only by an approved fix (the mode file says
    // which). Off on purpose is not "stopped": Running is null then, so no "guardian stopped" finding. Its log is not read.
    private static GuardianFacts Bouncer(string? version, bool active)
    {
        if (version is null) return new GuardianFacts("crowdsec-bouncer", false, null, null, null, false, null, false, false, null);
        var managed = File.Exists(BouncerMode);
        if (!managed)
            // The customer's own bouncer: reported as it is, never judged against a mode file it does not have.
            return new GuardianFacts("crowdsec-bouncer", true, version, null, active ? "blocking" : "off", false, null, false, false, null, null,
                "installed without the toolkit: the customer's own, left as it is");
        var wanted = Lines(BouncerMode).Select(l => l.Trim()).FirstOrDefault(l => l.Length > 0) == "on";
        var blocked = BouncerBlocked();
        var note = active
            ? (wanted ? "switched on by an approved fix" : "running, though the toolkit's mode file says off") + (blocked is { } n ? $"; {n} address(es) blocked at the last check" : "")
            : wanted ? "the approved fix says on, but the bouncer is not running" : "installed off: the catalogue fix crowdsec-enable-bouncer switches it on";
        return new GuardianFacts("crowdsec-bouncer", true, version, wanted || active ? active : null, active ? "blocking" : "off", true, null, false, false, null,
            Modified(BouncerState), note, Wanted: wanted ? "on" : "off");
    }

    // How many addresses the bouncer held when the apply unit last looked (state.json, written by root, 0644).
    private static long? BouncerBlocked()
    {
        try
        {
            if (!File.Exists(BouncerState)) return null;
            using var doc = System.Text.Json.JsonDocument.Parse(File.ReadAllText(BouncerState));
            return doc.RootElement.TryGetProperty("blocked", out var b) && b.TryGetInt64(out var n) ? n : null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Text.Json.JsonException) { return null; }
    }

    private static bool NginxMentions(string text)
    {
        try
        {
            return new[] { "/etc/nginx/nginx.conf" }
                .Concat(Directory.Exists("/etc/nginx/conf.d") ? Directory.GetFiles("/etc/nginx/conf.d") : [])
                .Concat(Directory.Exists("/etc/nginx/sites-enabled") ? Directory.GetFiles("/etc/nginx/sites-enabled") : [])
                .Any(f => Lines(f).Any(l => !l.TrimStart().StartsWith('#') && l.Contains(text, StringComparison.Ordinal)));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return false; }
    }

    private LabFacts? Lab()
    {
        try { return File.Exists(logs.LabMarkerFile) ? LabMarker.Parse(File.ReadAllText(logs.LabMarkerFile)) : null; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return null; }
    }

    private AuditState? Audit()
    {
        try { return File.Exists(logs.AuditStateFile) ? AuditState.Parse(File.ReadAllText(logs.AuditStateFile)) : null; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return null; }
    }

    private VpnFacts? Vpn()
    {
        try { return File.Exists(logs.VpnStateFile) ? VpnState.Parse(File.ReadAllText(logs.VpnStateFile)) : null; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return null; }
    }

    private static string VpnNote(VpnFacts vpn, DateTimeOffset now)
    {
        var connected = vpn.Peers.Count(p => VpnState.Connected(p, now));
        return $"{vpn.Peers.Count} user(s), {connected} connected now" + (vpn.Endpoint is null ? "; no public address set yet (xrc-vpn endpoint)" : $"; users connect to {vpn.Endpoint}");
    }

    // The test tunnel's agent writes its public address there while the tunnel is open, and removes it when it closes.
    private string? TunnelUrl()
    {
        var url = Lines(connection.TunnelUrlFile).Select(l => l.Trim()).FirstOrDefault(l => l.Length > 0);
        return url is not null && Uri.TryCreate(url, UriKind.Absolute, out var u) && u.Scheme == Uri.UriSchemeHttps ? url : null;
    }

    private static (bool Exists, bool Readable, DateTimeOffset? Updated) Probe(string? path)
    {
        if (path is null || !File.Exists(path)) return (false, false, null);
        var updated = Modified(path);
        try
        {
            using var _ = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            return (true, true, updated);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return (true, false, updated); }
    }

    private static DateTimeOffset? Modified(string path)
    {
        try { return File.Exists(path) ? new DateTimeOffset(File.GetLastWriteTimeUtc(path), TimeSpan.Zero) : null; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return null; }
    }

    private static IEnumerable<string> Lines(string path)
    {
        try { return File.Exists(path) ? File.ReadAllLines(path) : []; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return []; }
    }

    /// <summary>sshd's settings as it reads them: the first value of each keyword wins, Include expanded in place, Match blocks ignored.</summary>
    private static SshFacts? Ssh()
    {
        if (!File.Exists("/etc/ssh/sshd_config")) return null;
        var values = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var unreadable = new List<string>();
        Read("/etc/ssh/sshd_config", 0);
        return new SshFacts(
            !values.TryGetValue("PasswordAuthentication", out var pa) || pa.Equals("yes", StringComparison.OrdinalIgnoreCase),
            values.GetValueOrDefault("PermitRootLogin", "prohibit-password").ToLowerInvariant(),
            values.TryGetValue("Port", out var port) && int.TryParse(port, CultureInfo.InvariantCulture, out var p) ? p : 22,
            unreadable.Count == 0 ? null : $"not readable by the toolkit, so not counted: {string.Join(", ", unreadable)}");

        void Read(string path, int depth)
        {
            string[] lines;
            try { lines = File.ReadAllLines(path); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { unreadable.Add(path); return; }
            foreach (var raw in lines)
            {
                var line = raw.Trim();
                if (line.Length == 0 || line.StartsWith('#')) continue;
                var parts = line.Split((char[])[' ', '\t', '='], 2, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
                if (parts.Length < 2) continue;
                if (parts[0].Equals("Match", StringComparison.OrdinalIgnoreCase)) return;
                if (parts[0].Equals("Include", StringComparison.OrdinalIgnoreCase) && depth < 4)
                {
                    foreach (var pattern in parts[1].Split(' ', StringSplitOptions.RemoveEmptyEntries))
                    {
                        var full = Path.IsPathRooted(pattern) ? pattern : Path.Combine("/etc/ssh", pattern);
                        var dir = Path.GetDirectoryName(full)!;
                        if (!Directory.Exists(dir)) continue;
                        foreach (var file in Directory.GetFiles(dir, Path.GetFileName(full)).Order(StringComparer.Ordinal)) Read(file, depth + 1);
                    }
                    continue;
                }
                values.TryAdd(parts[0], parts[1].Split(' ')[0]);
            }
        }
    }

    /// <summary>TCP sockets in LISTEN, from /proc/net/tcp and tcp6 (the host's, since the service shares its network).</summary>
    private static List<ListeningPort> Listening()
    {
        var result = new List<ListeningPort>();
        foreach (var (file, v6) in new[] { ("/proc/net/tcp", false), ("/proc/net/tcp6", true) })
        {
            foreach (var line in Lines(file).Skip(1))
            {
                var f = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
                if (f.Length < 4 || f[3] != "0A") continue;
                var local = f[1].Split(':');
                if (local.Length != 2 || !int.TryParse(local[1], NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var port)) continue;
                var address = Address(local[0], v6);
                if (address is null) continue;
                result.Add(new ListeningPort(port, address.ToString(), !IPAddress.IsLoopback(address)));
            }
        }
        return result.DistinctBy(p => (p.Port, p.Address)).OrderBy(p => p.Port).ThenBy(p => p.Address, StringComparer.Ordinal).ToList();
    }

    // /proc/net writes each 32-bit word of the address in the host's byte order (little endian on x64 and arm64).
    private static IPAddress? Address(string hex, bool v6)
    {
        try
        {
            var bytes = Convert.FromHexString(hex);
            for (var i = 0; i + 4 <= bytes.Length; i += 4) Array.Reverse(bytes, i, 4);
            var ip = new IPAddress(bytes);
            return ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip;
        }
        catch (FormatException) { return null; }
    }

    private Dictionary<string, string> Packages(params string[] names)
    {
        var result = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var line in Run("dpkg-query", ["-W", "-f", "${Package} ${db:Status-Abbrev} ${Version}\n", .. names]))
        {
            var f = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (f.Length >= 3 && f[1].StartsWith("ii", StringComparison.Ordinal)) result[f[0]] = f[2];
        }
        return result;
    }

    private HashSet<string> ActiveUnits(params string[] units)
    {
        var states = Run("systemctl", ["is-active", .. units]);
        var active = new HashSet<string>(StringComparer.Ordinal);
        for (var i = 0; i < Math.Min(units.Length, states.Count); i++)
            if (states[i].Trim() == "active") active.Add(units[i]);
        return active;
    }

    private List<string> Run(string program, string[] args)
    {
        try
        {
            var start = new ProcessStartInfo(program) { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false };
            Alerts.AlertOptions.ScrubChildEnvironment(start);
            foreach (var a in args) start.ArgumentList.Add(a);
            using var process = Process.Start(start)!;
            var output = process.StandardOutput.ReadToEndAsync();
            _ = process.StandardError.ReadToEndAsync();
            if (!process.WaitForExit(5000)) { process.Kill(); return []; }
            return output.Result.Split('\n', StringSplitOptions.RemoveEmptyEntries).ToList();
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException)
        {
            logger.LogDebug("{Program} not available: {Error}", program, ex.Message);
            return [];
        }
    }
}

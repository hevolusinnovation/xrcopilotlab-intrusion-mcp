using System.Globalization;
using XrCopilotLab.Intrusion.Mcp.Core.Models;

namespace XrCopilotLab.Intrusion.Mcp.Core.Analysis;

/// <summary>One run of the toolkit's installer, from its <c>start</c> to its <c>end</c> line.</summary>
public sealed record MaintenanceWindow(DateTimeOffset Start, DateTimeOffset End, string? Version);

/// <summary>
/// When the toolkit's own installer ran (<c>maintenance.log</c>, written by <c>install.sh</c> as root: one line per
/// event, <c>start|end &lt;UTC ISO&gt; &lt;version&gt;</c>). The accounts it creates, the sudoers rule it checks and the
/// units it writes make Falco speak: such an alert (<see cref="AppliesTo"/>) inside a window, two minutes either side,
/// is the toolkit's maintenance. It stays visible, labelled, and drives no incident and no "compromised" badge. A
/// window lasts at most an hour, also when its <c>end</c> came later or never (an install that was killed).
/// The flag never covers an attacker: an alert tied to an untrusted SSH session or to a web exploit is never maintenance.
/// </summary>
public sealed class MaintenanceWindows
{
    public static readonly TimeSpan Margin = TimeSpan.FromMinutes(2);
    public static readonly TimeSpan MaxOpen = TimeSpan.FromHours(1);
    public static readonly MaintenanceWindows None = new([]);

    public IReadOnlyList<MaintenanceWindow> Windows { get; }

    private MaintenanceWindows(IReadOnlyList<MaintenanceWindow> windows) => Windows = windows;

    public static MaintenanceWindows Parse(string? text)
    {
        var windows = new List<MaintenanceWindow>();
        (DateTimeOffset At, string? Version)? open = null;
        var events = new List<(string Kind, DateTimeOffset At, string? Version)>();
        foreach (var raw in (text ?? "").Split('\n'))
        {
            var f = raw.Trim().Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (f.Length < 2 || f[0] is not ("start" or "end")) continue;
            if (!DateTimeOffset.TryParse(f[1], CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var at)) continue;
            events.Add((f[0], at, f.Length > 2 ? f[2] : null));
        }
        foreach (var (kind, at, version) in events.OrderBy(e => e.At))
        {
            if (kind == "start")
            {
                if (open is { } o) windows.Add(new(o.At, Min(o.At + MaxOpen, at), o.Version));
                open = (at, version);
            }
            else if (open is { } o)
            {
                windows.Add(new(o.At, Min(o.At + MaxOpen, at), o.Version));
                open = null;
            }
        }
        if (open is { } last) windows.Add(new(last.At, last.At + MaxOpen, last.Version));
        return windows.Count == 0 ? None : new MaintenanceWindows(windows);
    }

    public bool Contains(DateTimeOffset time) => Windows.Any(w => time >= w.Start - Margin && time <= w.End + Margin);

    /// <summary>The processes the installer runs (or is): an alert from anything else is not its work.</summary>
    private static readonly HashSet<string> Installer = new(StringComparer.Ordinal)
    {
        "install.sh", "guardians.sh", "dpkg", "apt", "apt-get", "useradd", "groupadd", "usermod", "visudo", "systemctl",
    };

    /// <summary>
    /// The alerts an install causes, and only those. Never one tied to an untrusted SSH session or to a web exploit:
    /// only an alert with no address or in an administrator's session (<c>admin-session</c>). Persistence only on what
    /// the installer writes (<c>/etc/systemd/system</c>, <c>/etc/sudoers.d</c>, the account files,
    /// <c>/etc/cron.d/xrcopilotlab*</c>); a sensitive file only <c>/etc/sudoers.d</c> or the shadow files (what useradd
    /// and visudo read). When the alert names its process or parent, one of them must be the installer or a tool it runs
    /// (<see cref="Installer"/>, <c>xrc-*</c>); an alert with no file (an account changed) needs that lineage.
    /// </summary>
    public static bool AppliesTo(LogEvent alert)
    {
        if (alert.Kind != LogEventKind.HostAlert || alert.LinkedBy is not (null or HostAlertLinker.AdminSession)) return false;
        var path = alert.Path;
        var pathOk = AttackCatalog.FromHostAlert(alert) switch
        {
            AttackType.Persistence => path is null || PersistencePath(path),
            AttackType.SensitiveFileAccess => path is not null && (path.StartsWith("/etc/sudoers.d/", StringComparison.Ordinal) || path is "/etc/shadow" or "/etc/gshadow"),
            _ => false,
        };
        if (!pathOk) return false;
        var lineage = Lineage(alert).ToList();
        if (lineage.Count == 0) return path is not null;
        return lineage.Any(p => Installer.Contains(p) || p.StartsWith("xrc-", StringComparison.Ordinal));
    }

    private static bool PersistencePath(string path) =>
        path.StartsWith("/etc/systemd/system/", StringComparison.Ordinal) || path.StartsWith("/etc/sudoers.d/", StringComparison.Ordinal)
        || path is "/etc/passwd" or "/etc/group" or "/etc/shadow" or "/etc/gshadow"
        || path.StartsWith("/etc/cron.d/xrcopilotlab", StringComparison.Ordinal);

    // The process (the first word of its command line) and its parent (the first of "parent < grandparent < …"), by name.
    private static IEnumerable<string> Lineage(LogEvent alert)
    {
        if (Name(alert.Command?.Split(' ', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault()) is { } process) yield return process;
        if (Name(alert.Parent?.Split(" < ").FirstOrDefault()) is { } parent) yield return parent;
    }

    private static string? Name(string? word)
    {
        var name = word?.Trim();
        if (string.IsNullOrEmpty(name)) return null;
        var slash = name.LastIndexOf('/');
        return slash >= 0 ? name[(slash + 1)..] : name;
    }

    private static DateTimeOffset Min(DateTimeOffset a, DateTimeOffset b) => a < b ? a : b;
}

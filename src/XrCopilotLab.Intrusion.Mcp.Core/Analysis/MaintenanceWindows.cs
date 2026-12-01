using System.Globalization;
using XrCopilotLab.Intrusion.Mcp.Core.Models;

namespace XrCopilotLab.Intrusion.Mcp.Core.Analysis;

/// <summary>One run of the toolkit's installer, from its <c>start</c> to its <c>end</c> line.</summary>
public sealed record MaintenanceWindow(DateTimeOffset Start, DateTimeOffset End, string? Version);

/// <summary>
/// When the toolkit's own installer ran (<c>maintenance.log</c>, written by <c>install.sh</c> as root: one line per
/// event, <c>start|end &lt;UTC ISO&gt; &lt;version&gt;</c>). The accounts it creates, the sudoers rule it checks and the
/// units it writes make Falco speak: an alert of that kind (<see cref="AppliesTo"/>) inside a window, two minutes either
/// side, is the toolkit's maintenance. It stays visible, labelled, and drives no incident and no "compromised" badge.
/// A <c>start</c> with no <c>end</c> (an install that was killed) lasts at most an hour.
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
                windows.Add(new(o.At, at, o.Version));
                open = null;
            }
        }
        if (open is { } last) windows.Add(new(last.At, last.At + MaxOpen, last.Version));
        return windows.Count == 0 ? None : new MaintenanceWindows(windows);
    }

    public bool Contains(DateTimeOffset time) => Windows.Any(w => time >= w.Start - Margin && time <= w.End + Margin);

    /// <summary>The alerts an install causes: an account created or changed, a key or unit written (persistence), the
    /// sudoers rule and the account files read (sensitive files under /etc). Not a shell, a miner or cleared logs.</summary>
    public static bool AppliesTo(LogEvent alert) =>
        alert.Kind == LogEventKind.HostAlert
        && AttackCatalog.FromHostAlert(alert) switch
        {
            AttackType.Persistence => true,
            AttackType.SensitiveFileAccess => alert.Path is null || alert.Path.StartsWith("/etc/", StringComparison.Ordinal),
            _ => false,
        };

    private static DateTimeOffset Min(DateTimeOffset a, DateTimeOffset b) => a < b ? a : b;
}

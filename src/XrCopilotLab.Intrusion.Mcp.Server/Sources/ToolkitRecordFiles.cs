using XrCopilotLab.Intrusion.Mcp.Core.Analysis;
using XrCopilotLab.Intrusion.Mcp.Core.Audit;
using XrCopilotLab.Intrusion.Mcp.Core.Sources;

namespace XrCopilotLab.Intrusion.Mcp.Server.Sources;

/// <summary>
/// Reads what <c>install.sh</c> recorded, as root, in <c>/var/lib/xrcopilotlab-toolkit</c>: <c>managed.tsv</c> (the
/// files it wrote, with their SHA-256) and <c>maintenance.log</c> (when it ran). The directory is root's and the files
/// 0644: the service reads them and cannot change them, so an intruder who took the service cannot bless his own unit.
/// A file is read again when it changes; a missing or unreadable one is empty, and the analysis is as without it.
/// </summary>
public sealed class ToolkitRecordFiles(string directory) : IToolkitRecords
{
    public const string DefaultDirectory = "/var/lib/xrcopilotlab-toolkit";
    public const string ManagedName = "managed.tsv";
    public const string MaintenanceName = "maintenance.log";

    /// <summary>More than this is not a manifest the installer wrote: read nothing.</summary>
    private const long MaxBytes = 4 * 1024 * 1024;

    private readonly Cached<ManagedFiles> _managed = new(Path.Combine(directory, ManagedName), ManagedFiles.Parse, ManagedFiles.None);
    private readonly Cached<MaintenanceWindows> _maintenance = new(Path.Combine(directory, MaintenanceName), MaintenanceWindows.Parse, MaintenanceWindows.None);

    public ManagedFiles Managed() => _managed.Get();

    public MaintenanceWindows Maintenance() => _maintenance.Get();

    private sealed class Cached<T>(string path, Func<string, T> parse, T empty)
    {
        private readonly Lock _lock = new();
        private (DateTime Written, long Length)? _stamp;
        private T _value = default!;

        public T Get()
        {
            lock (_lock)
            {
                try
                {
                    var info = new FileInfo(path);
                    if (!info.Exists || info.Length > MaxBytes) return Reset();
                    var stamp = (info.LastWriteTimeUtc, info.Length);
                    if (_stamp == stamp) return _value!;
                    _value = parse(File.ReadAllText(path));
                    _stamp = stamp;
                    return _value;
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return Reset(); }
            }
        }

        private T Reset()
        {
            _stamp = null;
            _value = empty;
            return empty;
        }
    }
}

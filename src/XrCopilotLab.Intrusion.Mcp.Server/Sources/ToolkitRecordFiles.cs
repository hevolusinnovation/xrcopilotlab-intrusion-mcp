using System.Runtime.InteropServices;
using XrCopilotLab.Intrusion.Mcp.Core.Analysis;
using XrCopilotLab.Intrusion.Mcp.Core.Audit;
using XrCopilotLab.Intrusion.Mcp.Core.Sources;

namespace XrCopilotLab.Intrusion.Mcp.Server.Sources;

/// <summary>
/// Reads what <c>install.sh</c> recorded, as root, in <c>/var/lib/xrcopilotlab-toolkit</c>: <c>managed.tsv</c> (the
/// files it wrote, with their SHA-256) and <c>maintenance.log</c> (when it ran). The directory is root's and the files
/// 0644: the service reads them and cannot change them, so an intruder who took the service cannot bless his own unit.
/// A record anyone but root could have written (the directory or the file not root's, group- or world-writable, a link
/// instead of a file) is ignored, with a warning: as without it. A file is read again when it changes; a missing or
/// unreadable one is empty, and the analysis is as without it.
/// </summary>
public sealed class ToolkitRecordFiles : IToolkitRecords
{
    public const string DefaultDirectory = "/var/lib/xrcopilotlab-toolkit";
    public const string ManagedName = "managed.tsv";
    public const string MaintenanceName = "maintenance.log";

    /// <summary>Who owns a path and its mode, as <c>stat</c> gives them (type bits included: 0o100000 a file, 0o040000 a
    /// directory, 0o120000 a link).</summary>
    public sealed record Ownership(uint Uid, int Mode);

    /// <summary>More than this is not a manifest the installer wrote: read nothing.</summary>
    private const long MaxBytes = 4 * 1024 * 1024;

    private const int TypeMask = 0xF000, RegularFile = 0x8000, DirectoryType = 0x4000, GroupOrOtherWrite = 0x12;

    private readonly string _directory;
    private readonly ILogger? _logger;
    private readonly Func<string, Ownership?>? _stat;
    private readonly Cached<ManagedFiles> _managed;
    private readonly Cached<MaintenanceWindows> _maintenance;

    /// <param name="stat">Who owns a path; null on a failure (then the record is not trusted). By default <c>statx</c>
    /// on Linux; elsewhere (a developer's machine) nothing is checked.</param>
    public ToolkitRecordFiles(string directory, ILogger? logger = null, Func<string, Ownership?>? stat = null)
    {
        _directory = directory;
        _logger = logger;
        _stat = stat ?? (OperatingSystem.IsLinux() ? LinuxStat : null);
        _managed = new(this, Path.Combine(directory, ManagedName), ManagedFiles.Parse, ManagedFiles.None);
        _maintenance = new(this, Path.Combine(directory, MaintenanceName), MaintenanceWindows.Parse, MaintenanceWindows.None);
    }

    public ManagedFiles Managed() => _managed.Get();

    public MaintenanceWindows Maintenance() => _maintenance.Get();

    /// <summary>Null when root alone could have written the file; otherwise why not.</summary>
    private string? Untrusted(string path)
    {
        if (_stat is null) return null;
        return Check(_directory, DirectoryType) ?? Check(path, RegularFile);

        string? Check(string p, int type)
        {
            var o = _stat(p);
            if (o is null) return $"{p}: its owner could not be read";
            if ((o.Mode & TypeMask) != type) return $"{p}: not a {(type == DirectoryType ? "directory" : "regular file")}";
            if (o.Uid != 0) return $"{p}: owned by uid {o.Uid}, not root";
            if ((o.Mode & GroupOrOtherWrite) != 0) return $"{p}: writable by its group or by everyone";
            return null;
        }
    }

    private sealed class Cached<T>(ToolkitRecordFiles owner, string path, Func<string, T> parse, T empty)
    {
        private readonly Lock _lock = new();
        private (DateTime Written, long Length)? _stamp;
        private T _value = default!;
        private string? _warned;

        public T Get()
        {
            lock (_lock)
            {
                try
                {
                    var info = new FileInfo(path);
                    if (!info.Exists || info.Length > MaxBytes) return Reset();
                    if (owner.Untrusted(path) is { } why)
                    {
                        if (_warned != why) owner._logger?.LogWarning("Ignoring the toolkit's record {Why}: only root may write it", why);
                        _warned = why;
                        return Reset();
                    }
                    _warned = null;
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

    // statx(2) has the same layout on every Linux architecture: stx_uid at offset 20 (u32), stx_mode at 28 (u16), in the
    // machine's byte order.
    private const int AtFdCwd = -100, AtSymlinkNoFollow = 0x100;
    private const uint StatxMode = 0x2, StatxUid = 0x8;

    [DllImport("libc", EntryPoint = "statx", SetLastError = true)]
    private static extern int Statx(int dirfd, [MarshalAs(UnmanagedType.LPUTF8Str)] string path, int flags, uint mask, byte[] buffer);

    private static Ownership? LinuxStat(string path)
    {
        try
        {
            var buffer = new byte[256];
            if (Statx(AtFdCwd, path, AtSymlinkNoFollow, StatxMode | StatxUid, buffer) != 0) return null;
            return new Ownership(MemoryMarshal.Read<uint>(buffer.AsSpan(20)), MemoryMarshal.Read<ushort>(buffer.AsSpan(28)));
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException) { return null; }
    }
}

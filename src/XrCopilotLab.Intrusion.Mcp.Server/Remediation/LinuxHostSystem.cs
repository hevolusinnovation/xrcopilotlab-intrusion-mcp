using System.ComponentModel;
using System.Diagnostics;
using System.Text;
using XrCopilotLab.Intrusion.Mcp.Core.Remediation;

namespace XrCopilotLab.Intrusion.Mcp.Server.Remediation;

/// <summary>
/// The real host behind <see cref="IHostSystem"/>. Writes are atomic (temporary file in the same directory, flushed to
/// disk, the old file's owner and mode kept, renamed over); programs start without a shell, with their arguments as a
/// list, and are killed after a timeout.
/// </summary>
public sealed class LinuxHostSystem(TimeSpan? timeout = null) : IHostSystem
{
    public static readonly TimeSpan DefaultTimeout = TimeSpan.FromSeconds(60);
    private readonly TimeSpan _timeout = timeout ?? DefaultTimeout;

    public string? ReadFile(string path) => File.Exists(path) ? File.ReadAllText(path) : null;

    public void WriteFile(string path, string content)
    {
        var full = Path.GetFullPath(path);
        // Through a symbolic link (sites-enabled -> sites-available): the file it leads to changes, the link stays.
        if (new FileInfo(full).LinkTarget is not null && new FileInfo(full).ResolveLinkTarget(returnFinalTarget: true) is { } target)
            full = target.FullName;
        var dir = Path.GetDirectoryName(full) ?? throw new IOException($"{path}: nessuna cartella");
        var tmp = Path.Combine(dir, $".{Path.GetFileName(full)}.xrc-{Guid.NewGuid():N}.tmp");
        var existed = File.Exists(full);
        try
        {
            using (var stream = new FileStream(tmp, Exclusive(FileMode.CreateNew, FileAccess.Write, PrivateMode)))
            {
                // Owner and mode before the content: the new text is never readable by anyone the old file kept out.
                if (!OperatingSystem.IsWindows())
                {
                    if (existed && OperatingSystem.IsLinux())
                    {
                        // .NET has no chown: coreutils copies owner and group from the file being replaced.
                        var owner = Run("chown", "--reference=" + full, "--", tmp);
                        if (owner.ExitCode != 0) throw new IOException($"{path}: impossibile mantenere il proprietario: {owner.Output.Trim()}");
                    }
                    File.SetUnixFileMode(tmp, existed ? File.GetUnixFileMode(full) : NewFileMode);
                }
                stream.Write(Encoding.UTF8.GetBytes(content));
                stream.Flush(flushToDisk: true);
            }

            File.Move(tmp, full, overwrite: true);
        }
        catch
        {
            try { File.Delete(tmp); } catch (Exception) { /* the original error matters more */ }
            throw;
        }
    }

    public bool DeleteFile(string path)
    {
        if (!File.Exists(path) && new FileInfo(path).LinkTarget is null) return false;
        File.Delete(path);
        return true;
    }

    public bool Exists(string path) => File.Exists(path) || Directory.Exists(path);

    /// <summary>The files directly inside, and the symbolic links that lead to a file; sorted.</summary>
    public IReadOnlyList<string> ListFiles(string directory)
    {
        if (!Directory.Exists(directory)) return [];
        var files = new List<string>();
        foreach (var entry in Directory.EnumerateFileSystemEntries(directory))
        {
            try
            {
                var info = new FileInfo(entry);
                if ((info.Attributes & FileAttributes.Directory) != 0 && info.LinkTarget is null) continue;
                var target = info.LinkTarget is null ? info : info.ResolveLinkTarget(returnFinalTarget: true);
                if (target is { Exists: true } && !Directory.Exists(target.FullName)) files.Add(entry);
            }
            catch (IOException)
            {
                // A link loop, or an entry gone meanwhile: not a file to read.
            }
        }
        files.Sort(StringComparer.Ordinal);
        return files;
    }

    public void CreateDirectory(string path) => Directory.CreateDirectory(path);

    public CommandResult Run(string program, params string[] args)
    {
        var psi = new ProcessStartInfo(program)
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            RedirectStandardInput = true,
        };
        foreach (var a in args) psi.ArgumentList.Add(a);
        Alerts.AlertOptions.ScrubChildEnvironment(psi);

        Process process;
        try
        {
            process = Process.Start(psi) ?? throw new Win32Exception("not started");
        }
        catch (Win32Exception ex)
        {
            return new CommandResult(127, $"{program}: {ex.Message}");
        }

        using (process)
        {
            process.StandardInput.Close();
            var stdout = process.StandardOutput.ReadToEndAsync();
            var stderr = process.StandardError.ReadToEndAsync();
            if (!process.WaitForExit(_timeout))
            {
                try { process.Kill(entireProcessTree: true); } catch (InvalidOperationException) { /* already gone */ }
                process.WaitForExit();
                return new CommandResult(124, $"{program}: fermato dopo {_timeout.TotalSeconds:0} secondi. {stdout.Result}{stderr.Result}");
            }
            process.WaitForExit();
            return new CommandResult(process.ExitCode, stdout.Result + stderr.Result);
        }
    }

    /// <summary>Options for a file opened by this process only, created with <paramref name="unixMode"/> (umask applies).</summary>
    internal static FileStreamOptions Exclusive(FileMode mode, FileAccess access, UnixFileMode unixMode)
    {
        var options = new FileStreamOptions { Mode = mode, Access = access, Share = FileShare.None };
        if (!OperatingSystem.IsWindows()) options.UnixCreateMode = unixMode;
        return options;
    }

    private const UnixFileMode PrivateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
    private const UnixFileMode NewFileMode = PrivateMode | UnixFileMode.GroupRead | UnixFileMode.OtherRead;
}

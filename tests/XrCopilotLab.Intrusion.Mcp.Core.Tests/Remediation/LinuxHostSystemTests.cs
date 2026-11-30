using XrCopilotLab.Intrusion.Mcp.Server.Remediation;
using Xunit;

namespace XrCopilotLab.Intrusion.Mcp.Core.Tests.Remediation;

public sealed class LinuxHostSystemTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("linux-host-").FullName;
    private readonly LinuxHostSystem _host = new(TimeSpan.FromSeconds(2));

    public void Dispose() { try { Directory.Delete(_dir, true); } catch { /* best effort */ } }

    [Fact]
    public void WriteFile_replaces_content_keeps_mode_and_leaves_no_temp()
    {
        if (OperatingSystem.IsWindows()) return;
        var path = Path.Combine(_dir, "sshd.conf");
        File.WriteAllText(path, "old");
        File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);

        _host.WriteFile(path, "new");

        Assert.Equal("new", File.ReadAllText(path));
        Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(path));
        Assert.Equal([path], Directory.GetFileSystemEntries(_dir));
    }

    [Fact]
    public void WriteFile_through_a_link_writes_the_target_and_keeps_the_link()
    {
        var target = Path.Combine(_dir, "sites-available.conf");
        var link = Path.Combine(_dir, "sites-enabled.conf");
        File.WriteAllText(target, "old");
        File.CreateSymbolicLink(link, target);

        _host.WriteFile(link, "new");

        Assert.Equal(target, new FileInfo(link).LinkTarget);
        Assert.Equal("new", File.ReadAllText(target));
    }

    [Fact]
    public void ListFiles_skips_a_link_loop()
    {
        File.WriteAllText(Path.Combine(_dir, "a.conf"), "");
        File.CreateSymbolicLink(Path.Combine(_dir, "x"), Path.Combine(_dir, "y"));
        File.CreateSymbolicLink(Path.Combine(_dir, "y"), Path.Combine(_dir, "x"));

        Assert.Equal([Path.Combine(_dir, "a.conf")], _host.ListFiles(_dir));
    }

    [Fact]
    public void ListFiles_lists_files_and_links_to_files_only()
    {
        File.WriteAllText(Path.Combine(_dir, "a.conf"), "");
        Directory.CreateDirectory(Path.Combine(_dir, "sub"));
        File.CreateSymbolicLink(Path.Combine(_dir, "b.conf"), Path.Combine(_dir, "a.conf"));
        Directory.CreateSymbolicLink(Path.Combine(_dir, "c.d"), Path.Combine(_dir, "sub"));
        File.CreateSymbolicLink(Path.Combine(_dir, "d.conf"), Path.Combine(_dir, "missing"));

        Assert.Equal([Path.Combine(_dir, "a.conf"), Path.Combine(_dir, "b.conf")], _host.ListFiles(_dir));
        Assert.Empty(_host.ListFiles(Path.Combine(_dir, "nope")));
    }

    [Fact]
    public void Run_passes_arguments_without_a_shell()
    {
        var r = _host.Run("echo", "$(id)", ";", "x");

        Assert.Equal(0, r.ExitCode);
        Assert.Equal("$(id) ; x", r.Output.Trim());
    }

    [Fact]
    public void Run_kills_a_program_that_does_not_end()
    {
        var r = _host.Run("sleep", "30");

        Assert.NotEqual(0, r.ExitCode);
    }

    [Fact]
    public void Run_of_a_missing_program_fails()
    {
        Assert.NotEqual(0, _host.Run("/nonexistent/program").ExitCode);
    }
}

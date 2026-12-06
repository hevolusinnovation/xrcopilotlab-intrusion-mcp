using Xunit;
using Microsoft.Extensions.Logging.Abstractions;
using XrCopilotLab.Intrusion.Mcp.Server.Sources;

namespace XrCopilotLab.Intrusion.Mcp.Core.Tests;

public class FileLogSourceTests
{
    [Fact]
    public void A_file_listed_twice_is_read_once()
    {
        // Configuration binding appends to the defaults of LogFileOptions: the same path ends up in the list twice.
        var dir = Directory.CreateTempSubdirectory().FullName;
        var auth = Path.Combine(dir, "auth.log");
        File.WriteAllLines(auth,
        [
            "2026-11-11T10:00:01.000000+01:00 lab-01 sshd[100]: Failed password for root from 203.0.113.20 port 40000 ssh2",
            "2026-11-11T10:00:02.000000+01:00 lab-01 sshd[100]: Failed password for root from 203.0.113.20 port 40001 ssh2",
        ]);
        var options = new LogFileOptions
        {
            TimeZone = "Europe/Rome",
            Fail2banFiles = [], FirewallFiles = [], WebAccessFiles = [], CrowdsecFiles = [],
            AuthFiles = [auth + "*", auth + "*", auth],
        };

        var events = new FileLogSource(options, NullLogger<FileLogSource>.Instance)
            .Read(DateTimeOffset.Parse("2026-11-11T08:00:00Z"), DateTimeOffset.Parse("2026-11-11T10:00:00Z"));

        Assert.Equal(2, events.Count);
        Directory.Delete(dir, true);
    }

    private static (FileLogSource Source, string Auth) WithAuthLog(TimeSpan? cache)
    {
        var dir = Directory.CreateTempSubdirectory().FullName;
        var auth = Path.Combine(dir, "auth.log");
        File.WriteAllLines(auth, ["2026-11-11T10:00:01.000000+01:00 lab-01 sshd[100]: Failed password for root from 203.0.113.20 port 40000 ssh2"]);
        var options = new LogFileOptions
        {
            TimeZone = "Europe/Rome",
            Fail2banFiles = [], FirewallFiles = [], WebAccessFiles = [], CrowdsecFiles = [], SuricataFiles = [], FalcoFiles = [],
            ModSecurityFiles = [], EgressFiles = [], AuthFiles = [auth],
        };
        return (new FileLogSource(options, NullLogger<FileLogSource>.Instance, cache), auth);
    }

    private const string Later = "2026-11-11T10:00:05.000000+01:00 lab-01 sshd[100]: Failed password for root from 203.0.113.21 port 40001 ssh2";

    [Fact]
    public void Without_a_cache_every_question_reads_the_files_again()
    {
        var (source, auth) = WithAuthLog(null);
        var now = DateTimeOffset.Parse("2026-11-11T09:01:00Z");

        Assert.Single(source.Read(now.AddHours(-1), now));
        File.AppendAllLines(auth, [Later]);
        Assert.Equal(2, source.Read(now.AddHours(-1), now).Count);
    }

    [Fact]
    public void With_a_cache_the_questions_of_the_next_seconds_share_one_reading_and_then_it_is_read_again()
    {
        var (source, auth) = WithAuthLog(TimeSpan.FromSeconds(10));
        var now = DateTimeOffset.Parse("2026-11-11T09:01:00Z");

        Assert.Single(source.Read(now.AddHours(-1), now));
        File.AppendAllLines(auth, [Later]);

        // Three seconds later: the same reading, also for a different period.
        Assert.Single(source.Read(now.AddHours(-1), now.AddSeconds(3)));
        Assert.Single(source.Read(now.AddDays(-7), now.AddSeconds(3)));
        // Past the ten seconds: read again.
        Assert.Equal(2, source.Read(now.AddHours(-1), now.AddSeconds(11)).Count);
    }

    [Fact]
    public void A_cached_reading_answers_each_period_with_its_own_events_only()
    {
        var (source, _) = WithAuthLog(TimeSpan.FromSeconds(10));
        var now = DateTimeOffset.Parse("2026-11-11T09:01:00Z");   // the line is of 09:00:01 UTC

        Assert.Single(source.Read(now.AddDays(-30), now));
        Assert.Single(source.Read(now.AddMinutes(-5), now));
        Assert.Empty(source.Read(now.AddSeconds(-30), now));
    }
}

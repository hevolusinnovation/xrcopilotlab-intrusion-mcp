using System.Text.RegularExpressions;
using XrCopilotLab.Intrusion.Mcp.Server.Alerts;
using Xunit;

namespace XrCopilotLab.Intrusion.Mcp.Core.Tests.Alerts;

/// <summary>xrc-alerts (bash) and the pieces around it: read as text, and the chat finder it calls.</summary>
public sealed class AlertScriptTests
{
    private static readonly string Script = File.ReadAllText(RepoFile("deploy", "linux", "xrc-alerts"));

    [Fact]
    public void The_token_is_read_hidden_checked_and_never_on_a_command_line()
    {
        Assert.Contains("read -rsp ", Script);
        Assert.Contains("TOKEN_RE='^[0-9]{5,}:[A-Za-z0-9_-]{30,}$'", Script);
        Assert.Matches(new Regex(@"\[\[ ""\$token"" =~ \$TOKEN_RE \]\] \|\| die"), Script);
        // curl reads the URL (with the token) from a file only root can read: never an argument visible in ps.
        var curls = Script.Split('\n').Where(l => Regex.IsMatch(l, @"^\s*curl\b")).ToList();
        var curl = Assert.Single(curls);
        Assert.Contains("-K \"$TMP/curl.conf\"", curl);
        Assert.Contains("--fail", curl);
        Assert.Contains("--max-time", curl);
        Assert.DoesNotContain("$token", curl);
        Assert.Contains("( umask 077 && printf 'url = \"%s/bot%s/%s%s\"\\n'", Script);
        // Never echoed: the only lines that print the token write the env file or curl's config.
        foreach (var line in Script.Split('\n').Where(l => l.Contains("$token", StringComparison.Ordinal) && Regex.IsMatch(l, @"\b(echo|printf)\b")))
            Assert.True(line.Contains("tr -d '[:space:]'", StringComparison.Ordinal) || line.Contains("> \"$TMP/curl.conf\"", StringComparison.Ordinal), line);
    }

    [Fact]
    public void The_private_folder_is_made_once_at_the_top_and_the_curl_config_goes_after_each_call()
    {
        var tg = Function("tg");
        Assert.DoesNotContain("mktemp", tg);
        Assert.Contains("rm -f \"$TMP/curl.conf\"", tg);
        var top = Script.IndexOf("\nTMP=\"$(umask 077 && mktemp -d)\"\n", StringComparison.Ordinal);
        var trap = Script.IndexOf("\ntrap 'rm -rf \"$TMP\"' EXIT\n", StringComparison.Ordinal);
        Assert.True(top > 0 && trap > top && Script.IndexOf("tg() {", StringComparison.Ordinal) > trap);
    }

    [Fact]
    public void Calling_the_api_leaves_no_token_behind()
    {
        if (OperatingSystem.IsWindows() || !File.Exists("/bin/bash")) return;
        var dir = Directory.CreateTempSubdirectory("xrc-alerts-run-");
        try
        {
            // A curl that records what it was given and answers like Telegram.
            var bin = Directory.CreateDirectory(Path.Combine(dir.FullName, "bin")).FullName;
            File.WriteAllText(Path.Combine(bin, "curl"), "#!/bin/bash\nprintf '%s\\n' \"$@\" > \"$CALLS\"\nwhile [[ $# -gt 0 ]]; do [[ $1 == -K ]] && cat \"$2\" > \"$CALLS.conf\"; shift; done\necho '{\"ok\":true}'\n");
            File.SetUnixFileMode(Path.Combine(bin, "curl"), UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            var tmpRoot = Directory.CreateDirectory(Path.Combine(dir.FullName, "tmp")).FullName;
            var lines = Script.Split('\n');
            var setup = string.Join('\n', lines.Where(l => l.StartsWith("API=", StringComparison.Ordinal) || l.StartsWith("TMP=", StringComparison.Ordinal) || l.StartsWith("trap ", StringComparison.Ordinal)));
            var program = $"set -euo pipefail\n{setup}\n{Function("tg")}\n}}\ntg 123456789:AAFakeTokenForTestsOnly_abcdefghijklmnop getMe > \"$OUT\"\nls -A \"$TMP\" > \"$OUT.left\"\n";
            var script = Path.Combine(dir.FullName, "run.sh");
            File.WriteAllText(script, program);
            var psi = new System.Diagnostics.ProcessStartInfo("/bin/bash", [script]) { RedirectStandardError = true };
            psi.Environment["PATH"] = bin + ":/usr/bin:/bin";
            psi.Environment["TMPDIR"] = tmpRoot;
            psi.Environment["CALLS"] = Path.Combine(dir.FullName, "calls");
            psi.Environment["OUT"] = Path.Combine(dir.FullName, "out");
            using var p = System.Diagnostics.Process.Start(psi)!;
            var err = p.StandardError.ReadToEnd();
            p.WaitForExit();

            Assert.True(p.ExitCode == 0, err);
            Assert.Equal("{\"ok\":true}", File.ReadAllText(Path.Combine(dir.FullName, "out")).Trim());
            Assert.DoesNotContain("AAFakeToken", File.ReadAllText(Path.Combine(dir.FullName, "calls"))); // never an argument
            Assert.Contains("/bot123456789:AAFakeTokenForTestsOnly_abcdefghijklmnop/getMe", File.ReadAllText(Path.Combine(dir.FullName, "calls.conf")));
            Assert.Equal("", File.ReadAllText(Path.Combine(dir.FullName, "out.left")).Trim()); // the config went after the call
            Assert.Empty(Directory.GetFileSystemEntries(tmpRoot)); // and the folder at exit
        }
        finally { dir.Delete(true); }
    }

    [Fact]
    public void The_env_file_is_written_atomically_for_root_and_the_service_only()
    {
        Assert.Contains("ENV_FILE=$ETC_DIR/alerts.env", Script);
        Assert.Contains("chown \"root:$USER_NAME\" \"$tmp\" && chmod 0640 \"$tmp\"", Script);
        Assert.Contains("mv -f \"$tmp\" \"$ENV_FILE\"", Script);
        Assert.Contains("\"Alerts__Telegram__BotToken=$token\" \"Alerts__Telegram__ChatId=$chat\"", Script);
        Assert.Contains("set_lines 'Alerts__Telegram__'\n", Script.Replace("; fi", "\n"));
        Assert.Contains("\"$BIN\" alerts test --env-file \"$ENV_FILE\"", Script);
        Assert.Contains("\"$BIN\" alerts chat-id --since \"$since\" --code \"$code\"", Script);
        Assert.Contains("code=\"xrc-$(od -An -N4 -tx1 /dev/urandom", Script);
    }

    [Fact]
    public void The_service_reads_the_env_file_when_there_is_one_and_install_ships_the_command()
    {
        var unit = File.ReadAllText(RepoFile("deploy", "linux", "xrcopilotlab-intrusion-mcp.service"));
        Assert.Contains("EnvironmentFile=-/etc/xrcopilotlab-intrusion-mcp/alerts.env\n", unit);
        Assert.Contains("StateDirectory=xrcopilotlab-intrusion-mcp", unit);
        var package = File.ReadAllText(RepoFile("deploy", "package.sh"));
        Assert.Contains("\"$HERE/deploy/linux/xrc-alerts\"", package);
        Assert.Contains("\"$DIST/xrc-alerts\"", package);
        var install = File.ReadAllText(RepoFile("deploy", "linux", "install.sh"));
        Assert.Contains("install -m 0755 \"$HERE/xrc-alerts\" /usr/local/sbin/xrc-alerts", install);
    }

    [Fact]
    public void Chat_id_is_the_private_chat_that_sent_the_one_time_code_after_the_question()
    {
        const string updates = """
            {"ok":true,"result":[
              {"update_id":10,"message":{"message_id":1,"date":1764660000,"chat":{"id":111,"first_name":"Vecchio","type":"private"},"text":"xrc-0a1b2c3d"}},
              {"update_id":11,"message":{"message_id":2,"date":1764670010,"chat":{"id":-100222,"title":"Gruppo","type":"group"},"text":"xrc-0a1b2c3d"}},
              {"update_id":12,"message":{"message_id":3,"date":1764670020,"chat":{"id":333,"first_name":"Ma\u202eria","last_name":"Rossi","username":"maria_r","type":"private"},"text":" xrc-0a1b2c3d "}},
              {"update_id":13,"message":{"message_id":4,"date":1764670025,"chat":{"id":555,"first_name":"Intruso","type":"private"},"text":"ciao"}},
              {"update_id":14,"edited_message":{"message_id":3,"date":1764670030,"chat":{"id":444,"type":"private"},"text":"xrc-0a1b2c3d"}}
            ]}
            """;
        var output = new StringWriter();
        Assert.Equal(0, AlertsCommand.ChatId(["--since", "1764670000", "--code", "xrc-0a1b2c3d"], new StringReader(updates), output, TextWriter.Null));
        Assert.Equal("333\tMaria Rossi\t@maria_r", output.ToString().TrimEnd());

        // Someone else writing to the bot, or the wrong code: nobody.
        Assert.Equal(1, AlertsCommand.ChatId(["--since", "1764670000", "--code", "xrc-ffffffff"], new StringReader(updates), TextWriter.Null, TextWriter.Null));
        Assert.Equal(1, AlertsCommand.ChatId(["--since", "1764680000", "--code", "xrc-0a1b2c3d"], new StringReader(updates), TextWriter.Null, TextWriter.Null));
        Assert.Equal(1, AlertsCommand.ChatId(["--since", "0", "--code", "xrc-0a1b2c3d"], new StringReader("not json"), TextWriter.Null, TextWriter.Null));
        Assert.Equal(2, AlertsCommand.ChatId(["--since", "0"], new StringReader(updates), TextWriter.Null, TextWriter.Null));
        Assert.Equal(2, AlertsCommand.ChatId(["--since", "-5", "--code", "xrc-0a1b2c3d"], new StringReader(updates), TextWriter.Null, TextWriter.Null));
    }

    private const string FakeToken = "123456789:AAFakeTokenForTestsOnly_abcdefghijklmnop";

    [Theory]
    [InlineData("TELEGRAM_BOT_TOKEN=" + FakeToken + "\nTELEGRAM_CHAT_ID=42", 0, "OK")]
    [InlineData("TELEGRAM_BOT_TOKEN=" + FakeToken + "\nTELEGRAM_CHAT_ID=-1001234567", 0, "OK")]
    [InlineData("TELEGRAM_BOT_TOKEN=none", 0, "OK")]
    [InlineData("ALERTS_LANGUAGE=en\nALERTS_PAGE_URL=https://sentinel.example.com:8471/", 0, "OK")]
    [InlineData("TELEGRAM_BOT_TOKEN=" + FakeToken, 1, "vanno insieme")]
    [InlineData("TELEGRAM_CHAT_ID=42", 1, "vanno insieme")]
    [InlineData("TELEGRAM_BOT_TOKEN=not-a-token\nTELEGRAM_CHAT_ID=42", 1, "non sembra il token")]
    [InlineData("TELEGRAM_BOT_TOKEN=" + FakeToken + "\nTELEGRAM_CHAT_ID=abc", 1, "deve essere un numero")]
    [InlineData("ALERTS_LANGUAGE=fr", 1, "it oppure en")]
    [InlineData("ALERTS_PAGE_URL=javascript:alert(1)", 1, "http(s)")]
    public void From_env_checks_every_setting_before_writing_and_never_prints_the_token(string env, int exit, string expected)
    {
        if (OperatingSystem.IsWindows() || !File.Exists("/bin/bash")) return;
        var lines = Script.Split('\n');
        var program = "set -euo pipefail\n"
                      + string.Join('\n', lines.Where(l => l.StartsWith("TOKEN_RE=", StringComparison.Ordinal) || l.StartsWith("PAGE_RE=", StringComparison.Ordinal) || l.StartsWith("die() ", StringComparison.Ordinal)))
                      + "\nset_lines() { echo WROTE; }\n" + Function("cmd_from_env") + "\n}\ncmd_from_env 1 && echo OK\n";
        var (code, output) = RunBash(program, env.Split('\n').Select(l => l.Split('=', 2)).ToDictionary(p => p[0], p => p[1]));
        Assert.Equal(exit, code);
        Assert.Contains(expected, output);
        Assert.DoesNotContain("WROTE", output);           // --check writes nothing
        Assert.DoesNotContain("AAFakeToken", output);     // and never shows the token
    }

    [Fact]
    public void From_env_is_wired_into_install_checked_first_and_the_token_kept_from_other_programs()
    {
        var install = File.ReadAllText(RepoFile("deploy", "linux", "install.sh"));
        var check = install.IndexOf("TELEGRAM_BOT_TOKEN=\"$TG_TOKEN\" bash \"$HERE/xrc-alerts\" from-env --check", StringComparison.Ordinal);
        var trusted = install.IndexOf("# The trusted sources are checked before anything changes", StringComparison.Ordinal);
        var write = install.IndexOf("TELEGRAM_BOT_TOKEN=\"$TG_TOKEN\" /usr/local/sbin/xrc-alerts from-env\n", StringComparison.Ordinal);
        var shipped = install.IndexOf("install -m 0755 \"$HERE/xrc-alerts\" /usr/local/sbin/xrc-alerts", StringComparison.Ordinal);
        Assert.True(check > 0 && check < trusted, "checked before anything changes");
        Assert.True(shipped > 0 && write > shipped, "written by the command just installed");
        Assert.Contains("export -n TELEGRAM_BOT_TOKEN", install);
        Assert.Contains("unset TG_TOKEN", install);
        Assert.Contains("from-env) ", Script);
        var package = File.ReadAllText(RepoFile("deploy", "package.sh"));
        Assert.Contains("\"$HERE/deploy/linux/install.env.example\"", package);
        foreach (var example in new[] { RepoFile("deploy", "linux", "install.env.example"), RepoFile("deploy", "docker", "server.env.example"), RepoFile("lab", ".env.example") })
        {
            var text = File.ReadAllText(example);
            Assert.Contains("TELEGRAM_BOT_TOKEN=", text);
            Assert.Contains("TELEGRAM_CHAT_ID=", text);
            Assert.DoesNotMatch(new Regex(@"TELEGRAM_BOT_TOKEN=\S"), text.Replace("TELEGRAM_BOT_TOKEN=none", "", StringComparison.Ordinal)); // no real token
        }
        var lab = File.ReadAllText(RepoFile("lab", "docker-compose.yml"));
        Assert.Contains("TELEGRAM_BOT_TOKEN: ${TELEGRAM_BOT_TOKEN:-}", lab);
    }

    [Fact]
    public void Install_env_file_is_read_as_data_with_the_toolkits_settings_only()
    {
        if (OperatingSystem.IsWindows() || !File.Exists("/bin/bash")) return;
        var install = File.ReadAllText(RepoFile("deploy", "linux", "install.sh"));
        var re = install.Split('\n').Single(l => l.StartsWith("ENV_KEYS_RE=", StringComparison.Ordinal));
        var start = install.IndexOf("load_env_file() {", StringComparison.Ordinal);
        var loader = install[start..install.IndexOf("\n}\n", start, StringComparison.Ordinal)] + "\n}\n";
        var dir = Directory.CreateTempSubdirectory("xrc-envfile-");
        try
        {
            string Write(string name, string text)
            {
                var path = Path.Combine(dir.FullName, name);
                File.WriteAllText(path, text);
                File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
                return path;
            }
            var good = Write("good.env", $"# comment\n\nTELEGRAM_BOT_TOKEN=\"{FakeToken}\"\nexport TELEGRAM_CHAT_ID=42\nALERTS_LANGUAGE='en'\nDASHBOARD_USER=fromfile\nSITE_TITLE=$(touch {dir.FullName}/pwned)\n");
            var program = $"set -euo pipefail\n{re}\n{loader}load_env_file \"$1\"\necho \"chat=$TELEGRAM_CHAT_ID lang=$ALERTS_LANGUAGE user=$DASHBOARD_USER\"\nbash -c '[[ $TELEGRAM_BOT_TOKEN == {FakeToken} ]] && echo exported'\n";
            var (code, output) = RunBash(program, new() { ["DASHBOARD_USER"] = "fromenv" }, good);
            Assert.True(code == 0, output);
            Assert.Contains("chat=42 lang=en user=fromenv", output); // quotes taken off, the environment wins
            Assert.Contains("exported", output);
            Assert.False(File.Exists(Path.Combine(dir.FullName, "pwned")), "a value is data, never run");

            var bad = Write("bad.env", $"TELEGRAM_BOT_TOKEN={FakeToken}\nLD_PRELOAD=/tmp/x.so\n");
            (code, output) = RunBash(program, [], bad);
            Assert.Equal(2, code);
            Assert.Contains("line 2: LD_PRELOAD is not a setting of the toolkit", output);
            var malformed = Write("malformed.env", $"this is {FakeToken}\n");
            (code, output) = RunBash(program, [], malformed);
            Assert.Equal(2, code);
            Assert.Contains("line 1 is not KEY=value", output);
            Assert.DoesNotContain("AAFakeToken", output);
        }
        finally { dir.Delete(true); }
    }

    private static (int Code, string Output) RunBash(string program, Dictionary<string, string> env, params string[] args)
    {
        var dir = Directory.CreateTempSubdirectory("xrc-bash-");
        try
        {
            var script = Path.Combine(dir.FullName, "run.sh");
            File.WriteAllText(script, program);
            var psi = new System.Diagnostics.ProcessStartInfo("/bin/bash", [script, .. args]) { RedirectStandardError = true, RedirectStandardOutput = true };
            foreach (var key in psi.Environment.Keys.Where(k => k.StartsWith("TELEGRAM_", StringComparison.Ordinal) || k.StartsWith("ALERTS_", StringComparison.Ordinal) || k.StartsWith("DASHBOARD_", StringComparison.Ordinal)).ToList())
                psi.Environment.Remove(key);
            foreach (var (k, v) in env) psi.Environment[k] = v;
            using var p = System.Diagnostics.Process.Start(psi)!;
            var stdout = p.StandardOutput.ReadToEndAsync();
            var stderr = p.StandardError.ReadToEnd();
            p.WaitForExit();
            return (p.ExitCode, stdout.Result + stderr);
        }
        finally { dir.Delete(true); }
    }

    private static string Function(string name)
    {
        var start = Script.IndexOf(name + "() {", StringComparison.Ordinal);
        Assert.True(start >= 0, name + " not found");
        var end = Script.IndexOf("\n}\n", start, StringComparison.Ordinal);
        return Script[start..end];
    }

    private static string RepoFile(params string[] parts)
    {
        for (var dir = AppContext.BaseDirectory; dir is not null; dir = Path.GetDirectoryName(dir))
        {
            var candidate = Path.Combine([dir, .. parts]);
            if (File.Exists(candidate)) return candidate;
        }
        throw new FileNotFoundException($"{Path.Combine(parts)} not found in any parent of {AppContext.BaseDirectory}");
    }
}

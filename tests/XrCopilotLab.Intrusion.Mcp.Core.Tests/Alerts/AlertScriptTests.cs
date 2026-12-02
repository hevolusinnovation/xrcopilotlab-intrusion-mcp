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
    public void The_env_file_is_written_atomically_for_root_and_the_service_only()
    {
        Assert.Contains("ENV_FILE=$ETC_DIR/alerts.env", Script);
        Assert.Contains("chown \"root:$USER_NAME\" \"$tmp\" && chmod 0640 \"$tmp\"", Script);
        Assert.Contains("mv -f \"$tmp\" \"$ENV_FILE\"", Script);
        Assert.Contains("\"Alerts__Telegram__BotToken=$token\" \"Alerts__Telegram__ChatId=$chat\"", Script);
        Assert.Contains("set_lines 'Alerts__Telegram__'\n", Script.Replace("; fi", "\n"));
        Assert.Contains("\"$BIN\" alerts test --env-file \"$ENV_FILE\"", Script);
        Assert.Contains("\"$BIN\" alerts chat-id --since \"$since\"", Script);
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
    public void Chat_id_is_the_latest_private_chat_that_wrote_after_the_question()
    {
        const string updates = """
            {"ok":true,"result":[
              {"update_id":10,"message":{"message_id":1,"date":1764660000,"chat":{"id":111,"first_name":"Vecchio","type":"private"},"text":"x"}},
              {"update_id":11,"message":{"message_id":2,"date":1764670010,"chat":{"id":-100222,"title":"Gruppo","type":"group"},"text":"x"}},
              {"update_id":12,"message":{"message_id":3,"date":1764670020,"chat":{"id":333,"first_name":"Ma‮ria","last_name":"Rossi","type":"private"},"text":"ciao"}},
              {"update_id":13,"edited_message":{"message_id":3,"date":1764670030,"chat":{"id":444,"type":"private"}}}
            ]}
            """;
        var output = new StringWriter();
        Assert.Equal(0, AlertsCommand.ChatId(["--since", "1764670000"], new StringReader(updates), output, TextWriter.Null));
        Assert.Equal("333\tMaria Rossi", output.ToString().TrimEnd());

        Assert.Equal(1, AlertsCommand.ChatId(["--since", "1764680000"], new StringReader(updates), TextWriter.Null, TextWriter.Null));
        Assert.Equal(1, AlertsCommand.ChatId(["--since", "0"], new StringReader("not json"), TextWriter.Null, TextWriter.Null));
        Assert.Equal(1, AlertsCommand.ChatId(["--since", "0"], new StringReader("""{"ok":false}"""), TextWriter.Null, TextWriter.Null));
        Assert.Equal(2, AlertsCommand.ChatId(["--since", "-5"], new StringReader(updates), TextWriter.Null, TextWriter.Null));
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

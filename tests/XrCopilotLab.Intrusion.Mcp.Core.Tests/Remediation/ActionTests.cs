using XrCopilotLab.Intrusion.Mcp.Core.Fixes;
using XrCopilotLab.Intrusion.Mcp.Core.Remediation;
using XrCopilotLab.Intrusion.Mcp.Core.Remediation.Actions;
using Xunit;

namespace XrCopilotLab.Intrusion.Mcp.Core.Tests.Remediation;

public class ActionTests
{
    private const string Backup = "/var/lib/xrc-remediate/backups/fix-0123456789ab";
    private const string SshdConfig = "/etc/ssh/sshd_config";
    private const string RootDropIn = "/etc/ssh/sshd_config.d/05-xrc-ssh-disable-root-login.conf";
    private const string PasswordDropIn = "/etc/ssh/sshd_config.d/05-xrc-ssh-disable-password-auth.conf";
    private const string NginxConf = "/etc/nginx/nginx.conf";
    private const string WafConf = "/etc/modsecurity/xrcopilotlab/main.conf";
    private const string AutoUpgrades = "/etc/apt/apt.conf.d/20auto-upgrades";
    private const string Key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA== admin@laptop";

    private const string Passwd = "root:x:0:0:root:/root:/bin/bash\nmario:x:1000:1000:Mario:/home/mario:/bin/bash\nweb:x:1001:1001::/home/web:/bin/bash\n";
    private const string Group = "root:x:0:\nsudo:x:27:mario\nmario:x:1000:\nweb:x:1001:\n";

    private readonly FakeHostSystem _h = new();

    private static IRemediationAction Action(string id) => RemediationActions.All[id];

    private void SshHost()
    {
        _h.Files[SshdConfig] = "# defaults\nInclude /etc/ssh/sshd_config.d/*.conf\nPort 22\n";
        _h.Files["/etc/passwd"] = Passwd;
        _h.Files["/etc/group"] = Group;
    }

    // ---- SSH ----

    [Fact]
    public void Ssh_refuses_without_include()
    {
        SshHost();
        _h.Files[SshdConfig] = "Port 22\n# Include /etc/ssh/sshd_config.d/*.conf\n";

        var r = Action("ssh-disable-root-login").Precheck(_h);

        Assert.False(r.Ok);
        Assert.Contains("Include", r.Detail);
    }

    [Fact]
    public void Password_auth_refuses_without_any_admin_key()
    {
        SshHost();
        // A key for an account that cannot become root does not count; a comment line is not a key.
        _h.Files["/home/web/.ssh/authorized_keys"] = Key + "\n";
        _h.Files["/home/mario/.ssh/authorized_keys"] = "# " + Key + "\n";

        var refused = Action("ssh-disable-password-auth").Precheck(_h);
        Assert.False(refused.Ok);
        Assert.Contains("chiave", refused.Detail);

        _h.Files["/home/mario/.ssh/authorized_keys"] = Key + "\n";
        Assert.True(Action("ssh-disable-password-auth").Precheck(_h).Ok);
    }

    [Fact]
    public void Password_auth_ignores_root_key_when_root_cannot_log_in()
    {
        SshHost();
        _h.Files["/root/.ssh/authorized_keys"] = Key + "\n";
        Assert.True(Action("ssh-disable-password-auth").Precheck(_h).Ok);

        _h.Commands["sshd -T"] = new CommandResult(0, "port 22\nPermitRootLogin no\n");
        Assert.False(Action("ssh-disable-password-auth").Precheck(_h).Ok);
    }

    [Fact]
    public void Ssh_bad_config_test_removes_file()
    {
        SshHost();
        _h.Commands["sshd -t"] = new CommandResult(255, "line 1: Bad configuration option");

        var r = Action("ssh-disable-root-login").Apply(_h, Backup);

        Assert.False(r.Ok);
        Assert.Contains("Bad configuration option", r.Detail);
        Assert.False(_h.Files.ContainsKey(RootDropIn));
        Assert.DoesNotContain(_h.Ran, c => c.StartsWith("systemctl reload", StringComparison.Ordinal));
    }

    [Fact]
    public void Ssh_apply_writes_drop_in_and_reloads_with_sshd_fallback()
    {
        SshHost();
        _h.Commands["systemctl reload ssh"] = new CommandResult(5, "Unit ssh.service not found.");

        var r = Action("ssh-disable-password-auth").Apply(_h, Backup);

        Assert.True(r.Ok, r.Detail);
        Assert.Contains("PasswordAuthentication no", _h.Files[PasswordDropIn]);
        Assert.Equal(["sshd -t", "systemctl reload ssh", "systemctl reload sshd"], _h.Ran);
    }

    [Fact]
    public void Ssh_verify_reads_sshd_T()
    {
        SshHost();
        var action = Action("ssh-disable-root-login");
        _h.Commands["systemctl is-active ssh"] = new CommandResult(0, "active\n");

        _h.Commands["sshd -T"] = new CommandResult(0, "port 22\npermitrootlogin prohibit-password\n");
        var still = action.Verify(_h);
        Assert.False(still.Ok);
        Assert.Contains("prohibit-password", still.Detail);

        _h.Commands["sshd -T"] = new CommandResult(0, "port 22\nPermitRootLogin no\n");
        Assert.True(action.Verify(_h).Ok);

        // The service must be running too, under either unit name.
        _h.Commands["systemctl is-active ssh"] = new CommandResult(3, "inactive\n");
        _h.Commands["systemctl is-active sshd"] = new CommandResult(3, "inactive\n");
        Assert.False(action.Verify(_h).Ok);
        _h.Commands["systemctl is-active sshd"] = new CommandResult(0, "active\n");
        Assert.True(action.Verify(_h).Ok);
    }

    [Fact]
    public void Ssh_rollback_removes_drop_in_and_keeps_an_earlier_one()
    {
        SshHost();
        var action = Action("ssh-disable-root-login");
        Assert.True(action.Apply(_h, Backup).Ok);
        Assert.True(action.Rollback(_h, Backup).Ok);
        Assert.False(_h.Files.ContainsKey(RootDropIn));
        Assert.Contains("systemctl reload ssh", _h.Ran);

        // Idempotent: a second rollback finds nothing left to do.
        Assert.True(action.Rollback(_h, Backup).Ok);

        // A drop-in left by an earlier, confirmed fix is put back, not deleted.
        _h.Files[RootDropIn] = "PermitRootLogin no\n# earlier\n";
        const string other = "/var/lib/xrc-remediate/backups/fix-bbbbbbbbbbbb";
        Assert.True(action.Apply(_h, other).Ok);
        Assert.True(action.Rollback(_h, other).Ok);
        Assert.Equal("PermitRootLogin no\n# earlier\n", _h.Files[RootDropIn]);
    }

    [Fact]
    public void Rollback_without_backup_changes_nothing()
    {
        SshHost();
        _h.Files[NginxConf] = "http {\n}\n";
        _h.Files[RootDropIn] = "PermitRootLogin no\n";
        foreach (var action in RemediationActions.All.Values)
        {
            var r = action.Rollback(_h, Backup);
            Assert.True(r.Ok, action.Id);
            Assert.Contains("niente da ripristinare", r.Detail);
        }
        Assert.Equal("http {\n}\n", _h.Files[NginxConf]);
        Assert.Equal("PermitRootLogin no\n", _h.Files[RootDropIn]);
        Assert.Empty(_h.Ran);
    }

    // ---- nginx ----

    private const string UbuntuNginx = """
        user www-data;
        events {
        	worker_connections 768;
        }
        http {
        	sendfile on;
        	ssl_protocols TLSv1 TLSv1.1 TLSv1.2 TLSv1.3; # Dropping SSLv3, ref: POODLE
        	ssl_prefer_server_ciphers on;
        	server {
        		listen 443 ssl;
        		ssl_protocols TLSv1 TLSv1.2;
        	}
        	include /etc/nginx/conf.d/*.conf;
        }

        """;

    [Fact]
    public void Nginx_replaces_http_level_protocols()
    {
        _h.Files[NginxConf] = UbuntuNginx;
        var action = Action("nginx-modern-tls");

        Assert.True(action.Precheck(_h).Ok);
        var r = action.Apply(_h, Backup);

        Assert.True(r.Ok, r.Detail);
        var conf = _h.Files[NginxConf];
        Assert.Contains("\tssl_protocols TLSv1.2 TLSv1.3;\n\tssl_prefer_server_ciphers on;", conf);
        // A server's own directive is not the http-level one: left as it is.
        Assert.Contains("\t\tssl_protocols TLSv1 TLSv1.2;", conf);
        Assert.Equal(UbuntuNginx, _h.Files[Backup + "/nginx.conf"]);
        Assert.Equal(["nginx -t", "systemctl reload nginx"], _h.Ran);
    }

    [Fact]
    public void Nginx_inserts_protocols_when_http_has_none()
    {
        _h.Files[NginxConf] = "events {}\nhttp {\n    sendfile on;\n}\n";

        Assert.True(Action("nginx-modern-tls").Apply(_h, Backup).Ok);

        Assert.Equal("events {}\nhttp {\n    ssl_protocols TLSv1.2 TLSv1.3;\n    sendfile on;\n}\n", _h.Files[NginxConf]);
    }

    [Theory]
    [InlineData("events {}\n")]
    [InlineData("http\n{\n}\n")]
    [InlineData("http {\n ssl_protocols TLSv1\n   TLSv1.2;\n}\n")]
    [InlineData("http {\n}\nhttp {\n}\n")]
    [InlineData("http {\n server {\n}\n")]
    public void Nginx_refuses_a_layout_it_cannot_edit(string conf)
    {
        _h.Files[NginxConf] = conf;
        var action = Action("nginx-modern-tls");

        Assert.False(action.Precheck(_h).Ok);
        Assert.False(action.Apply(_h, Backup).Ok);
        Assert.Equal(conf, _h.Files[NginxConf]);
        Assert.Empty(_h.Ran);
    }

    [Fact]
    public void Nginx_only_touches_the_http_block()
    {
        _h.Files[NginxConf] = "http {\n  # ssl_protocols TLSv1;\n  server { ssl_protocols TLSv1; }\n}\nstream {\n  ssl_protocols TLSv1;\n}\n";

        Assert.True(Action("nginx-modern-tls").Apply(_h, Backup).Ok);

        Assert.Equal("http {\n  ssl_protocols TLSv1.2 TLSv1.3;\n  # ssl_protocols TLSv1;\n  server { ssl_protocols TLSv1; }\n}\nstream {\n  ssl_protocols TLSv1;\n}\n",
            _h.Files[NginxConf]);
    }

    [Fact]
    public void Nginx_failed_test_restores_the_file()
    {
        _h.Files[NginxConf] = UbuntuNginx;
        _h.Commands["nginx -t"] = new CommandResult(1, "nginx: [emerg] \"ssl_protocols\" directive is duplicate");

        var r = Action("nginx-modern-tls").Apply(_h, Backup);

        Assert.False(r.Ok);
        Assert.Contains("duplicate", r.Detail);
        Assert.Equal(UbuntuNginx, _h.Files[NginxConf]);
        Assert.DoesNotContain("systemctl reload nginx", _h.Ran);
    }

    [Fact]
    public void Nginx_site_with_old_protocols_fails_verify()
    {
        _h.Commands["systemctl is-active nginx"] = new CommandResult(0, "active\n");
        _h.Commands["nginx -T"] = new CommandResult(0, """
            nginx: the configuration file /etc/nginx/nginx.conf syntax is ok
            # configuration file /etc/nginx/nginx.conf:
            http {
                ssl_protocols TLSv1.2 TLSv1.3;
                include /etc/nginx/sites-enabled/*;
            }

            # configuration file /etc/nginx/sites-enabled/shop:
            server {
                # ssl_protocols TLSv1;  old, commented out
                include /etc/letsencrypt/options-ssl-nginx.conf;
            }

            # configuration file /etc/letsencrypt/options-ssl-nginx.conf:
            ssl_session_cache shared:le_nginx_SSL:10m;
            ssl_protocols TLSv1 TLSv1.1 TLSv1.2;

            """);

        var r = Action("nginx-modern-tls").Verify(_h);

        Assert.False(r.Ok);
        Assert.Contains("/etc/letsencrypt/options-ssl-nginx.conf", r.Detail);
        Assert.DoesNotContain("sites-enabled/shop", r.Detail);

        _h.Commands["nginx -T"] = new CommandResult(0, "# configuration file /etc/nginx/nginx.conf:\nhttp {\n ssl_protocols TLSv1.2 TLSv1.3;\n}\n");
        Assert.True(Action("nginx-modern-tls").Verify(_h).Ok);
    }

    [Fact]
    public void Nginx_rollback_restores_backup()
    {
        _h.Files[NginxConf] = UbuntuNginx;
        var action = Action("nginx-modern-tls");
        Assert.True(action.Apply(_h, Backup).Ok);
        Assert.NotEqual(UbuntuNginx, _h.Files[NginxConf]);
        _h.Ran.Clear();

        var r = action.Rollback(_h, Backup);

        Assert.True(r.Ok, r.Detail);
        Assert.Equal(UbuntuNginx, _h.Files[NginxConf]);
        Assert.Equal(["systemctl reload nginx"], _h.Ran);
    }

    // ---- WAF ----

    private const string Waf = "# Written by xrcopilotlab\nSecRuleEngine DetectionOnly\nSecRequestBodyAccess On\n";

    [Fact]
    public void Waf_refuses_when_not_detection_only()
    {
        var action = Action("waf-enable-blocking");
        Assert.False(action.Precheck(_h).Ok);

        _h.Files[WafConf] = "SecRuleEngine DetectionOnly\nsecruleengine On\n";
        var r = action.Precheck(_h);
        Assert.False(r.Ok);
        Assert.Contains("DetectionOnly", r.Detail);

        _h.Files[WafConf] = Waf;
        Assert.True(action.Precheck(_h).Ok);
    }

    [Fact]
    public void Waf_apply_verify_rollback()
    {
        _h.Files[WafConf] = Waf;
        _h.Commands["systemctl is-active nginx"] = new CommandResult(0, "active\n");
        var action = Action("waf-enable-blocking");

        Assert.True(action.Apply(_h, Backup).Ok);
        Assert.Equal("# Written by xrcopilotlab\nSecRuleEngine On\nSecRequestBodyAccess On\n", _h.Files[WafConf]);
        Assert.True(action.Verify(_h).Ok);

        Assert.True(action.Rollback(_h, Backup).Ok);
        Assert.Equal(Waf, _h.Files[WafConf]);
        Assert.False(action.Verify(_h).Ok);
    }

    // ---- automatic updates ----

    [Fact]
    public void Auto_updates_refuses_without_package()
    {
        var r = Action("enable-auto-updates").Precheck(_h);
        Assert.False(r.Ok);
        Assert.Contains("pacchetto non installato: comandi manuali", r.Detail);

        _h.Files["/usr/bin/unattended-upgrade"] = "#!/usr/bin/python3";
        Assert.True(Action("enable-auto-updates").Precheck(_h).Ok);
    }

    [Fact]
    public void Auto_updates_apply_verify_and_rollback_deletes_a_new_file()
    {
        var action = Action("enable-auto-updates");
        Assert.True(action.Apply(_h, Backup).Ok);
        Assert.Equal("APT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"1\";\n", _h.Files[AutoUpgrades]);

        _h.Commands["apt-config dump"] = new CommandResult(0, "APT::Periodic::Unattended-Upgrade \"0\";\n");
        Assert.False(action.Verify(_h).Ok);
        _h.Commands["apt-config dump"] = new CommandResult(0, "APT::Periodic::Unattended-Upgrade \"1\";\n");
        Assert.True(action.Verify(_h).Ok);

        Assert.True(action.Rollback(_h, Backup).Ok);
        Assert.False(_h.Files.ContainsKey(AutoUpgrades));
    }

    [Fact]
    public void Auto_updates_rollback_restores_an_existing_file()
    {
        const string before = "APT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"0\";\n";
        _h.Files[AutoUpgrades] = before;
        var action = Action("enable-auto-updates");

        Assert.True(action.Apply(_h, Backup).Ok);
        Assert.True(action.Rollback(_h, Backup).Ok);

        Assert.Equal(before, _h.Files[AutoUpgrades]);
    }

    [Fact]
    public void Apply_fails_untouched_when_backup_cannot_be_written()
    {
        _h.Files[NginxConf] = UbuntuNginx;
        var host = new ReadOnlyBackups(_h);

        var r = Action("nginx-modern-tls").Apply(host, Backup);

        Assert.False(r.Ok);
        Assert.Equal(UbuntuNginx, _h.Files[NginxConf]);
        Assert.Empty(_h.Ran);
    }

    // ---- registry ----

    [Fact]
    public void All_has_five_actions_matching_catalogue()
    {
        var executable = FixCatalog.All.Where(a => !a.ManualOnly).Select(a => a.Id).Order(StringComparer.Ordinal).ToList();

        Assert.Equal(5, RemediationActions.All.Count);
        Assert.Equal(executable, RemediationActions.All.Keys.Order(StringComparer.Ordinal).ToList());
        Assert.All(RemediationActions.All, kv => Assert.Equal(kv.Key, kv.Value.Id));
        Assert.False(RemediationActions.All.ContainsKey("install-fail2ban"));
    }

    /// <summary>A host whose backup folder refuses writes.</summary>
    private sealed class ReadOnlyBackups(FakeHostSystem inner) : IHostSystem
    {
        public string? ReadFile(string path) => inner.ReadFile(path);
        public void WriteFile(string path, string content)
        {
            if (path.StartsWith(Backup, StringComparison.Ordinal)) throw new IOException("disco pieno");
            inner.WriteFile(path, content);
        }
        public bool DeleteFile(string path) => inner.DeleteFile(path);
        public bool Exists(string path) => inner.Exists(path);
        public void CreateDirectory(string path) => inner.CreateDirectory(path);
        public CommandResult Run(string program, params string[] args) => inner.Run(program, args);
    }
}

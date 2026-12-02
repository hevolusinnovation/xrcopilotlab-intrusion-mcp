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

    private const string SshdDefaults = "port 22\npermitrootlogin prohibit-password\npasswordauthentication yes\nusepam yes\n" +
        "kbdinteractiveauthentication no\npubkeyauthentication yes\nauthenticationmethods any\nauthorizedkeysfile .ssh/authorized_keys .ssh/authorized_keys2\nauthorizedkeyscommand none\n";

    private void Sshd(string extra = "", string? replace = null, string? with = null)
    {
        var dump = SshdDefaults;
        if (replace is not null) dump = string.Join('\n', dump.Split('\n').Select(l => l.StartsWith(replace + " ", StringComparison.Ordinal) ? with ?? "" : l));
        _h.Commands["sshd -T"] = new CommandResult(0, dump + extra);
    }

    private void SshHost()
    {
        Sshd();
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

    [Theory]
    [InlineData("yes", true)]
    [InlineData("prohibit-password", true)]
    [InlineData("without-password", true)]
    [InlineData("no", false)]
    [InlineData("forced-commands-only", false)]
    public void Password_auth_counts_root_only_when_root_may_log_in_with_a_key(string permit, bool ok)
    {
        SshHost();
        _h.Files["/root/.ssh/authorized_keys"] = Key + "\n";
        Sshd(replace: "permitrootlogin", with: "PermitRootLogin " + permit);

        Assert.Equal(ok, Action("ssh-disable-password-auth").Precheck(_h).Ok);
    }

    [Fact]
    public void Password_auth_refuses_when_sshd_T_fails()
    {
        SshHost();
        _h.Files["/root/.ssh/authorized_keys"] = Key + "\n";
        _h.Files["/home/mario/.ssh/authorized_keys"] = Key + "\n";
        _h.Commands["sshd -T"] = new CommandResult(255, "Missing privilege separation directory: /run/sshd");

        var r = Action("ssh-disable-password-auth").Precheck(_h);
        Assert.False(r.Ok);
        Assert.Contains("sshd -T", r.Detail);
    }

    [Theory]
    [InlineData("command=\"/bin/false\" ")]
    [InlineData("no-port-forwarding,command=\"echo 'Please login as ubuntu'\" ")]
    [InlineData("restrict ")]
    [InlineData("restrict,no-pty ")]
    public void Password_auth_skips_keys_that_give_no_shell(string options)
    {
        SshHost();
        _h.Files["/root/.ssh/authorized_keys"] = options + Key + "\n";
        _h.Files["/home/mario/.ssh/authorized_keys"] = options + Key + "\n";

        Assert.False(Action("ssh-disable-password-auth").Precheck(_h).Ok);

        _h.Files["/home/mario/.ssh/authorized_keys"] = "restrict,pty " + Key + "\n";
        Assert.True(Action("ssh-disable-password-auth").Precheck(_h).Ok);
        _h.Files["/home/mario/.ssh/authorized_keys"] = "from=\"10.0.0.0/8\" " + Key + "\n";
        Assert.True(Action("ssh-disable-password-auth").Precheck(_h).Ok);
    }

    [Theory]
    [InlineData("authorizedkeysfile", "authorizedkeysfile /etc/ssh/keys/%u", "AuthorizedKeysFile")]
    [InlineData("authorizedkeysfile", "", "AuthorizedKeysFile")]
    [InlineData("authorizedkeyscommand", "authorizedkeyscommand /usr/bin/fetch-keys %u", "AuthorizedKeysCommand")]
    public void Password_auth_refuses_keys_kept_elsewhere(string option, string line, string named)
    {
        SshHost();
        _h.Files["/home/mario/.ssh/authorized_keys"] = Key + "\n";
        Sshd(replace: option, with: line);

        var r = Action("ssh-disable-password-auth").Precheck(_h);
        Assert.False(r.Ok);
        Assert.Contains(named, r.Detail);
    }

    [Theory]
    [InlineData("allowusers deploy")]
    [InlineData("allowgroups ssh-users")]
    [InlineData("denyusers mario")]
    [InlineData("denygroups sudo")]
    public void Password_auth_refuses_with_allow_or_deny_lists(string line)
    {
        SshHost();
        _h.Files["/home/mario/.ssh/authorized_keys"] = Key + "\n";
        Sshd(extra: line + "\n");

        var r = Action("ssh-disable-password-auth").Precheck(_h);
        Assert.False(r.Ok);
        Assert.Contains(line.Split(' ')[0], r.Detail, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData("pubkeyauthentication", "pubkeyauthentication no", "PubkeyAuthentication")]
    [InlineData("pubkeyauthentication", "", "PubkeyAuthentication")]
    [InlineData("authenticationmethods", "authenticationmethods publickey,password", "AuthenticationMethods")]
    [InlineData("authenticationmethods", "", "AuthenticationMethods")]
    public void Password_auth_refuses_when_keys_alone_may_not_be_enough(string option, string line, string named)
    {
        SshHost();
        _h.Files["/home/mario/.ssh/authorized_keys"] = Key + "\n";
        Sshd(replace: option, with: line);

        var r = Action("ssh-disable-password-auth").Precheck(_h);
        Assert.False(r.Ok);
        Assert.Contains(named, r.Detail);
    }

    [Theory]
    [InlineData(SshdConfig, "Include /etc/ssh/sshd_config.d/*.conf\nMatch User mario\n  PasswordAuthentication yes\n")]
    [InlineData("/etc/ssh/sshd_config.d/60-sftp.conf", "  match Group sftp\n ForceCommand internal-sftp\n")]
    public void Ssh_key_check_refuses_with_match_blocks(string file, string text)
    {
        SshHost();
        _h.Files["/home/mario/.ssh/authorized_keys"] = Key + "\n";
        _h.Files["/etc/ssh/sshd_config.d/50-cloud-init.conf"] = "PasswordAuthentication yes\n# Match User nobody\n";
        Assert.True(Action("ssh-disable-password-auth").Precheck(_h).Ok);

        _h.Files[file] = text;
        var r = Action("ssh-disable-password-auth").Precheck(_h);
        Assert.False(r.Ok);
        Assert.Contains("Match", r.Detail);
        Assert.Contains(file, r.Detail);
    }

    [Fact]
    public void Password_auth_precheck_refuses_when_pam_takes_passwords()
    {
        SshHost();
        _h.Files["/home/mario/.ssh/authorized_keys"] = Key + "\n";
        Sshd(replace: "kbdinteractiveauthentication", with: "kbdinteractiveauthentication yes");

        var r = Action("ssh-disable-password-auth").Precheck(_h);
        Assert.False(r.Ok);
        Assert.Contains("PAM", r.Detail);
    }

    [Fact]
    public void Root_login_needs_another_admin_key_when_passwords_are_off()
    {
        SshHost();
        _h.Files["/root/.ssh/authorized_keys"] = Key + "\n";
        var action = Action("ssh-disable-root-login");
        Assert.True(action.Precheck(_h).Ok);

        Sshd(replace: "passwordauthentication", with: "passwordauthentication no");
        var r = action.Precheck(_h);
        Assert.False(r.Ok);
        Assert.Contains("chiave", r.Detail);

        _h.Files["/home/mario/.ssh/authorized_keys"] = Key + "\n";
        Assert.True(action.Precheck(_h).Ok);
    }

    [Theory]
    [InlineData("kbdinteractiveauthentication yes")]
    [InlineData("challengeresponseauthentication yes")]
    public void Password_verify_fails_when_pam_still_takes_passwords(string line)
    {
        SshHost();
        _h.Commands["systemctl is-active ssh"] = new CommandResult(0, "active\n");
        var action = Action("ssh-disable-password-auth");
        string Dump(string pam) => SshdDefaults.Replace("passwordauthentication yes", "passwordauthentication no")
            .Replace("kbdinteractiveauthentication no\n", "").Replace("usepam yes", "usepam " + pam);
        _h.Commands["sshd -T"] = new CommandResult(0, Dump("yes") + "kbdinteractiveauthentication no\n");
        Assert.True(action.Verify(_h).Ok);

        _h.Commands["sshd -T"] = new CommandResult(0, Dump("yes") + line + "\n");
        var r = action.Verify(_h);
        Assert.False(r.Ok);
        Assert.Contains("PAM", r.Detail);

        _h.Commands["sshd -T"] = new CommandResult(0, Dump("no") + line + "\n");
        Assert.True(action.Verify(_h).Ok);
        Assert.DoesNotContain(_h.Files, f => f.Value.Contains("KbdInteractive", StringComparison.OrdinalIgnoreCase));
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
        // The egress actions and the CrowdSec bouncer are the exception, covered in EgressActionTests and
        // CrowdsecBouncerActionTests: with no copy they still put the safe mode (observe, off) back.
        foreach (var action in RemediationActions.All.Values.Where(a => !a.Id.StartsWith("egress-", StringComparison.Ordinal) && a.Id != "crowdsec-enable-bouncer"))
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
        Assert.Equal(["nginx -t"], _h.Ran);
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
        Assert.Equal(["nginx -t", "systemctl reload nginx"], _h.Ran);
    }

    [Fact]
    public void Nginx_rollback_that_fails_the_test_puts_back_what_was_there()
    {
        _h.Files[NginxConf] = UbuntuNginx;
        var action = Action("nginx-modern-tls");
        Assert.True(action.Apply(_h, Backup).Ok);
        var applied = _h.Files[NginxConf];
        _h.Ran.Clear();
        _h.Commands["nginx -t"] = new CommandResult(1, "nginx: [emerg] unknown directive");

        var r = action.Rollback(_h, Backup);

        Assert.False(r.Ok);
        Assert.Contains("unknown directive", r.Detail);
        Assert.Equal(applied, _h.Files[NginxConf]);
        Assert.Equal(["nginx -t"], _h.Ran);
    }

    [Fact]
    public void Rollback_refuses_a_file_changed_after_the_fix()
    {
        _h.Files[NginxConf] = UbuntuNginx;
        var action = Action("nginx-modern-tls");
        Assert.True(action.Apply(_h, Backup).Ok);
        _h.Files[NginxConf] += "# edited by hand\n";
        _h.Ran.Clear();

        var r = action.Rollback(_h, Backup);

        Assert.False(r.Ok);
        Assert.Contains("file cambiato dopo la correzione: ripristina a mano", r.Detail);
        Assert.EndsWith("# edited by hand\n", _h.Files[NginxConf]);
        Assert.Empty(_h.Ran);
    }

    [Fact]
    public void Rollback_refuses_a_file_deleted_after_the_fix_when_it_existed_before()
    {
        _h.Files[AutoUpgrades] = "APT::Periodic::Unattended-Upgrade \"0\";\n";
        var action = Action("enable-auto-updates");
        Assert.True(action.Apply(_h, Backup).Ok);
        _h.Files.Remove(AutoUpgrades);

        var r = action.Rollback(_h, Backup);

        Assert.False(r.Ok);
        Assert.Contains("ripristina a mano", r.Detail);
        Assert.False(_h.Files.ContainsKey(AutoUpgrades));
    }

    [Fact]
    public void Rollback_of_a_new_file_already_gone_is_fine()
    {
        SshHost();
        var action = Action("ssh-disable-root-login");
        Assert.True(action.Apply(_h, Backup).Ok);
        _h.Files.Remove(RootDropIn);

        Assert.True(action.Rollback(_h, Backup).Ok);
    }

    [Fact]
    public void Copy_without_its_marker_is_not_restored()
    {
        // A copy torn by a crash in Save: Apply never went on to change the file.
        _h.Files[NginxConf] = UbuntuNginx;
        _h.Files[Backup + "/nginx.conf"] = "http {";

        var r = Action("nginx-modern-tls").Rollback(_h, Backup);

        Assert.True(r.Ok);
        Assert.Contains("niente da ripristinare", r.Detail);
        Assert.Equal(UbuntuNginx, _h.Files[NginxConf]);
        Assert.Empty(_h.Ran);
    }

    // ---- WAF ----

    private const string Waf = "# Written by xrcopilotlab\nSecRuleEngine DetectionOnly\nSecRequestBodyAccess On\n";

    private const string RulesLoaded =
        "# configuration file /etc/nginx/conf.d/xrcopilotlab-modsecurity.conf:\nmodsecurity on;\nmodsecurity_rules_file /etc/modsecurity/xrcopilotlab/main.conf;\n";

    // The monitoring page's site as dashboard.sh writes it: the WAF is off for the whole server.
    private const string DashboardSite = """
        # configuration file /etc/nginx/sites-enabled/xrcopilotlab-dashboard:
        server {
            listen 8471 ssl;
            # the WAF watches the sites, not the package's own API { }
            modsecurity off;
            location = / { proxy_pass http://127.0.0.1:8470; }
            location /api/ {
                limit_except GET { deny all; }
                proxy_pass http://127.0.0.1:8470;
            }
        }
        """;

    private void NginxDump(string dump) => _h.Commands["nginx -T"] = new CommandResult(0, dump);

    [Theory]
    [InlineData("http://localhost:8470")]
    [InlineData("http://[::1]:8470/")]
    [InlineData("https://127.0.0.1:8470/api/")]
    [InlineData("http://toolkit")] // an upstream that points at the API
    public void Waf_precheck_sees_every_way_to_reach_the_api(string target)
    {
        _h.Files[WafConf] = Waf;
        var action = Action("waf-enable-blocking");
        const string Upstream = "upstream toolkit {\n server localhost:8470 max_fails=3;\n}\n";

        // A site proxies to the API without the WAF off, next to the page's site that has it off: refused.
        NginxDump(RulesLoaded + Upstream + DashboardSite + $"\nserver {{\n listen 443;\n location /intrusion-mcp/ {{ proxy_pass {target}; }}\n}}\n");
        var r = action.Precheck(_h);
        Assert.False(r.Ok);
        Assert.Contains("modsecurity off;", r.Detail);

        // The same site with the WAF off: accepted.
        NginxDump(RulesLoaded + Upstream + DashboardSite +
                  $"\nserver {{\n listen 443;\n location /intrusion-mcp/ {{\n modsecurity off;\n proxy_pass {target};\n }}\n}}\n");
        Assert.True(action.Precheck(_h).Ok);
    }

    [Fact]
    public void Waf_precheck_ignores_other_ports_and_upstreams()
    {
        _h.Files[WafConf] = Waf;
        NginxDump(RulesLoaded + "upstream app {\n server 127.0.0.1:3000;\n}\n" + DashboardSite +
                  "\nserver {\n listen 443;\n location / { proxy_pass http://app; }\n location /x/ { proxy_pass http://localhost:84700; }\n}\n");

        Assert.True(Action("waf-enable-blocking").Precheck(_h).Ok);
    }

    [Fact]
    public void Waf_precheck_wants_the_rules_loaded_and_the_api_excluded()
    {
        _h.Files[WafConf] = Waf;
        var action = Action("waf-enable-blocking");

        NginxDump(RulesLoaded + DashboardSite);
        Assert.True(action.Precheck(_h).Ok);

        // The toolkit's file is not what nginx loads: switching it on would change nothing.
        NginxDump(DashboardSite);
        var r = action.Precheck(_h);
        Assert.False(r.Ok);
        Assert.Contains("modsecurity_rules_file /etc/modsecurity/xrcopilotlab/main.conf", r.Detail);

        // The toolkit's API is not excluded: blocking would cut XRCopilotLab and the page off.
        NginxDump(RulesLoaded + "server {\n listen 80;\n location /api/ { proxy_pass http://127.0.0.1:8470; }\n}\n");
        r = action.Precheck(_h);
        Assert.False(r.Ok);
        Assert.Contains("modsecurity off;", r.Detail);

        // Switched back on closer to the API.
        NginxDump(RulesLoaded + "server {\n modsecurity off;\n location /api/ {\n modsecurity on;\n proxy_pass http://127.0.0.1:8470/;\n }\n}\n");
        Assert.False(action.Precheck(_h).Ok);

        // No server proxies to the API at all: the exclusion cannot be found.
        NginxDump(RulesLoaded);
        r = action.Precheck(_h);
        Assert.False(r.Ok);
        Assert.Contains("127.0.0.1:8470", r.Detail);

        _h.Commands["nginx -T"] = new CommandResult(1, "nginx: [emerg] broken");
        Assert.False(action.Precheck(_h).Ok);
    }

    [Fact]
    public void Waf_precheck_accepts_the_lab_tunnel_layout()
    {
        _h.Files[WafConf] = Waf;
        NginxDump(RulesLoaded + "# configuration file /etc/nginx/sites-enabled/tunnel:\n" +
                  File.ReadAllText(RepoFile("lab", "server", "nginx-sites", "tunnel")));

        Assert.True(Action("waf-enable-blocking").Precheck(_h).Ok);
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
        NginxDump(RulesLoaded + DashboardSite);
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

    [Fact]
    public void Waf_rollback_that_fails_the_test_puts_back_what_was_there()
    {
        _h.Files[WafConf] = Waf;
        var action = Action("waf-enable-blocking");
        Assert.True(action.Apply(_h, Backup).Ok);
        var applied = _h.Files[WafConf];
        _h.Ran.Clear();
        _h.Commands["nginx -t"] = new CommandResult(1, "nginx: [emerg] modsecurity rules");

        Assert.False(action.Rollback(_h, Backup).Ok);

        Assert.Equal(applied, _h.Files[WafConf]);
        Assert.Equal(["nginx -t"], _h.Ran);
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

    // ---- torn writes ----

    [Theory]
    [InlineData("nginx-modern-tls", NginxConf)]
    [InlineData("waf-enable-blocking", WafConf)]
    [InlineData("enable-auto-updates", AutoUpgrades)]
    public void Torn_apply_write_puts_the_original_back(string id, string target)
    {
        _h.Files[NginxConf] = UbuntuNginx;
        _h.Files[WafConf] = Waf;
        _h.Files[AutoUpgrades] = "APT::Periodic::Unattended-Upgrade \"0\";\n";
        var original = _h.Files[target];

        var r = Action(id).Apply(new TornWrites(_h, target), Backup);

        Assert.False(r.Ok);
        Assert.Contains("rimesso il contenuto precedente", r.Detail);
        Assert.Equal(original, _h.Files[target]);
        Assert.Empty(_h.Ran);
    }

    [Fact]
    public void Torn_apply_write_keeps_the_file_when_the_saved_copy_is_unreadable()
    {
        // An earlier attempt left the marker, but the copy itself is gone: the put-back must not delete the file.
        _h.Files[WafConf] = Waf;
        _h.Files[Backup + "/main.conf.ok"] = "";

        var r = Action("waf-enable-blocking").Apply(new TornWrites(_h, WafConf), Backup);

        Assert.False(r.Ok);
        Assert.Equal(Waf, _h.Files[WafConf]);
    }

    [Fact]
    public void Torn_apply_write_of_a_new_drop_in_deletes_it()
    {
        SshHost();

        var r = Action("ssh-disable-root-login").Apply(new TornWrites(_h, RootDropIn), Backup);

        Assert.False(r.Ok);
        Assert.False(_h.Files.ContainsKey(RootDropIn));
        Assert.Empty(_h.Ran);
    }

    [Fact]
    public void Torn_rollback_write_keeps_a_file_that_can_be_rolled_back_again()
    {
        _h.Files[NginxConf] = UbuntuNginx;
        var action = Action("nginx-modern-tls");
        Assert.True(action.Apply(_h, Backup).Ok);
        var applied = _h.Files[NginxConf];
        _h.Ran.Clear();

        var r = action.Rollback(new TornWrites(_h, NginxConf), Backup);

        Assert.False(r.Ok);
        Assert.Equal(applied, _h.Files[NginxConf]);
        Assert.Empty(_h.Ran);

        Assert.True(action.Rollback(_h, Backup).Ok);
        Assert.Equal(UbuntuNginx, _h.Files[NginxConf]);
    }

    [Fact]
    public void Torn_write_back_after_a_failed_test_falls_back_to_the_original()
    {
        _h.Files[NginxConf] = UbuntuNginx;
        var action = Action("nginx-modern-tls");
        Assert.True(action.Apply(_h, Backup).Ok);
        _h.Ran.Clear();
        _h.Commands["nginx -t"] = new CommandResult(1, "nginx: [emerg] unknown directive");

        // The restore itself goes through; the write-back of the applied content tears.
        var r = action.Rollback(new TornWrites(_h, NginxConf, skip: 1), Backup);

        Assert.False(r.Ok);
        Assert.Contains("rimessa in modo incompleto", r.Detail);
        Assert.Equal(UbuntuNginx, _h.Files[NginxConf]);
        Assert.Equal(["nginx -t"], _h.Ran);
    }

    // ---- registry ----

    [Fact]
    public void All_has_eight_actions_matching_catalogue()
    {
        var executable = FixCatalog.All.Where(a => !a.ManualOnly).Select(a => a.Id).Order(StringComparer.Ordinal).ToList();

        Assert.Equal(8, RemediationActions.All.Count);
        Assert.Equal(executable, RemediationActions.All.Keys.Order(StringComparer.Ordinal).ToList());
        Assert.All(RemediationActions.All, kv => Assert.Equal(kv.Key, kv.Value.Id));
        Assert.False(RemediationActions.All.ContainsKey("install-fail2ban"));
    }

    /// <summary>A host whose next write to one file (after <paramref name="skip"/> good ones) stores half the text and throws.</summary>
    private sealed class TornWrites(FakeHostSystem inner, string target, int skip = 0) : IHostSystem
    {
        private int _writes;
        public string? ReadFile(string path) => inner.ReadFile(path);
        public void WriteFile(string path, string content)
        {
            if (path == target && _writes++ == skip)
            {
                inner.WriteFile(path, content[..(content.Length / 2)]);
                throw new IOException("disco pieno a metà");
            }
            inner.WriteFile(path, content);
        }
        public bool DeleteFile(string path) => inner.DeleteFile(path);
        public bool Exists(string path) => inner.Exists(path);
        public IReadOnlyList<string> ListFiles(string directory) => inner.ListFiles(directory);
        public void CreateDirectory(string path) => inner.CreateDirectory(path);
        public CommandResult Run(string program, params string[] args) => inner.Run(program, args);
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
        public IReadOnlyList<string> ListFiles(string directory) => inner.ListFiles(directory);
        public void CreateDirectory(string path) => inner.CreateDirectory(path);
        public CommandResult Run(string program, params string[] args) => inner.Run(program, args);
    }
}

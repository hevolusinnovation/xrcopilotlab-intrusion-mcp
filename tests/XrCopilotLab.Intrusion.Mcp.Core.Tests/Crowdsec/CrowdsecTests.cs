using System.Text.RegularExpressions;
using XrCopilotLab.Intrusion.Mcp.Core.Analysis;
using XrCopilotLab.Intrusion.Mcp.Core.Crowdsec;
using XrCopilotLab.Intrusion.Mcp.Server.Crowdsec;
using Xunit;

namespace XrCopilotLab.Intrusion.Mcp.Core.Tests.Crowdsec;

/// <summary>
/// CrowdSec's bouncer and whitelist: the C# side (the whitelist, its command) and the promises the bash side
/// (guardians.sh, xrc-crowdsec, install.sh) keeps for it, read as text.
/// </summary>
public sealed class CrowdsecTests
{
    private static readonly string Guardians = File.ReadAllText(RepoFile("deploy", "linux", "guardians.sh"));
    private static readonly string Script = File.ReadAllText(RepoFile("deploy", "linux", "xrc-crowdsec"));
    private static readonly string Install = File.ReadAllText(RepoFile("deploy", "linux", "install.sh"));

    // ---- The whitelist ----

    [Fact]
    public void Whitelist_holds_trusted_sources_vpn_and_loopback_as_crowdsec_reads_them()
    {
        var yaml = CrowdsecWhitelist.Render(["203.0.113.10", "198.51.100.0/24", "2001:db8::/48", "192.168.77.20/24"],
            ["10.88.0.0/24", "fd12:3456:789a::/64"], out var skipped);

        Assert.Empty(skipped);
        Assert.Contains("name: xrcopilotlab/trusted\n", yaml);
        Assert.Contains("whitelist:\n  reason: ", yaml);
        var ip = Section(yaml, "ip");
        var cidr = Section(yaml, "cidr");
        Assert.Equal(["::1", "203.0.113.10"], ip);
        // A network written with host bits is the network that holds it, as the service reads it.
        Assert.Equal(["127.0.0.0/8", "198.51.100.0/24", "2001:db8::/48", "192.168.77.0/24", "10.88.0.0/24", "fd12:3456:789a::/64"], cidr);
    }

    [Fact]
    public void Whitelist_leaves_out_what_does_not_parse_and_never_a_network_wider_than_the_service_accepts()
    {
        var yaml = CrowdsecWhitelist.Render(["203.0.113.10", "0.0.0.0/0", "10.0.0.0/7", "2001:db8::/16", "not-an-ip", "203.0.113.10\"\n- 0.0.0.0/0"], [], out var skipped);

        Assert.Equal(["0.0.0.0/0", "10.0.0.0/7", "2001:db8::/16", "not-an-ip", "203.0.113.10\"\n- 0.0.0.0/0"], skipped);
        Assert.DoesNotContain("0.0.0.0", yaml);
        Assert.DoesNotContain("10.0.0.0/7", yaml);
        Assert.Single(Regex.Matches(yaml, "\"203\\.0\\.113\\.10\""));
    }

    [Fact]
    public void Whitelist_with_nothing_configured_still_holds_loopback()
    {
        var yaml = CrowdsecWhitelist.Render([], [], out _);
        Assert.Equal(["::1"], Section(yaml, "ip"));
        Assert.Equal(["127.0.0.0/8"], Section(yaml, "cidr"));
    }

    [Fact]
    public void Site_and_vpn_env_files_are_read_as_install_writes_them()
    {
        Assert.Equal(["203.0.113.10", "192.168.10.0/24"],
            CrowdsecWhitelist.TrustedFromSiteEnv(["Site__Title=Prova", "Site__TrustedSources__0=203.0.113.10", "Site__TrustedSources__1= 192.168.10.0/24 ", "Site__TrustedSources__2="]));
        Assert.Equal(["10.88.0.0/24"], CrowdsecWhitelist.VpnFromEnv(["WG_PORT=51820", "WG_SUBNET6=off"]));
        Assert.Equal(["10.77.0.0/24", "fd00:1::/64"], CrowdsecWhitelist.VpnFromEnv(["WG_SUBNET=10.77.0.0/24", "WG_SUBNET6=fd00:1::/64"]));
    }

    [Fact]
    public void Missing_names_the_trusted_sources_a_whitelist_lacks()
    {
        var yaml = CrowdsecWhitelist.Render(["203.0.113.10"], [], out _);
        Assert.Empty(CrowdsecWhitelist.Missing(["Site__TrustedSources__0=203.0.113.10"], yaml));
        Assert.Equal(["192.0.2.0/24"], CrowdsecWhitelist.Missing(["Site__TrustedSources__0=203.0.113.10", "Site__TrustedSources__1=192.0.2.0/24"], yaml));
    }

    [Fact]
    public void Router_lans_and_peer_endpoints_are_read_from_xrc_vpn_and_wg()
    {
        Assert.Equal(["192.168.10.0/24", "192.168.20.0/24"],
            CrowdsecWhitelist.PeersLan(["NAME=sede", "KIND=router", "LAN=192.168.10.0/24,192.168.20.0/24", "KEY=x"]));
        Assert.Empty(CrowdsecWhitelist.PeersLan(["NAME=telefono", "LAN="]));
        Assert.Equal(["203.0.113.7", "2001:db8::7"], CrowdsecWhitelist.Endpoints(
            ["aGVsbG8=\t203.0.113.7:51820", "d29ybGQ=\t[2001:db8::7]:4500", "Zm9v\t(none)", "garbage"]));
    }

    [Fact]
    public void Command_adds_router_lans_and_endpoints_and_lists_entries_one_per_line()
    {
        var dir = Directory.CreateTempSubdirectory("xrc-crowdsec-");
        try
        {
            var site = Path.Combine(dir.FullName, "site.env");
            var vpn = Path.Combine(dir.FullName, "vpn.env");
            var peers = Directory.CreateDirectory(Path.Combine(dir.FullName, "peers")).FullName;
            var endpoints = Path.Combine(dir.FullName, "endpoints");
            File.WriteAllLines(site, ["Site__TrustedSources__0=203.0.113.10"]);
            File.WriteAllLines(vpn, ["WG_SUBNET=10.88.0.0/24"]);
            File.WriteAllLines(Path.Combine(peers, "sede-ufficio"), ["KIND=router", "LAN=192.168.10.0/24"]);
            File.WriteAllLines(endpoints, ["a2V5\t198.51.100.20:51820"]);
            var output = new StringWriter();

            Assert.Equal(0, CrowdsecCommand.Run(["whitelist", "--site-env", site, "--vpn-env", vpn, "--peers-dir", peers, "--endpoints", endpoints, "--list"],
                output, TextWriter.Null));

            Assert.Equal(["127.0.0.0/8", "::1", "203.0.113.10", "10.88.0.0/24", "192.168.10.0/24", "198.51.100.20"],
                output.ToString().Split('\n', StringSplitOptions.RemoveEmptyEntries));
        }
        finally { dir.Delete(true); }
    }

    [Fact]
    public void Command_prints_the_whitelist_from_the_files_and_names_what_it_left_out()
    {
        var dir = Directory.CreateTempSubdirectory("xrc-crowdsec-");
        try
        {
            var site = Path.Combine(dir.FullName, "site.env");
            File.WriteAllLines(site, ["Site__TrustedSources__0=203.0.113.10", "Site__TrustedSources__1=bad"]);
            var output = new StringWriter();
            var error = new StringWriter();

            var code = CrowdsecCommand.Run(["whitelist", "--site-env", site, "--vpn-env", Path.Combine(dir.FullName, "none.env")], output, error);

            Assert.Equal(0, code);
            Assert.Contains("\"203.0.113.10\"", output.ToString());
            Assert.DoesNotContain("10.88.0.0", output.ToString()); // no vpn.env: no VPN
            Assert.Contains("'bad'", error.ToString());
            Assert.Equal(2, CrowdsecCommand.Run(["nope"], output, error));
            Assert.Equal(2, CrowdsecCommand.Run(["whitelist", "--site-env"], output, error));
        }
        finally { dir.Delete(true); }
    }

    // ---- The bouncer's configuration ----

    [Fact]
    public void Bouncer_never_blocks_what_the_toolkit_calls_a_scan()
    {
        var start = Guardians.IndexOf("# crowdsec-scan-markers: begin", StringComparison.Ordinal);
        var end = Guardians.IndexOf("# crowdsec-scan-markers: end", StringComparison.Ordinal);
        Assert.True(start >= 0 && end > start, "guardians.sh has no scan-marker block");
        var block = Guardians[start..end];
        Assert.Contains("scenarios_not_containing:", block);
        var inScript = Regex.Matches(block, @"^\s+- (\S+)\s*$", RegexOptions.Multiline).Select(m => m.Groups[1].Value).ToList();

        Assert.Equal(AttackCatalog.CrowdsecScanMarkers, inScript);
        // And the classifier really reads the same list.
        Assert.All(AttackCatalog.CrowdsecScanMarkers, m => Assert.False(AttackCatalog.CrowdsecPromotes("crowdsecurity/x-" + m + "-y")));
        Assert.True(AttackCatalog.CrowdsecPromotes("crowdsecurity/ssh-slow-bf"));
    }

    [Fact]
    public void Bouncer_watches_input_only_and_bans_only()
    {
        var body = Function("crowdsec_bouncer_config");
        Assert.Contains("mode: iptables", body);
        Assert.Matches(@"iptables_chains:\n  - INPUT\n[a-z]", body);
        Assert.Contains("origins: $origins", body);
        Assert.Contains("origins='[crowdsec, cscli, CAPI]'", body);
        Assert.Contains("[[ \"$1\" == off ]] && origins='[crowdsec, cscli]'", body);
        // The .local file: the package's own file keeps the API key it registered.
        Assert.Contains("CROWDSEC_BOUNCER_LOCAL=/etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml.local", Guardians);
        Assert.Contains("Written by xrcopilotlab-intrusion-mcp", body);
    }

    [Fact]
    public void Install_writes_the_mode_only_when_missing_and_only_as_off()
    {
        var body = Function("crowdsec_bouncer_install");
        var writes = body.Split('\n').Where(l => Regex.IsMatch(l, @">>?\s*""?\$CROWDSEC_CONF/bouncer-mode")).ToList();
        var write = Assert.Single(writes);
        Assert.Matches(@"\[\[ -f ""\$CROWDSEC_CONF/bouncer-mode"" \]\] \|\| printf 'off\\n' >", write);
        Assert.DoesNotContain("'on\\n'", Guardians);
    }

    [Fact]
    public void Reinstall_never_turns_an_approved_bouncer_off()
    {
        var body = Function("crowdsec_bouncer_install");
        var check = body.IndexOf("!= on ]]", StringComparison.Ordinal);
        var disable = body.IndexOf("systemctl disable --now \"$CROWDSEC_BOUNCER_UNIT\"", StringComparison.Ordinal);
        var kept = body.IndexOf("is on (an approved fix): kept", StringComparison.Ordinal);
        Assert.True(check >= 0 && disable > check && kept > disable, "the bouncer is disabled only when the mode is not on");
        Assert.Single(Regex.Matches(Guardians, @"systemctl disable --now ""\$CROWDSEC_BOUNCER_UNIT"""));
    }

    [Fact]
    public void The_package_never_starts_the_bouncer_with_its_default_configuration()
    {
        var body = Function("crowdsec_bouncer_install");
        int At(string text)
        {
            var i = body.IndexOf(text, StringComparison.Ordinal);
            Assert.True(i >= 0, text + " not found");
            return i;
        }
        var mode = At("printf 'off\\n' > \"$CROWDSEC_CONF/bouncer-mode\"");
        var config = At("crowdsec_bouncer_config \"$community\"");
        var dropin = At("cat > \"$CROWDSEC_BOUNCER_DROPIN\"");
        var record = At("managed_record \"$CROWDSEC_BOUNCER_DROPIN\"");
        var reload = At("systemctl daemon-reload");
        var install = At("apt_install_offline_safe \"$CROWDSEC_BOUNCER_PKG\"");
        var flagGone = At("rm -f \"$CROWDSEC_BOUNCER_FLAG\"");
        var disable = At("systemctl disable --now \"$CROWDSEC_BOUNCER_UNIT\"");
        var inactive = At("systemctl is-active --quiet \"$CROWDSEC_BOUNCER_UNIT\"");
        Assert.True(mode < config && config < dropin && dropin < record && record < reload && reload < install
                    && install < flagGone && flagGone < disable && disable < inactive,
            "mode, settings and the drop-in (recorded, loaded) before the package; then off, consent removed, checked inactive");
        Assert.Contains("[Unit]\nConditionPathExists=$CROWDSEC_BOUNCER_FLAG\nUNIT", body);
        Assert.Contains("CROWDSEC_BOUNCER_DROPIN=/etc/systemd/system/$CROWDSEC_BOUNCER_UNIT.service.d/xrcopilotlab.conf", Guardians);
        // Nothing writes policy-rc.d or masks for the bouncer any more: the drop-in is the gate.
        Assert.DoesNotContain("/usr/sbin/policy-rc.d", Guardians);
        Assert.DoesNotContain("systemctl mask", Guardians);
    }

    [Fact]
    public void The_drop_in_waits_for_the_file_xrc_crowdsec_writes()
    {
        var conf = Regex.Match(Guardians, @"^CROWDSEC_CONF=(\S+)$", RegexOptions.Multiline).Groups[1].Value;
        var flag = Regex.Match(Guardians, @"^CROWDSEC_BOUNCER_FLAG=\$CROWDSEC_CONF/(\S+)$", RegexOptions.Multiline).Groups[1].Value;
        var scriptConf = Regex.Match(Script, @"^CONF_DIR=(\S+)$", RegexOptions.Multiline).Groups[1].Value;
        var scriptFlag = Regex.Match(Script, @"^FLAG=\$CONF_DIR/(\S+)$", RegexOptions.Multiline).Groups[1].Value;
        Assert.Equal("/etc/xrcopilotlab-crowdsec", conf);
        Assert.Equal("bouncer-enabled", flag);
        Assert.Equal((conf, flag), (scriptConf, scriptFlag));
        Assert.Equal(XrCopilotLab.Intrusion.Mcp.Core.Remediation.Actions.CrowdsecBouncerAction.FlagFile, $"{conf}/{flag}");
        // The apply unit may write it.
        Assert.Contains("ReadWritePaths=$CROWDSEC_STATE $CROWDSEC_CONF ", Guardians);
    }

    [Fact]
    public void Apply_gives_the_consent_only_for_on_and_takes_it_first_for_off()
    {
        var apply = ScriptFunction("do_apply");
        var split = apply.IndexOf("\n  else\n", StringComparison.Ordinal);
        var on = apply[..split];
        var off = apply[split..];

        var removed = on.IndexOf("removed=\"$(remove_trusted_decisions)\"", StringComparison.Ordinal);
        var consent = on.IndexOf("install -m 0644 /dev/null \"$FLAG\"", StringComparison.Ordinal);
        var enable = on.IndexOf("systemctl enable \"$UNIT\"", StringComparison.Ordinal);
        Assert.True(removed > 0 && consent > removed && enable > consent, "consent after the trusted addresses are safe, before the start");
        Assert.Contains("rm -f \"$FLAG\"", on[..removed]); // a failed whitelist takes it away

        var gone = off.IndexOf("rm -f \"$FLAG\"", StringComparison.Ordinal);
        var stop = off.IndexOf("systemctl disable --now \"$UNIT\"", StringComparison.Ordinal);
        Assert.True(gone > 0 && stop > gone, "off: consent removed before the stop");
        Assert.DoesNotContain("\"$FLAG\"", off.Replace("rm -f \"$FLAG\"", ""));
        Assert.Contains("\"flag\":%s", Script);
    }

    [Fact]
    public void Systemctl_is_never_replaced_on_a_live_host()
    {
        // The swap refuses before any mv when systemd runs.
        var swap = Function("apt_install_without_systemctl");
        var guard = swap.IndexOf("if [[ -d /run/systemd/system ]]; then", StringComparison.Ordinal);
        var refuse = swap.IndexOf("return 1", StringComparison.Ordinal);
        var firstMv = swap.IndexOf("mv \"$sc\"", StringComparison.Ordinal);
        Assert.True(guard >= 0 && refuse > guard && firstMv > refuse, "the guard comes before the swap");
        // Its only caller takes it when systemd is not running.
        Assert.Contains("if [[ -d /run/systemd/system ]]; then apt_install \"$@\"; return; fi\n  apt_install_without_systemctl \"$@\"", Function("apt_install_offline_safe"));
        Assert.Single(Regex.Matches(Guardians, @"\bapt_install_without_systemctl ""\$@"""));
    }

    [Fact]
    public void A_bouncer_the_customer_installed_is_left_alone()
    {
        var body = Function("guardian_crowdsec");
        Assert.Contains("[[ ! -f \"$CROWDSEC_CONF/bouncer-mode\" ]] && { installed \"$CROWDSEC_BOUNCER_PKG\" || installed \"$CROWDSEC_BOUNCER_NFT\"; }", body);
        var customer = body.IndexOf("if [[ $customer -eq 1 ]]", StringComparison.Ordinal);
        var ours = body.IndexOf("crowdsec_bouncer_install || return 1", StringComparison.Ordinal);
        Assert.True(customer > 0 && ours > customer);
        Assert.Contains("return 0", body[customer..ours]);
        // Nor started or stopped at the end of the install, nor an iptables bouncer added next to an nftables one.
        Assert.Contains("[[ -f \"$CROWDSEC_CONF/bouncer-mode\" ]] || continue", Guardians);
        Assert.Contains("installed \"$CROWDSEC_BOUNCER_NFT\" && ! installed \"$CROWDSEC_BOUNCER_PKG\"", Function("crowdsec_bouncer_install"));
    }

    [Fact]
    public void The_community_blocklist_is_off_unless_asked()
    {
        var body = Function("crowdsec_bouncer_install");
        Assert.Contains("[[ \"$community\" == on ]] || community=off", body);
        Assert.Contains("off (default) or on", Guardians);
    }

    [Fact]
    public void Switching_on_refreshes_the_trusted_addresses_and_removes_old_decisions_first()
    {
        var apply = ScriptFunction("do_apply");
        var whitelist = apply.IndexOf("cmd_whitelist", StringComparison.Ordinal);
        var removed = apply.IndexOf("remove_trusted_decisions", StringComparison.Ordinal);
        var enable = apply.IndexOf("systemctl enable \"$UNIT\"", StringComparison.Ordinal);
        Assert.True(whitelist > 0 && removed > whitelist && enable > removed);
        var remove = ScriptFunction("remove_trusted_decisions");
        Assert.Contains("cscli decisions delete --range \"$entry\" --contained", remove);
        Assert.Contains("cscli decisions delete --ip \"$entry\"", remove);
        Assert.Contains("\"trustedDecisionsRemoved\":%s", Script);
        var wl = ScriptFunction("cmd_whitelist");
        Assert.Contains("cscli allowlists list", wl);
        Assert.Contains("cscli allowlists create \"$ALLOWLIST\"", wl);
        Assert.Contains("ALLOWLIST=xrcopilotlab-trusted", Script);
        Assert.Contains("wg show \"$VPN_IFACE\" endpoints", ScriptFunction("whitelist_args"));
    }

    [Fact]
    public void Switching_off_leaves_nothing_of_the_bouncer_in_the_firewall()
    {
        var apply = ScriptFunction("do_apply");
        var off = apply[apply.IndexOf("\n  else\n", StringComparison.Ordinal)..];
        Assert.Contains("rules_present; then remove_rules; fi", off);
        Assert.Contains("[[ $active == false && $rules == false ]]", off);
        var remove = ScriptFunction("remove_rules");
        Assert.Contains("for ipt in iptables ip6tables", remove);
        Assert.Contains("${line/#-A/-D}", remove);
        Assert.Contains("\"$ipt\" -X \"$chain\"", remove);
        Assert.Contains("ipset destroy \"$s\"", remove);
        Assert.Contains("ip6tables -S", ScriptFunction("rules_present"));
    }

    [Fact]
    public void Xrc_crowdsec_never_writes_the_mode_file()
    {
        var code = Script.Split('\n').Where(l => !l.TrimStart().StartsWith('#') && l.Contains("MODE_FILE", StringComparison.Ordinal)).ToList();
        Assert.NotEmpty(code);
        foreach (var line in code)
            Assert.DoesNotMatch(@">\s*""?\$MODE_FILE|\btee\b|\bmv\b.*MODE_FILE|\bsed\s+-i", line);
    }

    [Fact]
    public void Apply_unit_sees_the_host_firewall_and_is_not_started_at_boot()
    {
        var start = Guardians.IndexOf("cat > /etc/systemd/system/xrcopilotlab-crowdsec-bouncer-apply.service", StringComparison.Ordinal);
        var unit = Guardians[start..Guardians.IndexOf("\nUNIT\n", start, StringComparison.Ordinal)];
        Assert.Contains("Type=oneshot", unit);
        Assert.Contains("ExecStart=/usr/local/sbin/xrc-crowdsec apply", unit);
        Assert.Contains("ReadWritePaths=$CROWDSEC_STATE $CROWDSEC_CONF -/etc/crowdsec -/var/lib/crowdsec ", unit);
        Assert.DoesNotContain("PrivateNetwork", unit);
        Assert.DoesNotContain("[Install]", unit);
        Assert.Contains("managed_record /etc/systemd/system/xrcopilotlab-crowdsec-bouncer-apply.service", Guardians);
    }

    [Fact]
    public void State_json_carries_what_the_action_verifies()
    {
        Assert.Contains("\"mode\":\"%s\",\"flag\":%s,\"active\":%s,\"rules\":%s,\"blocked\":%s", Script);
        Assert.Contains("chmod 0644 \"$tmp\" && mv -f \"$tmp\" \"$STATE_JSON\"", Script);
        Assert.Contains("install -d -m 0755 \"$CROWDSEC_CONF\" \"$CROWDSEC_STATE\"", Guardians);
    }

    [Fact]
    public void Install_rewrites_the_whitelist_after_the_trusted_sources_with_the_installed_program()
    {
        var trusted = Install.IndexOf("grep -v '^Site__TrustedSources__'", StringComparison.Ordinal);
        var copy = Install.IndexOf("cp -r --remove-destination \"$HERE/bin/.\" \"$APP_DIR/\"", StringComparison.Ordinal);
        var whitelist = Install.IndexOf("crowdsec_whitelist || true", StringComparison.Ordinal);
        Assert.True(trusted > 0 && copy > 0 && whitelist > trusted && whitelist > copy);
        Assert.Contains("\"$HERE/xrc-crowdsec\" whitelist", Function("crowdsec_whitelist"));
        Assert.Contains("BIN=/opt/xrcopilotlab-intrusion-mcp/XrCopilotLab.Intrusion.Mcp.Server", Script);
        Assert.Contains("crowdsec whitelist --site-env \"$SITE_ENV\" --vpn-env \"$VPN_ENV\"", ScriptFunction("whitelist_args"));
        Assert.Contains("WHITELIST=" + CrowdsecWhitelist.FilePath, Script);
        Assert.Contains("systemctl reload crowdsec", ScriptFunction("cmd_whitelist"));
    }

    [Fact]
    public void Package_ships_the_bouncer_script()
    {
        var package = File.ReadAllText(RepoFile("deploy", "package.sh"));
        Assert.Contains("\"$HERE/deploy/linux/xrc-crowdsec\"", package);
        Assert.Contains("\"$DIST/xrc-crowdsec\"", package);
        Assert.Contains("install -m 0755 \"$HERE/xrc-crowdsec\" /usr/local/sbin/xrc-crowdsec", Guardians);
    }

    [Fact]
    public void Sandbox_lets_the_executor_write_the_mode_file()
    {
        Assert.Contains(XrCopilotLab.Intrusion.Mcp.Server.Remediation.RemediateCommand.SandboxProperties,
            p => p.StartsWith("ReadWritePaths=", StringComparison.Ordinal) && p.Contains(" -/etc/xrcopilotlab-crowdsec ", StringComparison.Ordinal));
        // An older xrc-remediate is updated by the crowdsec install, as by the egress filter's.
        Assert.Contains("grep -q -- '-/etc/xrcopilotlab-crowdsec' /usr/local/sbin/xrc-remediate", Function("guardian_crowdsec"));
    }

    // The items of the list under "  <name>:" in the whitelist, unquoted.
    private static List<string> Section(string yaml, string name)
    {
        var lines = yaml.Split('\n');
        var start = Array.IndexOf(lines, $"  {name}:");
        if (start < 0) return [];
        return lines.Skip(start + 1).TakeWhile(l => l.StartsWith("    - ", StringComparison.Ordinal)).Select(l => l[6..].Trim('"')).ToList();
    }

    private static string ScriptFunction(string name)
    {
        var start = Script.IndexOf(name + "() {", StringComparison.Ordinal);
        Assert.True(start >= 0, name + " not found in xrc-crowdsec");
        var end = Script.IndexOf("\n}\n", start, StringComparison.Ordinal);
        return Script[start..end];
    }

    private static string Function(string name)
    {
        var start = Guardians.IndexOf(name + "() {", StringComparison.Ordinal);
        Assert.True(start >= 0, name + " not found");
        var end = Guardians.IndexOf("\n}\n", start, StringComparison.Ordinal);
        return Guardians[start..end];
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

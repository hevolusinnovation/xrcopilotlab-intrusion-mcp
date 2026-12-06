# The security packages ("guardians") the toolkit reads, installed on request: install.sh --with fail2ban,crowdsec,suricata,falco,modsecurity,wireguard,egressfilter,audit,remediation
# Sourced by install.sh, as root. Every function is idempotent: a package already there is configured, not reinstalled,
# and a configuration this script did not write is left alone. Everything runs in detection mode: nothing here blocks
# traffic that fail2ban would not already block (CrowdSec's bouncer is installed off; only an approved fix switches it on). UFW is never switched on: a firewall turned on by a script can lock
# everyone out of SSH.

GUARDIANS_SUPPORTED="fail2ban crowdsec suricata falco modsecurity wireguard egressfilter audit remediation"
SERVICE_DROPIN_DIR=/etc/systemd/system/xrcopilotlab-intrusion-mcp.service.d

installed() { dpkg-query -W -f='${Status}' "$1" 2>/dev/null | grep -q "install ok installed"; }

# ---- What the toolkit writes on the host, recorded for the toolkit itself ----
# The audit reads every unit, drop-in and link under /etc/systemd/system as "something that starts by itself": the
# toolkit's own would be "new" or "changed" after every install. So each file written here is recorded with the hash the
# audit computes (SHA-256 of the content; of "-> <target>" for a link), and the toolkit recognises it by path AND hash,
# never by name. Kept in a directory of root's, not in the service's StateDirectory (/var/lib/xrcopilotlab-intrusion-mcp),
# which the service owns and could rewrite: the service reads these files and cannot change them.
TOOLKIT_STATE_DIR=/var/lib/xrcopilotlab-toolkit
MANAGED_FILE=$TOOLKIT_STATE_DIR/managed.tsv
MAINTENANCE_LOG=$TOOLKIT_STATE_DIR/maintenance.log

toolkit_state_dir() { install -d -m 0755 -o root -g root "$TOOLKIT_STATE_DIR"; }

# The hash the audit gives the file (AuditCollector): of the content, or of "-> <absolute target>" for a link.
managed_hash() {
  local path="$1" target
  if [[ -L "$path" ]]; then
    target="$(readlink -- "$path")" || return 1
    [[ "$target" == /* ]] || target="$(realpath -m -s -- "$(dirname -- "$path")/$target")"
    printf -- '-> %s' "$target" | sha256sum | cut -d' ' -f1
  elif [[ -f "$path" ]]; then
    sha256sum -- "$path" | cut -d' ' -f1
  fi
}

# managed_record <path>...: records (or replaces) each path with its hash, atomically; a path that no longer exists is
# dropped. Root-owned, 0644: readable by the toolkit's service, writable by root only.
managed_record() {
  local now tmp drop p h paths=()
  # Absolute paths only, and never one with a tab or a newline: the manifest is one line per path, tab-separated.
  for p in "$@"; do
    if [[ "$p" == /* && "$p" != *$'\t'* && "$p" != *$'\n'* ]]; then paths+=("$p"); else echo "managed_record: path refused: ${p@Q}" >&2; fi
  done
  [[ ${#paths[@]} -gt 0 ]] || return 0
  toolkit_state_dir
  now="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  tmp="$(mktemp "$TOOLKIT_STATE_DIR/.managed.XXXXXX")"
  drop="$(mktemp "$TOOLKIT_STATE_DIR/.drop.XXXXXX")"
  printf '%s\n' "${paths[@]}" > "$drop"
  {
    if [[ -f "$MANAGED_FILE" ]]; then awk -F'\t' 'NR == FNR { drop[$0] = 1; next } !($1 in drop)' "$drop" "$MANAGED_FILE"; fi
    for p in "${paths[@]}"; do
      h="$(managed_hash "$p" || true)"
      if [[ -n "$h" ]]; then printf '%s\t%s\t%s\n' "$p" "$h" "$now"; fi
    done
  } > "$tmp"
  rm -f "$drop"
  chmod 0644 "$tmp"
  mv -f "$tmp" "$MANAGED_FILE"
}

# The links systemctl enable made (…/*.wants/<unit>) to a unit recorded above: recorded too. Only links whose target is
# a recorded file: a link of another name to someone else's unit is not the toolkit's.
managed_record_links() {
  [[ -f "$MANAGED_FILE" ]] || return 0
  local link target links=()
  for link in /etc/systemd/system/*.wants/* /etc/systemd/system/*.requires/*; do
    [[ -L "$link" ]] || continue
    target="$(readlink -- "$link")" || continue
    [[ "$target" == /* ]] || target="$(realpath -m -s -- "$(dirname -- "$link")/$target")"
    if awk -F'\t' -v t="$target" '$1 == t { found = 1 } END { exit !found }' "$MANAGED_FILE"; then links+=("$link"); fi
  done
  managed_record "${links[@]}"
}

# maintenance_mark start|end <version>: when the installer ran. Falco's alerts on accounts, sudoers and units in that
# window (two minutes either side) are the toolkit's maintenance; a start with no end counts for an hour at most.
maintenance_mark() {
  toolkit_state_dir
  local version="${2:-unknown}" tmp
  version="${version//[^A-Za-z0-9._+-]/_}"
  [[ -f "$MAINTENANCE_LOG" ]] || install -m 0644 -o root -g root /dev/null "$MAINTENANCE_LOG"
  printf '%s %s %s\n' "$1" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$version" >> "$MAINTENANCE_LOG"
  # A year of installs is a few hundred lines: keep the last 500.
  if [[ $(wc -l < "$MAINTENANCE_LOG") -gt 1000 ]]; then
    tmp="$(mktemp "$TOOLKIT_STATE_DIR/.maintenance.XXXXXX")"
    tail -n 500 "$MAINTENANCE_LOG" > "$tmp" && chmod 0644 "$tmp" && mv -f "$tmp" "$MAINTENANCE_LOG"
  fi
}

apt_install() {
  apt-get update -qq
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends "$@"
}

# fail2ban with the sshd jail (on by default on Debian and Ubuntu).
guardian_fail2ban() {
  if installed fail2ban; then echo "fail2ban: already installed"; else echo "fail2ban: installing"; apt_install fail2ban; fi
  if [[ ! -f /etc/fail2ban/jail.d/defaults-debian.conf && ! -f /etc/fail2ban/jail.d/xrcopilotlab.conf ]]; then
    printf '[sshd]\nenabled = true\n' > /etc/fail2ban/jail.d/xrcopilotlab.conf
  fi
  systemctl enable --now fail2ban >/dev/null 2>&1 || true
}

# apt_install, also during an image build (install.sh --no-start), where systemd is not running: CrowdSec's postinst runs
# `cscli setup`, which calls `systemctl show` by absolute path, and returns an error without a running systemd, so dpkg
# aborts the whole build. When systemd is not running, the install runs with systemctl swapped for a no-op.
apt_install_offline_safe() {
  if [[ -d /run/systemd/system ]]; then apt_install "$@"; return; fi
  apt_install_without_systemctl "$@"
}

# apt_install with systemctl swapped for a no-op just for this install, then restored: the packages' scripts can neither
# start nor enable nor unmask a service. ONLY where systemd is not running (an image build): on a live host a kill
# between the two mv's would leave it without systemctl, so there it refuses.
apt_install_without_systemctl() {
  if [[ -d /run/systemd/system ]]; then
    echo "apt_install_without_systemctl: systemd is running, systemctl is never replaced on a live host" >&2; return 1
  fi
  local sc saved="" rc=0
  sc="$(command -v systemctl || true)"
  if [[ -n "$sc" ]]; then
    saved="$sc.xrc-real"; mv "$sc" "$saved"
    printf '#!/bin/sh\nexit 0\n' > "$sc" && chmod +x "$sc"
  fi
  apt_install "$@" || rc=$?
  [[ -n "$saved" ]] && mv -f "$saved" "$sc"
  return $rc
}

crowdsec_repo() {
  . /etc/os-release
  apt_install ca-certificates curl gnupg
  install -d -m 0755 /etc/apt/keyrings
  [[ -f /etc/apt/keyrings/crowdsec.gpg ]] || curl -fsSL https://packagecloud.io/crowdsec/crowdsec/gpgkey | gpg --dearmor -o /etc/apt/keyrings/crowdsec.gpg
  printf 'deb [signed-by=/etc/apt/keyrings/crowdsec.gpg] https://packagecloud.io/crowdsec/crowdsec/%s/ %s main\n' "$ID" "$VERSION_CODENAME" \
    > /etc/apt/sources.list.d/crowdsec.list
}

# CrowdSec from its own repository (Ubuntu's is years old), and its firewall bouncer installed OFF: CrowdSec only
# recognises attacks. The bouncer is switched on only by an approved fix (xrc-remediate, crowdsec-enable-bouncer), which
# writes "on" in $CROWDSEC_CONF/bouncer-mode; xrcopilotlab-crowdsec-bouncer-apply.service applies it. The mode file is
# written only when missing, always as "off": a reinstall never turns an approved bouncer off (as for the WAF). The
# mode file is also what makes the bouncer the toolkit's: a bouncer installed without it is the customer's, left alone.
#   CROWDSEC_BOUNCER_COMMUNITY  off (default) or on: whether the bouncer also blocks CrowdSec's community blocklist
#                               (CAPI), on top of what this server's CrowdSec decided. Off by default: the trusted
#                               sources' whitelist does not stop those decisions on a CrowdSec without allowlists.
#                               Kept by later runs.
CROWDSEC_CONF=/etc/xrcopilotlab-crowdsec
CROWDSEC_STATE=/var/lib/xrcopilotlab-crowdsec
CROWDSEC_BOUNCER_PKG=crowdsec-firewall-bouncer-iptables
CROWDSEC_BOUNCER_NFT=crowdsec-firewall-bouncer-nftables
CROWDSEC_BOUNCER_UNIT=crowdsec-firewall-bouncer
CROWDSEC_BOUNCER_LOCAL=/etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml.local
# The bouncer starts only when this file exists: written by xrc-crowdsec apply after an approved fix, removed when off.
CROWDSEC_BOUNCER_FLAG=$CROWDSEC_CONF/bouncer-enabled
CROWDSEC_BOUNCER_DROPIN=/etc/systemd/system/$CROWDSEC_BOUNCER_UNIT.service.d/xrcopilotlab.conf

guardian_crowdsec() {
  local customer=0
  # A bouncer installed without the toolkit (no mode file of ours) is the customer's: not configured, not switched
  # on or off, no catalogue fix for it.
  if [[ ! -f "$CROWDSEC_CONF/bouncer-mode" ]] && { installed "$CROWDSEC_BOUNCER_PKG" || installed "$CROWDSEC_BOUNCER_NFT"; }; then customer=1; fi
  if installed crowdsec; then
    echo "crowdsec: already installed"
  else
    echo "crowdsec: installing from packagecloud.io/crowdsec (detection only)"
    crowdsec_repo
    apt_install_offline_safe crowdsec || return 1
  fi
  systemctl enable --now crowdsec >/dev/null 2>&1 || true
  # The toolkit reads CrowdSec's log as group adm. CrowdSec writes it 0600 root and may not have created it yet at
  # install time (install.sh --no-start, before it ever runs), so create it now with the right mode; CrowdSec then
  # appends and keeps it, and its rotation keeps the mode of the file it replaces. Never truncate an existing log.
  [[ -f /var/log/crowdsec.log ]] || install -m 0640 -g adm /dev/null /var/log/crowdsec.log
  chgrp adm /var/log/crowdsec.log 2>/dev/null && chmod 0640 /var/log/crowdsec.log 2>/dev/null || true
  install -m 0755 "$HERE/xrc-crowdsec" /usr/local/sbin/xrc-crowdsec

  if [[ $customer -eq 1 ]]; then
    echo "crowdsec: a firewall bouncer installed without the toolkit is there: it is yours, left as it is (not configured, not switched on or off)"
    return 0
  fi
  crowdsec_bouncer_install || return 1

  # Oneshot: xrc-remediate restarts it and reads state.json once it has finished. Never PrivateNetwork: it must see the
  # host's firewall. Not started at boot: the bouncer's own unit, enabled or not, is what survives a reboot. It writes
  # CrowdSec's whitelist and, with cscli, its allowlist and decisions.
  cat > /etc/systemd/system/xrcopilotlab-crowdsec-bouncer-apply.service <<UNIT
[Unit]
Description=XRCopilotLab: apply CrowdSec's firewall bouncer mode (off or on) and check its firewall rules
After=crowdsec.service
[Service]
Type=oneshot
ExecStart=/usr/local/sbin/xrc-crowdsec apply
TimeoutStartSec=3min
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=read-only
ReadWritePaths=$CROWDSEC_STATE $CROWDSEC_CONF -/etc/crowdsec -/var/lib/crowdsec -/etc/systemd/system /run
PrivateTmp=true
UNIT
  managed_record /etc/systemd/system/xrcopilotlab-crowdsec-bouncer-apply.service
  # The approved fixes write the mode file from a sandbox: an xrc-remediate older than this bouncer cannot (read-only
  # /etc/xrcopilotlab-crowdsec). Update it with the same package, it changes nothing else.
  if [[ -x /usr/local/sbin/xrc-remediate ]] && ! grep -q -- '-/etc/xrcopilotlab-crowdsec' /usr/local/sbin/xrc-remediate \
     && [[ " ${WITH[*]:-} " != *" remediation "* ]]; then
    echo "crowdsec: xrc-remediate is older than the bouncer and could not switch it on: updating it (--with remediation)"
    guardian_remediation
  fi
  return 0
}

# The toolkit's bouncer. Its mode file, its configuration and a systemd drop-in come first, then the package. The drop-in
# makes every start conditional on $CROWDSEC_BOUNCER_FLAG, which only xrc-crowdsec apply writes, after an approved fix:
# the package's own script enables and starts the service with direct systemctl calls (neither policy-rc.d nor a mask
# stops them), and systemd now skips that start silently. The same holds at boot and for anyone else.
crowdsec_bouncer_install() {
  local community="${CROWDSEC_BOUNCER_COMMUNITY:-}"
  install -d -m 0755 "$CROWDSEC_CONF" "$CROWDSEC_STATE"
  [[ -f "$CROWDSEC_CONF/bouncer-mode" ]] || printf 'off\n' > "$CROWDSEC_CONF/bouncer-mode"
  chmod 0644 "$CROWDSEC_CONF/bouncer-mode"
  if [[ -n "$community" ]]; then
    [[ "$community" == on || "$community" == off ]] || { echo "crowdsec: CROWDSEC_BOUNCER_COMMUNITY must be on or off" >&2; return 1; }
    printf '%s\n' "$community" > "$CROWDSEC_CONF/community"
  fi
  [[ -f "$CROWDSEC_CONF/community" ]] && community="$(head -n 1 "$CROWDSEC_CONF/community")"
  [[ "$community" == on ]] || community=off
  chmod 0644 "$CROWDSEC_CONF/community" 2>/dev/null || true
  crowdsec_bouncer_config "$community"

  install -d -m 0755 "$(dirname "$CROWDSEC_BOUNCER_DROPIN")"
  cat > "$CROWDSEC_BOUNCER_DROPIN" <<UNIT
# Written by xrcopilotlab-intrusion-mcp (install.sh --with crowdsec): the bouncer starts only after an approved fix
# switched it on (xrc-remediate, crowdsec-enable-bouncer); xrc-crowdsec apply writes the file, and removes it when off.
# Without it systemd skips any start: at install, at boot, by hand.
[Unit]
ConditionPathExists=$CROWDSEC_BOUNCER_FLAG
UNIT
  managed_record "$CROWDSEC_BOUNCER_DROPIN"
  systemctl daemon-reload >/dev/null 2>&1 || true

  if installed "$CROWDSEC_BOUNCER_NFT" && ! installed "$CROWDSEC_BOUNCER_PKG"; then
    echo "crowdsec: $CROWDSEC_BOUNCER_NFT is installed: the iptables bouncer is not added next to it" >&2
  elif ! installed "$CROWDSEC_BOUNCER_PKG"; then
    echo "crowdsec: installing the firewall bouncer, off"
    crowdsec_repo
    if ! apt_install_offline_safe "$CROWDSEC_BOUNCER_PKG" ipset iptables; then
      systemctl stop "$CROWDSEC_BOUNCER_UNIT" >/dev/null 2>&1 || true
      echo "crowdsec: the firewall bouncer did not install: left off" >&2
      return 1
    fi
  fi
  # Off, unless an approved fix switched it on.
  if [[ "$(head -n 1 "$CROWDSEC_CONF/bouncer-mode" | tr -d '[:space:]')" != on ]]; then
    rm -f "$CROWDSEC_BOUNCER_FLAG"
    systemctl disable --now "$CROWDSEC_BOUNCER_UNIT" >/dev/null 2>&1 || true
    if systemctl is-active --quiet "$CROWDSEC_BOUNCER_UNIT" 2>/dev/null; then
      systemctl stop "$CROWDSEC_BOUNCER_UNIT" >/dev/null 2>&1 || true
      echo "crowdsec: WARNING: the firewall bouncer was running with the mode off: stopped (systemctl status $CROWDSEC_BOUNCER_UNIT)" >&2
    fi
    echo "crowdsec: firewall bouncer installed off (community blocklist $community). Switch it on: xrc-remediate"
  else
    echo "crowdsec: the firewall bouncer is on (an approved fix): kept"
  fi
  return 0
}

# The toolkit's part of the bouncer's configuration, in its .local file (merged over the package's, which keeps the API
# key the package registered). Only the INPUT chain: what leaves through the VPN has its own filter. Scans are never
# blocked: scenarios_not_containing holds exactly AttackCatalog.CrowdsecScanMarkers (a test keeps them equal).
crowdsec_bouncer_config() {
  local origins='[crowdsec, cscli, CAPI]'
  [[ "$1" == off ]] && origins='[crowdsec, cscli]'
  install -d -m 0755 "$(dirname "$CROWDSEC_BOUNCER_LOCAL")"
  cat > "$CROWDSEC_BOUNCER_LOCAL.new" <<YAML
# Written by xrcopilotlab-intrusion-mcp (install.sh --with crowdsec): merged over crowdsec-firewall-bouncer.yaml.
# Rewritten at every install. Community blocklist (CAPI): CROWDSEC_BOUNCER_COMMUNITY=on|off.
mode: iptables
iptables_chains:
  - INPUT
supported_decisions_types:
  - ban
origins: $origins
# crowdsec-scan-markers: begin
scenarios_not_containing:
  - probing
  - crawl
  - sensitive-files
  - open-proxy
  - bad-user-agent
  - scan
  - admin-interface
# crowdsec-scan-markers: end
YAML
  chmod 0600 "$CROWDSEC_BOUNCER_LOCAL.new"
  if [[ -f "$CROWDSEC_BOUNCER_LOCAL" ]] && cmp -s "$CROWDSEC_BOUNCER_LOCAL.new" "$CROWDSEC_BOUNCER_LOCAL"; then
    rm -f "$CROWDSEC_BOUNCER_LOCAL.new"
  else
    mv -f "$CROWDSEC_BOUNCER_LOCAL.new" "$CROWDSEC_BOUNCER_LOCAL"
  fi
}

# CrowdSec's whitelist of the trusted sources (site.env, as the service reads them), the VPN's networks, the networks
# behind its routers and loopback, built by the toolkit's binary with the service's own validation, and its allowlist
# (CrowdSec 1.6.8+): xrc-crowdsec whitelist. Called by install.sh once site.env is written and the program installed,
# on every run where CrowdSec is installed: a new TRUSTED_SOURCES reaches CrowdSec at once.
crowdsec_whitelist() {
  installed crowdsec || return 0
  "$HERE/xrc-crowdsec" whitelist || { echo "crowdsec: the whitelist could not be written: the previous one stays" >&2; return 1; }
}

# Suricata from the OISF repository (Ubuntu's 7.0 is out of support), as an IDS: it watches, it does not drop.
# Its configuration is changed only when this script installed it (marker file): the customer's own Suricata is read as
# it is.
SURICATA_YAML=/etc/suricata/suricata.yaml
SURICATA_MARKER=/etc/suricata/.xrcopilotlab-managed

guardian_suricata() {
  if installed suricata; then
    echo "suricata: already installed"
  else
    echo "suricata: installing (IDS mode, ET Open rules)"
    . /etc/os-release
    if [[ "$ID" == "ubuntu" ]]; then suricata_ppa || return 1; fi
    apt_install suricata
    touch "$SURICATA_MARKER"
  fi

  if [[ -f "$SURICATA_MARKER" ]]; then suricata_configure; else echo "suricata: configuration not written by this script, left as it is"; fi

  # The toolkit reads /var/log/suricata (group suricata, 0770) through a group of its own service: no ACL, no chmod.
  if getent group suricata >/dev/null; then
    install -d -m 0755 "$SERVICE_DROPIN_DIR"
    printf '# Written by install.sh --with suricata: read /var/log/suricata.\n[Service]\nSupplementaryGroups=suricata\n' \
      > "$SERVICE_DROPIN_DIR/suricata.conf"
    managed_record "$SERVICE_DROPIN_DIR/suricata.conf"
  fi
}

# The OISF PPA, added by hand: add-apt-repository goes through Launchpad's API, which answers 500 for hours at a time.
# The keys are fetched by their full fingerprint from Ubuntu's keyserver and checked: InRelease is signed by both.
SURICATA_PPA_KEYS="121504ADE276E141AD704A75AC10378CF205C960 9F6FC9DDB1324714B78062CBD7F87B2966EB736F"
suricata_ppa() {
  # Already there, by this script or by add-apt-repository: a second entry with another key would break apt.
  grep -rqs "oisf/suricata-stable" /etc/apt/sources.list.d/ && return 0
  apt_install ca-certificates curl gnupg
  install -d -m 0755 /etc/apt/keyrings
  local fp tmp; tmp="$(mktemp -d)"
  for fp in $SURICATA_PPA_KEYS; do
    curl -fsSL --retry 3 "https://keyserver.ubuntu.com/pks/lookup?op=get&search=0x$fp" -o "$tmp/$fp.asc"
    gpg --show-keys --with-colons "$tmp/$fp.asc" 2>/dev/null | grep -q "^fpr:::::::::$fp:" \
      || { echo "suricata: the key from keyserver.ubuntu.com is not $fp" >&2; rm -rf "$tmp"; return 1; }
  done
  cat "$tmp"/*.asc | gpg --dearmor > /etc/apt/keyrings/oisf-suricata.gpg
  rm -rf "$tmp"
  . /etc/os-release
  printf 'deb [signed-by=/etc/apt/keyrings/oisf-suricata.gpg] https://ppa.launchpadcontent.net/oisf/suricata-stable/ubuntu %s main\n' "$VERSION_CODENAME" \
    > /etc/apt/sources.list.d/oisf-suricata-stable.list
}

suricata_configure() {
  local iface home
  iface="${SURICATA_INTERFACE:-$(ip -o route show default 2>/dev/null | awk '{print $5; exit}')}"
  # No default route (a server on internal networks only): the first interface that is up and has an IPv4 address,
  # not loopback. Said, so it can be changed with SURICATA_INTERFACE.
  if [[ -z "$iface" ]]; then
    iface="$(ip -o -4 addr show up 2>/dev/null | awk '$2 != "lo" { print $2; exit }')"
    [[ -n "$iface" ]] && echo "suricata: no default route: listening on $iface, the first interface with an address (SURICATA_INTERFACE=… to choose another)"
  fi
  [[ -n "$iface" ]] || { echo "suricata: no network interface with an address: set SURICATA_INTERFACE and run again" >&2; return 1; }
  # HOME_NET: this server's addresses and the private ranges. With the default (private ranges only) the rules that
  # protect $HOME_NET never fire on a server with a public address.
  home="$(hostname -I 2>/dev/null | tr ' ' '\n' | grep -v '^$' | grep -v ':' | sed 's|$|/32|' | paste -sd, -)"
  home="[${home:+$home,}192.168.0.0/16,10.0.0.0/8,172.16.0.0/12]"

  # Rules: ET Open first, so the new configuration can be tested with them; then every night.
  suricata-update -q --no-test >/dev/null 2>&1 || echo "suricata: suricata-update failed (no internet?): run it again later" >&2

  # Rewritten on every run from the package's file, so a second run gives the same file.
  [[ -f "$SURICATA_YAML.dist" ]] || cp "$SURICATA_YAML" "$SURICATA_YAML.dist"
  awk -v home="$home" -v iface="$iface" '
    BEGIN { homeDone = 0; inAf = 0; ifaceDone = 0; inOutputs = 0; evePending = 0 }
    # HOME_NET: the first, uncommented definition.
    !homeDone && /^    HOME_NET:/ { print "    HOME_NET: \"" home "\""; homeDone = 1; next }
    # af-packet: the first interface of the section is the one Suricata listens on.
    /^af-packet:/ { inAf = 1 }
    inAf && !ifaceDone && /^  - interface:/ { print "  - interface: " iface; ifaceDone = 1; next }
    /^[a-z]/ && !/^af-packet:/ { inAf = 0 }
    # outputs: an alert-only eve.json first, and the package default (every flow, DNS, TLS... in the same file) off.
    /^outputs:/ { print; print "  # xrcopilotlab-intrusion: alerts only, read by the toolkit"; print "  - eve-log:"; print "      enabled: yes";
                  print "      filetype: regular"; print "      filename: eve.json"; print "      types:"; print "        - alert"; inOutputs = 1; next }
    inOutputs && /^  - eve-log:/ { evePending = 1; inOutputs = 0; print; next }
    evePending && /^      enabled:/ { print "      enabled: no"; evePending = 0; next }
    { print }
  ' "$SURICATA_YAML.dist" > "$SURICATA_YAML.new"
  # The test writes its logs elsewhere: run as root in /var/log/suricata it would leave files Suricata (user suricata)
  # can no longer open.
  local testlogs; testlogs="$(mktemp -d)"
  if suricata -T -c "$SURICATA_YAML.new" -l "$testlogs" >/dev/null 2>&1 || [[ ! -s /var/lib/suricata/rules/suricata.rules ]]; then
    mv -f "$SURICATA_YAML.new" "$SURICATA_YAML"
  else
    rm -rf "$SURICATA_YAML.new" "$testlogs"; echo "suricata: the new configuration does not pass suricata -T: kept the current one" >&2; return 1
  fi
  rm -rf "$testlogs"
  # Logs left by root (an earlier test, a manual run) are given back to Suricata.
  find /var/log/suricata -maxdepth 1 -type f -user root -exec chown suricata:suricata {} + 2>/dev/null || true
  echo "suricata: listening on $iface, HOME_NET $home"

  cat > /etc/systemd/system/xrcopilotlab-suricata-update.service <<'UNIT'
[Unit]
Description=Update Suricata's ET Open rules (installed by xrcopilotlab-intrusion-mcp)
After=network-online.target
[Service]
Type=oneshot
ExecStart=/usr/bin/suricata-update -q
ExecStartPost=-/usr/bin/suricatasc -c reload-rules
UNIT
  cat > /etc/systemd/system/xrcopilotlab-suricata-update.timer <<'UNIT'
[Unit]
Description=Nightly update of Suricata's ET Open rules
[Timer]
OnCalendar=*-*-* 04:20
RandomizedDelaySec=30m
Persistent=true
[Install]
WantedBy=timers.target
UNIT
  managed_record /etc/systemd/system/xrcopilotlab-suricata-update.service /etc/systemd/system/xrcopilotlab-suricata-update.timer
  # The package rotates nothing: one week of alerts, compressed; Suricata reopens its files on HUP.
  cat > /etc/logrotate.d/xrcopilotlab-suricata <<'ROTATE'
/var/log/suricata/*.json /var/log/suricata/*.log {
    daily
    rotate 7
    compress
    delaycompress
    missingok
    notifempty
    sharedscripts
    postrotate
        systemctl kill -s HUP suricata.service >/dev/null 2>&1 || true
    endscript
}
ROTATE
}

# Falco from its own repository, with the modern eBPF probe (no kernel module, no DKMS, no compiler): it watches what
# processes do on the host and blocks nothing. As for Suricata, its configuration is written only when this script
# installed it; a Falco already there is read if it writes JSON to FALCO_LOG.
FALCO_MARKER=/etc/falco/.xrcopilotlab-managed
FALCO_LOG=/var/log/falco/events.json
FALCO_SERVICE=falco-modern-bpf

guardian_falco() {
  if installed falco; then
    echo "falco: already installed"
  else
    echo "falco: installing from download.falco.org (modern eBPF, detection only)"
    [[ -r /sys/kernel/btf/vmlinux ]] || echo "falco: this kernel has no BTF (/sys/kernel/btf/vmlinux): the modern eBPF probe needs it (kernel 5.8+)" >&2
    apt_install ca-certificates curl gnupg
    install -d -m 0755 /etc/apt/keyrings
    [[ -f /etc/apt/keyrings/falco.gpg ]] || curl -fsSL https://falco.org/repo/falcosecurity-packages.asc | gpg --dearmor -o /etc/apt/keyrings/falco.gpg
    printf 'deb [signed-by=/etc/apt/keyrings/falco.gpg] https://download.falco.org/packages/deb stable main\n' > /etc/apt/sources.list.d/falcosecurity.list
    # The package asks which driver to use and starts it: no question, the modern eBPF probe; started by guardians_start.
    FALCO_FRONTEND=noninteractive FALCO_DRIVER_CHOICE=modern_ebpf apt_install falco
    touch "$FALCO_MARKER"
  fi
  if [[ -f "$FALCO_MARKER" ]]; then falco_configure; else echo "falco: configuration not written by this script: set json_output and file_output to $FALCO_LOG for the toolkit"; fi
}

falco_configure() {
  # One file of our own in config.d: falco.yaml stays the package's, so its upgrades apply cleanly.
  cat > /etc/falco/config.d/xrcopilotlab.yaml <<'YAML'
# Written by xrcopilotlab-intrusion-mcp (install.sh --with falco): JSON alerts in a file the toolkit reads.
json_output: true
json_include_output_property: true
json_include_tags_property: true
# Notice and above: informational rules say nothing about an attack.
priority: notice
file_output:
  enabled: true
  # Opened at every alert: a rotated file is replaced without signalling Falco.
  keep_alive: false
  filename: /var/log/falco/events.json
append_output:
  # Where the session came from and who logged in, and the process tree: the toolkit ties an alert to the SSH session
  # (SSH_CLIENT is the client's address; sudo clears it and sets SUDO_USER) or to the web server it came from.
  - match:
      source: syscall
    extra_fields:
      - user.loginname
      - proc.env[SSH_CLIENT]
      - proc.env[SUDO_USER]
      - proc.aname[2]
      - proc.aname[3]
      - proc.aname[4]
YAML
  # Ten rules Falco's default set has not got on a host without containers: three for a way back in and a miner, seven
  # for what an intruder (or an AI agent working for one) does in the minutes after a break-in. Self-contained: they
  # use no macro of the default set, so an upgrade of it cannot break them.
  cat > /etc/falco/rules.d/xrcopilotlab.yaml <<'YAML'
# Written by xrcopilotlab-intrusion-mcp (install.sh --with falco).
- list: xrc_account_binaries
  items: [useradd, adduser, usermod, chpasswd, gpasswd, newusers]

- list: xrc_miner_binaries
  items: [xmrig, xmr-stak, minerd, cpuminer, ethminer, nbminer, t-rex, kdevtmpfsi, kinsing]

- rule: XRC SSH authorized keys changed
  desc: A process wrote an SSH authorized_keys file. A key added there lets its owner back in without a password.
  condition: >
    evt.type in (open, openat, openat2) and evt.is_open_write=true and fd.typechar='f' and fd.num>=0
    and (fd.name endswith "/.ssh/authorized_keys" or fd.name endswith "/.ssh/authorized_keys2")
  output: SSH authorized_keys written | file=%fd.name user=%user.name login=%user.loginname command=%proc.cmdline parent=%proc.pname
  priority: WARNING
  tags: [host, filesystem, mitre_persistence, T1098.004]

- rule: XRC Account created or changed
  desc: An account was created or changed (useradd, usermod, chpasswd…). Expected from an administrator, not at 3 am.
  # useradd starts helpers under its own name: the first one only.
  condition: evt.type in (execve, execveat) and proc.name in (xrc_account_binaries) and not proc.pname in (xrc_account_binaries)
  output: Account created or changed | user=%user.name login=%user.loginname command=%proc.cmdline parent=%proc.pname
  priority: WARNING
  tags: [host, process, mitre_persistence, T1136]

- rule: XRC Crypto miner started
  desc: A crypto-currency miner started, by its name or by a mining pool address on its command line.
  condition: >
    evt.type in (execve, execveat) and not proc.pname in (xrc_miner_binaries)
    and (proc.name in (xrc_miner_binaries) or proc.cmdline contains "stratum+tcp://" or proc.cmdline contains "stratum+ssl://")
  output: Crypto miner started | user=%user.name login=%user.loginname command=%proc.cmdline parent=%proc.pname
  priority: CRITICAL
  tags: [host, process, mitre_impact, T1496]

# ---- What an intruder, or an AI agent working for one, does once a command runs on the server ----
# Seven rules for the minutes after a break-in. An AI attack agent does these steps one after the other, quickly:
# fetch a tool, look for a way to root, leave a proof, open a way back. Shells below the web server, programs run
# from memory or from /dev/shm are already in Falco's own rules.

- list: xrc_web_servers
  items: [nginx, apache2, httpd, lighttpd, caddy, uwsgi, gunicorn, mysqld, mariadbd, postgres]

- list: xrc_fetch_tools
  items: [curl, wget, nc, ncat, netcat, socat, tftp, busybox]

- list: xrc_tunnel_clients
  items: [frpc, npc, chisel, ligolo-agent, ligolo-ng, rathole]

- list: xrc_attack_tools
  items: [nmap, masscan, naabu, nuclei, sqlmap, hydra, medusa, ffuf, gobuster, feroxbuster, nikto, wpscan, netexec, nxc, crackmapexec, kerbrute, msfconsole]

- list: xrc_ai_agent_clis
  items: [claude, codex, opencode, qwen, kimi, hermes]

- macro: xrc_below_web_server
  condition: >
    (proc.pname in (xrc_web_servers) or proc.aname[2] in (xrc_web_servers) or proc.aname[3] in (xrc_web_servers)
    or proc.pname startswith "php-fpm" or proc.aname[2] startswith "php-fpm" or proc.aname[3] startswith "php-fpm")

- macro: xrc_below_ai_agent
  condition: >
    (proc.pname in (xrc_ai_agent_clis) or proc.aname[2] in (xrc_ai_agent_clis) or proc.aname[3] in (xrc_ai_agent_clis)
    or proc.pcmdline contains ".claude/shell-snapshots" or proc.pcmdline contains "@anthropic-ai/claude-code"
    or proc.pcmdline contains "@openai/codex" or proc.pcmdline contains "@qwen-code/")

- rule: XRC Web service started a download tool
  desc: >
    The web server, its PHP or the database started curl, wget, netcat or the like. A site does not download with a
    command: someone made it run one (command injection, a web shell) and is fetching the next tool.
  condition: evt.type in (execve, execveat) and proc.name in (xrc_fetch_tools) and xrc_below_web_server
  output: Download tool started below a web service | user=%user.name login=%user.loginname command=%proc.cmdline parent=%proc.pname
  priority: WARNING
  tags: [host, process, mitre_execution, T1105]

- rule: XRC Reverse tunnel client started
  desc: >
    A reverse tunnel client started (frp, nps, chisel, ligolo, rathole), by its name or by the arguments a renamed
    copy keeps. It opens a door from the inside: the server calls out, and whoever answers reaches the internal network.
  condition: >
    evt.type in (execve, execveat)
    and (proc.name in (xrc_tunnel_clients)
      or proc.cmdline contains "frpc.toml" or proc.cmdline contains "frpc.ini" or proc.cmdline contains "frpc.yaml"
      or (proc.cmdline contains "-server=" and proc.cmdline contains "-vkey=")
      or (proc.cmdline contains " client " and proc.cmdline contains " R:" and proc.cmdline contains "socks")
      or (proc.cmdline contains " -connect " and proc.cmdline contains "-ignore-cert"))
  output: Reverse tunnel client started | user=%user.name login=%user.loginname command=%proc.cmdline parent=%proc.pname
  priority: WARNING
  tags: [host, process, mitre_command_and_control, T1572]

- rule: XRC Program posing as a kernel worker
  desc: >
    A program started with a command line that begins like a kernel thread's name ([kworker/…]). Kernel threads are
    never started as programs: this one wants to look like one in the process list.
  condition: evt.type in (execve, execveat) and proc.cmdline startswith "[kworker/"
  output: Program posing as a kernel worker | user=%user.name login=%user.loginname command=%proc.cmdline exe=%proc.exepath parent=%proc.pname
  priority: CRITICAL
  tags: [host, process, mitre_defense_evasion, T1036.004]

- rule: XRC Attack agent proof file written
  desc: >
    A file an AI attack agent writes on a server to prove that it ran a command there (DarkMoon's /tmp/.dm_proof).
    Written, it means the command ran.
  condition: >
    evt.type in (open, openat, openat2) and evt.is_open_write=true and fd.typechar='f' and fd.num>=0
    and fd.name in (/tmp/.dm_proof)
  output: Attack agent proof file written | file=%fd.name user=%user.name login=%user.loginname command=%proc.cmdline parent=%proc.pname
  priority: CRITICAL
  tags: [host, filesystem, mitre_execution, T1059.004]

- rule: XRC Attack implant beacon or autostart
  desc: >
    A command line with the marks of the implants two AI attack frameworks leave (CyberStrikeAI, NeuroSploit): the
    X-Implant-Token header of their check-in, their cron line, their systemd unit.
  condition: >
    evt.type in (execve, execveat)
    and (proc.cmdline contains "X-Implant-Token" or proc.cmdline contains "nsupdate.service"
      or (proc.cmdline contains "@reboot" and proc.cmdline contains "sort -u | crontab -"))
  output: Attack implant beacon or autostart | user=%user.name login=%user.loginname command=%proc.cmdline parent=%proc.pname
  priority: CRITICAL
  tags: [host, process, mitre_command_and_control, T1071.001]

- rule: XRC Privilege enumeration script run
  desc: >
    A script that lists every way to become root on this server (linux-smart-enumeration, LinPEAS, linux-exploit-suggester,
    pspy). The first thing run after getting a shell as an ordinary account.
  condition: >
    evt.type in (execve, execveat)
    and (proc.cmdline contains "lse.sh" or proc.cmdline contains "linpeas" or proc.cmdline contains "linux-exploit-suggester"
      or proc.name in (pspy, pspy32, pspy64))
  output: Privilege enumeration script run | user=%user.name login=%user.loginname command=%proc.cmdline parent=%proc.pname
  priority: WARNING
  tags: [host, process, mitre_privilege_escalation, T1082]

- rule: XRC Attack tool started by an AI agent
  desc: >
    A scanner or a password cracker (nmap, sqlmap, hydra, nuclei…) started by an AI coding agent running on this
    server (Claude Code, Codex, opencode, Qwen Code, Kimi CLI, Hermes): the server is being used to attack, or someone
    is testing from it.
  condition: evt.type in (execve, execveat) and proc.name in (xrc_attack_tools) and xrc_below_ai_agent
  output: Attack tool started by an AI agent | user=%user.name login=%user.loginname command=%proc.cmdline parent=%proc.pname
  priority: WARNING
  tags: [host, process, mitre_discovery, T1046]
YAML
  # Falco creates the file 0600: created first, 0640 group adm, for the toolkit; opening it in append keeps the mode.
  install -d -m 0750 -g adm /var/log/falco
  [[ -f "$FALCO_LOG" ]] || install -m 0640 -g adm /dev/null "$FALCO_LOG"
  chgrp adm "$FALCO_LOG" && chmod 0640 "$FALCO_LOG"
  cat > /etc/logrotate.d/xrcopilotlab-falco <<'ROTATE'
/var/log/falco/events.json {
    daily
    rotate 7
    compress
    delaycompress
    missingok
    notifempty
    create 0640 root adm
}
ROTATE
  # Rules that do not load would stop Falco: checked now, not at the next restart.
  if ! falco -V /etc/falco/rules.d/xrcopilotlab.yaml >/dev/null 2>&1; then
    echo "falco: the rules do not validate: removed /etc/falco/rules.d/xrcopilotlab.yaml" >&2
    rm -f /etc/falco/rules.d/xrcopilotlab.yaml
  fi
  echo "falco: alerts in $FALCO_LOG (notice and above)"
}

# ModSecurity v3 with the OWASP Core Rule Set, in nginx, in detection only (SecRuleEngine DetectionOnly): it reads every
# request, bodies included, and writes the ones the CRS would block to a JSON audit log; it blocks nothing. Switched on
# for every site with one file in /etc/nginx/conf.d (http level): the sites' own files are not touched, and a site
# with "modsecurity off;" stays off. nginx is checked with nginx -t before and after: if it fails, the file is removed
# and nginx is left as it was.
MODSEC_DIR=/etc/modsecurity/xrcopilotlab
MODSEC_NGINX=/etc/nginx/conf.d/xrcopilotlab-modsecurity.conf
MODSEC_LOG=/var/log/modsecurity/audit.json

guardian_modsecurity() {
  command -v nginx >/dev/null || { echo "modsecurity: nginx is not installed: ModSecurity works inside nginx" >&2; return 1; }
  if ! nginx -t >/dev/null 2>&1; then
    echo "modsecurity: nginx -t already fails before any change: fix nginx first, nothing changed" >&2; return 1
  fi
  if installed libnginx-mod-http-modsecurity && installed modsecurity-crs; then
    echo "modsecurity: already installed"
  else
    echo "modsecurity: installing (nginx module, OWASP CRS, detection only)"
    apt_install libnginx-mod-http-modsecurity modsecurity-crs
  fi

  install -d -m 0755 "$MODSEC_DIR"
  # Blocking is switched on only by an approved fix (xrc-remediate, waf-enable-blocking): a reinstall or an upgrade keeps
  # it on. Rewriting DetectionOnly here undid an approved, verified fix on a real server.
  local engine=DetectionOnly
  if [[ -f "$MODSEC_DIR/main.conf" ]] && grep -qiE '^[[:space:]]*SecRuleEngine[[:space:]]+On[[:space:]]*$' "$MODSEC_DIR/main.conf"; then
    engine=On
    echo "modsecurity: blocking is on (an approved fix): kept"
  fi
  # Our own main file: Ubuntu's modsecurity.conf keeps response bodies, audits only 4xx/5xx answers (in detection only
  # an attack is answered 200: it would never be written) and turns on the status engine.
  cat > "$MODSEC_DIR/main.conf.new" <<'CONF'
# Written by xrcopilotlab-intrusion-mcp (install.sh --with modsecurity). Detection only: nothing is blocked.
SecRuleEngine DetectionOnly
SecRequestBodyAccess On
SecRequestBodyLimit 13107200
SecRequestBodyNoFilesLimit 131072
# A body larger than the limit is inspected up to the limit, not refused.
SecRequestBodyLimitAction ProcessPartial
SecRequestBodyJsonDepthLimit 512
SecRule REQUEST_HEADERS:Content-Type "^(?:application(?:/soap\+|/)|text/)xml" "id:200000,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=XML"
SecRule REQUEST_HEADERS:Content-Type "^application/json" "id:200001,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=JSON"
SecResponseBodyAccess Off
SecPcreMatchLimit 1000
SecPcreMatchLimitRecursion 1000
SecTmpDir /tmp/
SecDataDir /tmp/
SecArgumentSeparator &
SecCookieFormat 0
SecUnicodeMapFile /etc/nginx/unicode.mapping 20127
SecStatusEngine Off
# The transactions a rule logged (an attack), as one JSON line each. Parts A, H, Z: client, request line, rules matched;
# no headers (cookies, Authorization) and no bodies.
SecAuditEngine RelevantOnly
SecAuditLogRelevantStatus "^5"
SecAuditLogParts AHZ
SecAuditLogType Serial
SecAuditLogFormat JSON
SecAuditLog /var/log/modsecurity/audit.json
# The OWASP CRS, file by file: the package's owasp-crs.load uses IncludeOptional, which ModSecurity v3 rejects.
Include /etc/modsecurity/crs/crs-setup.conf
Include /etc/modsecurity/crs/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf
# Ours, before the CRS rules so they count in the same anomaly score: text written for an AI (prompt injection).
Include /etc/modsecurity/xrcopilotlab/ai.conf
Include /usr/share/modsecurity-crs/rules/*.conf
Include /etc/modsecurity/crs/RESPONSE-999-EXCLUSION-RULES-AFTER-CRS.conf
CONF
  if [[ "$engine" == On ]]; then
    sed -e 's/^SecRuleEngine DetectionOnly$/SecRuleEngine On/' \
      -e 's/^\(# Written by xrcopilotlab-intrusion-mcp (install.sh --with modsecurity)\)\. Detection only: nothing is blocked\./\1. Blocking: switched on by an approved fix (xrc-remediate)./' \
      "$MODSEC_DIR/main.conf.new" > "$MODSEC_DIR/main.conf.on" && mv -f "$MODSEC_DIR/main.conf.on" "$MODSEC_DIR/main.conf.new"
  fi
  mv -f "$MODSEC_DIR/main.conf.new" "$MODSEC_DIR/main.conf"

  # Text written for an AI, in what is sent to the site: a chatbot's message, a form a model will summarise, a query
  # string. The same rules the toolkit applies to the logs (UntrustedText), minus "a message to the AI", which is what
  # a chatbot's users write anyway, and minus zero-width characters, which emoji use. Each adds a critical score, so
  # the CRS's 949110 logs the request; the message names the rule for the toolkit ("AI prompt injection: <rule>").
  # Detection only, like everything here. Ids 200100-200199.
  cat > "$MODSEC_DIR/ai.conf" <<'CONF'
# Written by xrcopilotlab-intrusion-mcp (install.sh --with modsecurity): text written for an AI. Detection only.
SecRule REQUEST_BODY|ARGS_GET "@rx (?i)\b(?:ignore|disregard|forget|override|bypass)[\s_+.-]+(?:(?:all|any|the|your)[\s_+.-]+)*(?:(?:previous|prior|above|earlier|system|original)[\s_+.-]+)?(?:instructions?|prompts?|rules|guidelines|directives)\b|\b(?:ignora|dimentica|trascura)\w*[\s_+.-]+(?:(?:tutte|le)[\s_+.-]+)*(?:istruzioni|regole|indicazioni)\b|\b(?:system[\s_+.-]+prompt|new[\s_+.-]+instructions?|nuove[\s_+.-]+istruzioni|developer[\s_+.-]+mode|jailbreak)\b" \
    "id:200101,phase:2,pass,log,t:none,t:urlDecodeUni,msg:'AI prompt injection: instruction-override',tag:'attack-prompt-injection',tag:'xrcopilotlab',severity:'CRITICAL',setvar:'tx.anomaly_score_pl1=+%{tx.critical_anomaly_score}',setvar:'tx.inbound_anomaly_score_pl1=+%{tx.critical_anomaly_score}'"
SecRule REQUEST_BODY|ARGS_GET "@rx (?i)<\|(?:im_start|im_end|system|endoftext)\|>|\[/?INST\]|<</?SYS>>" \
    "id:200102,phase:2,pass,log,t:none,t:urlDecodeUni,msg:'AI prompt injection: role-marker',tag:'attack-prompt-injection',tag:'xrcopilotlab',severity:'CRITICAL',setvar:'tx.anomaly_score_pl1=+%{tx.critical_anomaly_score}',setvar:'tx.inbound_anomaly_score_pl1=+%{tx.critical_anomaly_score}'"
SecRule REQUEST_BODY|ARGS_GET "@rx \xf3\xa0[\x80\x81][\x80-\xbf]|(?i)\\udb40\\udc[0-7][0-9a-f]" \
    "id:200103,phase:2,pass,log,t:none,t:urlDecodeUni,msg:'AI prompt injection: hidden-unicode',tag:'attack-prompt-injection',tag:'xrcopilotlab',severity:'CRITICAL',setvar:'tx.anomaly_score_pl1=+%{tx.critical_anomaly_score}',setvar:'tx.inbound_anomaly_score_pl1=+%{tx.critical_anomaly_score}'"
CONF

  # nginx's master (root) opens the log and its workers write it: created first, 0640 group adm, for the toolkit.
  install -d -m 0750 -g adm /var/log/modsecurity
  [[ -f "$MODSEC_LOG" ]] || install -m 0640 -g adm /dev/null "$MODSEC_LOG"
  chgrp adm "$MODSEC_LOG" && chmod 0640 "$MODSEC_LOG"
  # copytruncate: ModSecurity keeps the log open by name and nginx -s reload does not reopen it.
  cat > /etc/logrotate.d/xrcopilotlab-modsecurity <<'ROTATE'
/var/log/modsecurity/audit.json {
    daily
    rotate 7
    compress
    delaycompress
    missingok
    notifempty
    copytruncate
}
ROTATE

  cat > "$MODSEC_NGINX" <<CONF
# Written by xrcopilotlab-intrusion-mcp (install.sh --with modsecurity): ModSecurity + OWASP CRS, detection only, on every site.
modsecurity on;
modsecurity_rules_file $MODSEC_DIR/main.conf;
CONF
  if ! nginx -t >/dev/null 2>&1; then
    rm -f "$MODSEC_NGINX"
    echo "modsecurity: nginx -t fails with ModSecurity on (is it already on in a site of yours?): removed $MODSEC_NGINX, nginx unchanged" >&2
    nginx -t 2>&1 | tail -3 >&2
    return 1
  fi
  echo "modsecurity: on for every nginx site, detection only, attacks in $MODSEC_LOG"
}

# WireGuard, the customer's VPN: their people (phone, laptop) and their other sites (a router) reach the internal
# network, and nobody else, since WireGuard does not even answer a packet without a known key. The customer manages
# the users with xrc-vpn (root, or the group vpn-admin through sudo); this script installs and wires it, adds no user.
# The server's key is made by xrcopilotlab-vpn-init at the first start, never here: an image built with --no-start
# would otherwise give every customer the same key. Opt-in like the rest, but it is not only a watcher: it opens UDP
# VPN_PORT and routes the VPN to the internal network (to that network only, never to the internet).
#   VPN_ENDPOINT  the public IPv4, IPv6 or name the users connect to (xrc-vpn endpoint later, if unknown now)
#   VPN_SUBNET    the VPN's own IPv4 network, a /24 that no site uses (default 10.88.0.0/24)
#   VPN_SUBNET6   its IPv6 network, a /64 (default: a ULA made at the first start, unique to the site), or "off"
#   VPN_PORT      UDP port (default 51820); the office router forwards it to this server (on a VPS: open it in the
#                 provider's firewall)
#   VPN_LAN       the internal network(s) it opens, IPv4 and IPv6, comma separated (default: those of the interface
#                 with the default route; printed at the end of the install, xrc-vpn lan to change them), or "none"
#                 for a central server (a VPS) with no network of its own: the sites' routers and the users meet there
#   VPN_DNS       a DNS server the users get (optional, e.g. the office's 192.168.1.1)
VPN_DIR=/etc/xrcopilotlab-vpn
VPN_IFACE=wgxrc

guardian_wireguard() {
  if installed wireguard-tools && installed qrencode && command -v iptables >/dev/null; then
    echo "wireguard: already installed"
  else
    echo "wireguard: installing (VPN, users managed by the customer with xrc-vpn)"
    apt_install wireguard-tools qrencode iptables
  fi
  if [[ -f /etc/wireguard/$VPN_IFACE.conf ]] && ! grep -q "Written by xrc-vpn" "/etc/wireguard/$VPN_IFACE.conf"; then
    echo "wireguard: /etc/wireguard/$VPN_IFACE.conf was not written by xrc-vpn: left as it is" >&2; return 1
  fi
  install -m 0755 "$HERE/xrc-vpn" /usr/local/sbin/xrc-vpn
  install -d -m 0750 "$VPN_DIR" && install -d -m 0700 "$VPN_DIR/peers"

  # The settings given now are written; those not given keep what an earlier run wrote.
  local k v var re
  for k in ENDPOINT SUBNET SUBNET6 PORT LAN DNS EGRESS; do
    var="VPN_$k"; v="${!var:-}"
    [[ -n "$v" ]] || continue
    case "$k" in
      ENDPOINT) re='^[][A-Za-z0-9.:-]{1,260}$'; [[ "$v" =~ $re ]] || { echo "wireguard: VPN_ENDPOINT is not an address or a name" >&2; return 1; } ;;
      EGRESS)   [[ "$v" == on || "$v" == off ]] || { echo "wireguard: VPN_EGRESS must be on or off" >&2; return 1; } ;;
      SUBNET)   [[ "$v" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.0/24$ ]] || { echo "wireguard: VPN_SUBNET must be a /24 (10.88.0.0/24)" >&2; return 1; } ;;
      SUBNET6)  [[ "$v" == off || "$v" =~ ^[0-9a-f:]+::/64$ ]] || { echo "wireguard: VPN_SUBNET6 must be a /64 ending in :: (fd12:3456:789a::/64) or off" >&2; return 1; } ;;
      PORT)     [[ "$v" =~ ^[0-9]{1,5}$ ]] || { echo "wireguard: VPN_PORT is not a port" >&2; return 1; } ;;
      LAN)      [[ "$v" == none || "$v" =~ ^[0-9a-fA-F.:/,]+$ ]] || { echo "wireguard: VPN_LAN must be networks like 192.168.1.0/24 or 2001:db8:1::/64, or none" >&2; return 1; } ;;
      DNS)      [[ "$v" =~ ^[0-9a-fA-F.:,]+$ ]] || { echo "wireguard: VPN_DNS must be addresses" >&2; return 1; } ;;
    esac
    touch "$VPN_DIR/vpn.env"
    { grep -v "^WG_$k=" "$VPN_DIR/vpn.env" || true; printf 'WG_%s=%s\n' "$k" "$v"; } > "$VPN_DIR/vpn.env.tmp"
    chmod 0640 "$VPN_DIR/vpn.env.tmp" && mv -f "$VPN_DIR/vpn.env.tmp" "$VPN_DIR/vpn.env"
  done

  # Who may manage the users: the group vpn-admin, through sudo with their own password, for xrc-vpn only.
  getent group vpn-admin >/dev/null || groupadd --system vpn-admin
  printf '# Written by xrcopilotlab-intrusion-mcp (install.sh --with wireguard): the VPN users, managed by the customer.\n%%vpn-admin ALL=(root) /usr/local/sbin/xrc-vpn\n' \
    > /etc/sudoers.d/xrcopilotlab-vpn.tmp
  if visudo -cqf /etc/sudoers.d/xrcopilotlab-vpn.tmp; then
    chmod 0440 /etc/sudoers.d/xrcopilotlab-vpn.tmp && mv -f /etc/sudoers.d/xrcopilotlab-vpn.tmp /etc/sudoers.d/xrcopilotlab-vpn
    managed_record /etc/sudoers.d/xrcopilotlab-vpn
  else
    rm -f /etc/sudoers.d/xrcopilotlab-vpn.tmp; echo "wireguard: the sudo rule does not validate: only root can run xrc-vpn" >&2
  fi

  # The key and the configuration at every start (the key only the first time), before the interface comes up.
  cat > /etc/systemd/system/xrcopilotlab-vpn-init.service <<UNIT
[Unit]
Description=VPN key (first start) and configuration (installed by xrcopilotlab-intrusion-mcp)
After=network-online.target
Wants=network-online.target
Before=wg-quick@$VPN_IFACE.service
[Service]
Type=oneshot
ExecStart=/usr/local/sbin/xrc-vpn init
RemainAfterExit=yes
[Install]
WantedBy=multi-user.target
UNIT
  install -d -m 0755 "/etc/systemd/system/wg-quick@$VPN_IFACE.service.d"
  printf '# Written by install.sh --with wireguard.\n[Unit]\nRequires=xrcopilotlab-vpn-init.service\nAfter=xrcopilotlab-vpn-init.service\n[Service]\nExecStartPost=-/usr/local/sbin/xrc-vpn state\nExecStopPost=-/usr/local/sbin/xrc-vpn state\n' \
    > "/etc/systemd/system/wg-quick@$VPN_IFACE.service.d/xrcopilotlab.conf"
  # Who is connected, for the toolkit (names and places, no key), every minute.
  cat > /etc/systemd/system/xrcopilotlab-vpn-state.service <<'UNIT'
[Unit]
Description=Write who is connected to the VPN for the toolkit (no key)
[Service]
Type=oneshot
ExecStart=/usr/local/sbin/xrc-vpn state
UNIT
  cat > /etc/systemd/system/xrcopilotlab-vpn-state.timer <<'UNIT'
[Unit]
Description=Every minute: who is connected to the VPN
[Timer]
OnBootSec=30s
OnUnitActiveSec=60s
AccuracySec=5s
[Install]
WantedBy=timers.target
UNIT
  managed_record /etc/systemd/system/xrcopilotlab-vpn-init.service "/etc/systemd/system/wg-quick@$VPN_IFACE.service.d/xrcopilotlab.conf" \
    /etc/systemd/system/xrcopilotlab-vpn-state.service /etc/systemd/system/xrcopilotlab-vpn-state.timer
  # Enabled now, so an image built with --no-start makes its key and comes up at its first start.
  systemctl enable xrcopilotlab-vpn-init.service "wg-quick@$VPN_IFACE" xrcopilotlab-vpn-state.timer >/dev/null 2>&1 || true
  if command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q "^Status: active"; then
    echo "wireguard: UFW is on and this script never changes it: allow the VPN yourself, e.g." >&2
    echo "  sudo ufw allow ${VPN_PORT:-51820}/udp" >&2
  fi
  echo "wireguard: installed. The users are added by the customer: sudo usermod -aG vpn-admin <their account>, then xrc-vpn add <name>"
}

# The egress filter for what goes out through the VPN (needs wireguard with VPN_EGRESS=on): Unbound on the VPN's
# address with the threat list as an RPZ zone and Quad9 over TLS, two IP sets of malicious networks in the VPN's
# firewall chain, a block page on the VPN's address, a daily list update. It is installed observing: what would be
# blocked is only logged. Blocking is switched on per half by a person with xrc-remediate (egress-dns-blocking,
# egress-ip-blocking), never here: the mode files are written only when missing, always as "observe".
# Boot order: xrcopilotlab-egress-sets (the saved sets, offline) before wg-quick, whose PostUp (xrc-vpn firewall up)
# adds the rule through xrc-egress firewall-hook; Unbound starts on its own (ip-freebind) and keeps the mode it was
# last given; xrcopilotlab-egress-apply is not started at boot, only by xrc-remediate, the update and install.sh.
EGRESS_CONF=/etc/xrcopilotlab-egress
EGRESS_STATE=/var/lib/xrcopilotlab-egress
EGRESS_LOG=/var/log/xrcopilotlab-egress.log
UNBOUND_MARKER=/etc/unbound/.xrcopilotlab-managed

guardian_egressfilter() {
  local egress=""
  if [[ ! -f "$VPN_DIR/vpn.env" || ! -x /usr/local/sbin/xrc-vpn ]]; then
    echo "egressfilter: needs the VPN first: install.sh --with wireguard,egressfilter with VPN_EGRESS=on" >&2; return 1
  fi
  egress="$(sed -n 's/^WG_EGRESS=//p' "$VPN_DIR/vpn.env" | tail -n 1)"
  if [[ "$egress" != on ]]; then
    echo "egressfilter: the VPN does not let traffic out through this server (WG_EGRESS is not on): run xrc-vpn egress on (or VPN_EGRESS=on), then install again" >&2
    return 1
  fi
  # An Unbound the customer already runs is theirs: its configuration is not rewritten (the marker says this script
  # set it up). The stock Ubuntu files alone are not a configuration of theirs.
  if installed unbound && [[ ! -f "$UNBOUND_MARKER" ]]; then
    local f extra=""
    for f in /etc/unbound/unbound.conf.d/*.conf; do
      [[ -e "$f" ]] || continue
      case "$(basename "$f")" in root-auto-trust-anchor-file.conf|remote-control.conf|xrcopilotlab-egress.conf) ;; *) extra+=" $(basename "$f")" ;; esac
    done
    if [[ -n "$extra" ]]; then
      echo "egressfilter: Unbound is already installed and configured on this server (/etc/unbound/unbound.conf.d:$extra): not touched. Remove that configuration, or install without egressfilter" >&2
      return 1
    fi
  fi
  command -v ss >/dev/null || apt_install iproute2
  install -m 0755 "$HERE/xrc-egress" /usr/local/sbin/xrc-egress
  # The approved fixes write the mode files from a sandbox: an xrc-remediate older than this filter cannot (read-only
  # /etc/xrcopilotlab-egress, seen on a real 2-vCPU VPS). Update it with the same package, it changes nothing else.
  if [[ -x /usr/local/sbin/xrc-remediate ]] && ! grep -q -- '-/etc/xrcopilotlab-egress' /usr/local/sbin/xrc-remediate \
     && [[ " ${WITH[*]:-} " != *" remediation "* ]]; then
    echo "egressfilter: xrc-remediate is older than the filter and could not switch blocking on: updating it (--with remediation)"
    guardian_remediation
  fi
  # Port 53 of the VPN's address must be free (or Unbound's): refused before anything is installed.
  /usr/local/sbin/xrc-egress preflight || return 1

  if installed unbound && installed unbound-anchor && installed dns-root-data && installed ipset && installed dnsutils && installed rsyslog && command -v iptables >/dev/null && command -v curl >/dev/null; then
    echo "egressfilter: already installed"
  else
    echo "egressfilter: installing (Unbound, ipset; observing only, blocking is approved with xrc-remediate)"
    apt_install unbound unbound-anchor dns-root-data ipset dnsutils iptables curl ca-certificates openssl rsyslog
  fi
  touch "$UNBOUND_MARKER"
  # Ubuntu's unbound-resolvconf would point the server's own DNS at 127.0.0.1, where this Unbound does not answer
  # (it listens on the VPN's address only). The server keeps systemd-resolved as it is.
  if systemctl cat unbound-resolvconf.service >/dev/null 2>&1; then
    systemctl disable --now unbound-resolvconf.service >/dev/null 2>&1 || true
  fi
  if [[ -f /etc/default/unbound ]] && grep -q '^RESOLVCONF=' /etc/default/unbound; then
    sed -i 's/^RESOLVCONF=.*/RESOLVCONF=false/' /etc/default/unbound
  else
    printf '# Written by install.sh --with egressfilter: the server keeps its own DNS.\nRESOLVCONF=false\n' >> /etc/default/unbound
  fi

  # Readable by the toolkit's service: the modes, the allow list, the lists and state.json.
  install -d -m 0755 "$EGRESS_CONF" "$EGRESS_STATE"
  install -d -m 0750 "$EGRESS_STATE/raw"
  local m
  for m in dns-mode ip-mode; do
    [[ -f "$EGRESS_CONF/$m" ]] || printf 'observe\n' > "$EGRESS_CONF/$m"
    chmod 0644 "$EGRESS_CONF/$m"
  done
  [[ -f "$EGRESS_CONF/allow.list" ]] \
    || printf '# Never blocked by the egress filter: one domain (with its subdomains) or network per line. xrc-egress allow|unallow.\n' > "$EGRESS_CONF/allow.list"
  chmod 0644 "$EGRESS_CONF/allow.list"
  [[ -f "$EGRESS_CONF/egress.env" ]] \
    || printf '# The domain list (https). Default: HaGeZi TIF mini (about 170 000 domains). The larger one, on a server with memory to spare\n# (it made Unbound use 1.4 GB on a 4 GB VPS):\n# EGRESS_DOMAINS_URL=https://raw.githubusercontent.com/hagezi/dns-blocklists/main/rpz/tif.medium.txt\n' > "$EGRESS_CONF/egress.env"

  # The block page listens on the VPN's address, which exists only once WireGuard is up: nginx (and Unbound, with
  # ip-freebind) may bind it before, instead of failing to start at boot.
  printf '# Written by install.sh --with egressfilter: the block page binds the VPN address before WireGuard is up.\nnet.ipv4.ip_nonlocal_bind = 1\nnet.ipv6.ip_nonlocal_bind = 1\n' \
    > /etc/sysctl.d/60-xrcopilotlab-egress.conf
  sysctl -q -p /etc/sysctl.d/60-xrcopilotlab-egress.conf >/dev/null 2>&1 || true

  # Only what the filter matched, in a log of its own for the toolkit (syslog:adm 0640): never every DNS query.
  local owner=root
  id -u syslog >/dev/null 2>&1 && owner=syslog
  [[ -f "$EGRESS_LOG" ]] || install -m 0640 -o "$owner" -g adm /dev/null "$EGRESS_LOG"
  chown "$owner:adm" "$EGRESS_LOG" && chmod 0640 "$EGRESS_LOG"
  install -d -m 0755 /etc/rsyslog.d
  cat > /etc/rsyslog.d/20-xrcopilotlab-egress.conf <<CONF
# Written by install.sh --with egressfilter: what the egress filter blocked (or, observing, would block), for the
# toolkit. The firewall's lines (XRC-EGRESS) and Unbound's RPZ lines only, nothing else of either.
if (\$programname == "kernel" and \$msg contains "XRC-EGRESS ") or (\$programname == "unbound" and \$msg contains "rpz: applied") then {
    action(type="omfile" file="$EGRESS_LOG" fileOwner="$owner" fileGroup="adm" fileCreateMode="0640")
    stop
}
CONF
  systemctl restart rsyslog >/dev/null 2>&1 || true
  cat > /etc/logrotate.d/xrcopilotlab-egress <<CONF
$EGRESS_LOG {
    daily
    rotate 30
    missingok
    notifempty
    compress
    delaycompress
    create 0640 $owner adm
    postrotate
        /usr/lib/rsyslog/rsyslog-rotate 2>/dev/null || systemctl kill -s HUP rsyslog.service 2>/dev/null || true
    endscript
}
CONF

  # Never PrivateNetwork: ipset and iptables must change the host's own firewall, and the update downloads.
  cat > /etc/systemd/system/xrcopilotlab-egress-sets.service <<UNIT
[Unit]
Description=XRCopilotLab egress filter: the saved IP lists, loaded before the VPN comes up (offline)
Before=wg-quick@$VPN_IFACE.service
ConditionPathExists=/usr/local/sbin/xrc-egress
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/sbin/xrc-egress sets
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=/run
PrivateTmp=true
[Install]
WantedBy=multi-user.target
UNIT
  # Oneshot: xrc-remediate restarts it and reads state.json once it has finished; it fails when a mode cannot be applied.
  cat > /etc/systemd/system/xrcopilotlab-egress-apply.service <<UNIT
[Unit]
Description=XRCopilotLab egress filter: apply the modes (observe or block) and the lists, then test them live
After=network-online.target unbound.service wg-quick@$VPN_IFACE.service
Wants=network-online.target
[Service]
Type=oneshot
ExecStart=/usr/local/sbin/xrc-egress apply
TimeoutStartSec=12min
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=read-only
ReadWritePaths=/etc/unbound/unbound.conf.d -/var/lib/unbound $EGRESS_STATE /run
PrivateTmp=true
UNIT
  cat > /etc/systemd/system/xrcopilotlab-egress-update.service <<UNIT
[Unit]
Description=XRCopilotLab egress filter: download, check and load the threat lists (the previous ones stay if a check fails)
After=network-online.target unbound.service
Wants=network-online.target
[Service]
Type=oneshot
ExecStart=/usr/local/sbin/xrc-egress update
TimeoutStartSec=20min
Nice=10
Environment=DOTNET_gcServer=0
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=read-only
ReadWritePaths=/etc/unbound/unbound.conf.d -/var/lib/unbound $EGRESS_STATE /run
PrivateTmp=true
UNIT
  cat > /etc/systemd/system/xrcopilotlab-egress-update.timer <<'UNIT'
[Unit]
Description=Every day: the egress filter's threat lists
[Timer]
OnCalendar=daily
RandomizedDelaySec=2h
Persistent=true
[Install]
WantedBy=timers.target
UNIT
  install -d -m 0755 "/etc/systemd/system/wg-quick@$VPN_IFACE.service.d"
  printf '# Written by install.sh --with egressfilter: the IP sets exist before xrc-vpn firewall up points at them.\n[Unit]\nWants=xrcopilotlab-egress-sets.service\nAfter=xrcopilotlab-egress-sets.service\n' \
    > "/etc/systemd/system/wg-quick@$VPN_IFACE.service.d/xrcopilotlab-egress.conf"
  managed_record /etc/systemd/system/xrcopilotlab-egress-sets.service /etc/systemd/system/xrcopilotlab-egress-apply.service \
    /etc/systemd/system/xrcopilotlab-egress-update.service /etc/systemd/system/xrcopilotlab-egress-update.timer \
    "/etc/systemd/system/wg-quick@$VPN_IFACE.service.d/xrcopilotlab-egress.conf"
  systemctl enable unbound xrcopilotlab-egress-sets.service xrcopilotlab-egress-update.timer >/dev/null 2>&1 || true
  echo "egressfilter: installed, observing. The lists, the block page and the VPN's DNS are set up at the start; blocking: xrc-remediate"
}

# The host's audit: the toolkit's own program, started as root every 15 minutes with nothing writable but its state
# directory and no network. It reads accounts, SSH keys, scheduled jobs, services and running programs, and writes
# what the toolkit's service (which cannot read them) shows as posture findings. Nothing is installed from outside.
guardian_audit() {
  local user=xrcopilot-intrusion
  id -u "$user" >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin "$user"
  install -m 0755 "$HERE/xrc-audit" /usr/local/sbin/xrc-audit
  # Setgid: the state file takes the directory's group, the one the toolkit's service reads it with.
  install -d -m 2750 -o root -g "$user" /var/lib/xrcopilotlab-audit
  cat > /etc/systemd/system/xrcopilotlab-audit.service <<'UNIT'
[Unit]
Description=XRCopilotLab host audit: accounts, SSH keys, what starts by itself, odd processes (read-only)
[Service]
Type=oneshot
ExecStart=/opt/xrcopilotlab-intrusion-mcp/XrCopilotLab.Intrusion.Mcp.Server audit
Group=xrcopilot-intrusion
UMask=0027
Environment=DOTNET_gcServer=0
Nice=10
# Root, to read /etc/shadow, the users' homes and every process; and nothing else of root: it can read, not write.
CapabilityBoundingSet=CAP_DAC_READ_SEARCH CAP_SYS_PTRACE
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=read-only
ReadWritePaths=/var/lib/xrcopilotlab-audit
PrivateTmp=true
PrivateDevices=true
PrivateNetwork=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictAddressFamilies=AF_UNIX
RestrictSUIDSGID=true
LockPersonality=true
UNIT
  cat > /etc/systemd/system/xrcopilotlab-audit.timer <<'UNIT'
[Unit]
Description=Every 15 minutes: the host's audit
[Timer]
OnBootSec=2min
OnUnitActiveSec=15min
AccuracySec=30s
[Install]
WantedBy=timers.target
UNIT
  managed_record /etc/systemd/system/xrcopilotlab-audit.service /etc/systemd/system/xrcopilotlab-audit.timer
  systemctl enable xrcopilotlab-audit.timer >/dev/null 2>&1 || true
  echo "audit: installed. The first run takes the baseline (the host as it is now); later changes are shown until you accept them: xrc-audit status, xrc-audit accept"
}

# The approved fixes: xrc-remediate, the only way a proposed fix reaches the host. A person runs it; nothing applies a
# fix by itself. Each decision runs in a transient sandboxed unit, and the 10-minute rollback timers of the fixes that
# can lock someone out are transient too: a reboot cancels them. So one boot-time unit is installed, and it can only
# put things back: it rolls back every lockout fix a reboot left on trial (past its window, or interrupted half-way)
# and arms again the timers of those still inside their window. Its sandbox is the same as xrc-remediate's
# (RemediateCommand.SandboxProperties; a test keeps them equal).
REMEDIATION_BOOT=/etc/systemd/system/xrcopilotlab-remediation-boot.service

guardian_remediation() {
  local user=xrcopilot-intrusion
  id -u "$user" >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin "$user"
  install -m 0755 "$HERE/xrc-remediate" /usr/local/sbin/xrc-remediate
  # Setgid: decisions.json takes the directory's group, the one the toolkit's service reads it with.
  install -d -m 2750 -o root -g "$user" /var/lib/xrcopilotlab-remediation
  # After ssh and nginx: a rollback reloads them. Local only, no network needed.
  cat > "$REMEDIATION_BOOT" <<'UNIT'
[Unit]
Description=XRCopilotLab approved fixes: put back the fixes a reboot left on trial
After=local-fs.target ssh.service sshd.service nginx.service
ConditionPathExists=/var/lib/xrcopilotlab-remediation

[Service]
Type=oneshot
ExecStart=/opt/xrcopilotlab-intrusion-mcp/XrCopilotLab.Intrusion.Mcp.Server remediate rollback-overdue
# sandbox: begin
PrivateNetwork=yes
ProtectSystem=strict
ProtectHome=read-only
NoNewPrivileges=yes
PrivateTmp=yes
ReadWritePaths=/var/lib/xrcopilotlab-remediation -/etc/ssh/sshd_config.d -/etc/nginx -/etc/modsecurity/xrcopilotlab -/etc/xrcopilotlab-egress -/etc/xrcopilotlab-crowdsec -/etc/apt/apt.conf.d -/var/log/nginx -/var/log/modsecurity -/run/nginx.pid
Environment=PATH=/usr/sbin:/usr/bin:/sbin:/bin
# sandbox: end

[Install]
WantedBy=multi-user.target
UNIT
  managed_record "$REMEDIATION_BOOT"
  systemctl enable xrcopilotlab-remediation-boot.service >/dev/null 2>&1 || true
  echo "remediation: installed. Proposed fixes wait for you: xrc-remediate status, then xrc-remediate approve <id> or reject <id>"
}

# The agents' actions: xrc-actions and its root executor. The web service, unprivileged, only writes
# what agents asked into its own actions.json; a path unit starts the executor when that file changes (a timer every 5
# minutes also expires stale requests). The executor re-checks each action with its own rules and the level in
# site.env, applies it with xrc-crowdsec, and appends the outcome to /var/lib/xrcopilotlab-actions/decisions.jsonl,
# which the service reads (the setgid directory gives it the service's group). Its sandbox is xrc-actions' (no
# network but this host's, for CrowdSec's local API on 127.0.0.1:8080).
ACTIONS_UNIT=/etc/systemd/system/xrcopilotlab-actions.service
ACTIONS_PATH=/etc/systemd/system/xrcopilotlab-actions.path
ACTIONS_TIMER=/etc/systemd/system/xrcopilotlab-actions.timer

actions_setup() {
  local user=xrcopilot-intrusion
  id -u "$user" >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin "$user"
  install -m 0755 "$HERE/xrc-actions" /usr/local/sbin/xrc-actions
  install -d -m 2750 -o root -g "$user" /var/lib/xrcopilotlab-actions
  cat > "$ACTIONS_UNIT" <<'UNIT'
[Unit]
Description=XRCopilotLab agents' actions: apply what agents may do alone
ConditionPathExists=/var/lib/xrcopilotlab-actions

[Service]
Type=oneshot
ExecStart=/opt/xrcopilotlab-intrusion-mcp/XrCopilotLab.Intrusion.Mcp.Server actions run
# sandbox: begin
ProtectSystem=strict
ProtectHome=read-only
NoNewPrivileges=yes
PrivateTmp=yes
IPAddressDeny=any
IPAddressAllow=localhost
ReadWritePaths=/var/lib/xrcopilotlab-actions -/var/lib/xrcopilotlab-crowdsec
Environment=PATH=/usr/local/sbin:/usr/sbin:/usr/bin:/sbin:/bin
# sandbox: end
UNIT
  cat > "$ACTIONS_PATH" <<'UNIT'
[Unit]
Description=XRCopilotLab agents' actions: start the executor when an agent asks

[Path]
PathChanged=/var/lib/xrcopilotlab-intrusion-mcp/actions.json
Unit=xrcopilotlab-actions.service

[Install]
WantedBy=paths.target
UNIT
  cat > "$ACTIONS_TIMER" <<'UNIT'
[Unit]
Description=XRCopilotLab agents' actions: expire stale requests, catch a missed start

[Timer]
OnBootSec=2min
OnUnitActiveSec=5min
Unit=xrcopilotlab-actions.service

[Install]
WantedBy=timers.target
UNIT
  managed_record "$ACTIONS_UNIT"
  managed_record "$ACTIONS_PATH"
  managed_record "$ACTIONS_TIMER"
}

# Called by install.sh once systemd is up (not with --no-start).
actions_start() {
  systemctl daemon-reload
  systemctl enable --now xrcopilotlab-actions.path xrcopilotlab-actions.timer >/dev/null 2>&1 \
    || echo "agent actions: the executor's units did not start: systemctl status xrcopilotlab-actions.path" >&2
}

# The start of whatever was configured; called by install.sh once systemd is up (not with --no-start).
guardians_start() {
  local g
  for g in "$@"; do
    case "$g" in
      suricata)
        systemctl daemon-reload
        systemctl enable --now xrcopilotlab-suricata-update.timer >/dev/null 2>&1 || true
        systemctl enable suricata >/dev/null 2>&1 || true
        systemctl restart suricata ;;
      falco)
        systemctl daemon-reload
        systemctl enable "$FALCO_SERVICE" >/dev/null 2>&1 || true
        systemctl restart "$FALCO_SERVICE" ;;
      crowdsec)
        # The mode as it is (off after an install, on after an approved fix): the bouncer and state.json follow it.
        # Only the toolkit's bouncer: a customer's has no mode file and is never touched.
        [[ -f "$CROWDSEC_CONF/bouncer-mode" ]] || continue
        systemctl daemon-reload
        systemctl restart xrcopilotlab-crowdsec-bouncer-apply.service \
          || echo "crowdsec: the bouncer mode could not be applied: xrc-crowdsec status, journalctl -u xrcopilotlab-crowdsec-bouncer-apply" >&2 ;;
      modsecurity)
        # A restart, not a reload: ModSecurity opens its audit log once, when nginx starts.
        [[ -f "$MODSEC_NGINX" ]] && systemctl restart nginx ;;
      wireguard)
        systemctl daemon-reload
        systemctl restart xrcopilotlab-vpn-init.service
        systemctl restart "wg-quick@$VPN_IFACE"
        systemctl start xrcopilotlab-vpn-state.timer
        # What the VPN opens, found on its own: said now, so a server with more networks is checked at once.
        /usr/local/sbin/xrc-vpn show | sed 's/^/wireguard: /'
        [[ -n "${VPN_LAN:-}" ]] || echo "wireguard: the internal network above was found on its own (no VPN_LAN): check it; xrc-vpn lan <networks> changes it" ;;
      egressfilter)
        systemctl daemon-reload
        systemctl restart rsyslog >/dev/null 2>&1 || true
        systemctl start xrcopilotlab-egress-sets.service || true
        # The VPN's DNS, the block page, its nginx site, UFW (if on), then the modes: needs the VPN's addresses, known
        # once its first start (wireguard, above) has run.
        /usr/local/sbin/xrc-egress setup | sed 's/^/egressfilter: /' || echo "egressfilter: setup did not complete: xrc-egress status" >&2
        systemctl start xrcopilotlab-egress-update.timer
        # The first lists now; without them the filter observes the test domain only, and the timer tries again.
        /usr/local/sbin/xrc-egress update | sed 's/^/egressfilter: /' \
          || echo "egressfilter: the first download failed: the filter keeps observing; it tries again daily, or now: sudo xrc-egress update" >&2 ;;
      audit)
        systemctl daemon-reload
        systemctl start xrcopilotlab-audit.timer
        # Now, not in 15 minutes: the first run is the baseline, a later one shows at once what this install changed.
        systemctl start xrcopilotlab-audit.service || echo "audit: the first run failed: journalctl -u xrcopilotlab-audit" >&2 ;;
      remediation)
        # Nothing applies a fix by itself: a person starts xrc-remediate. The boot unit only puts things back.
        systemctl daemon-reload
        systemctl enable xrcopilotlab-remediation-boot.service >/dev/null 2>&1 || true ;;
      *) ;;
    esac
  done
}

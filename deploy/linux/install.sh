#!/usr/bin/env bash
# Installs the intrusion MCP server on a Debian/Ubuntu host that already runs fail2ban.
# Run from the unpacked tarball, as root:  sudo ./install.sh
# The key is asked on the terminal (or read from INTRUSION_MCP_API_KEY, for an unattended install) and only its
# SHA-256 is stored; the clear key is the one to register in XRCopilotLab.
#
# Idempotent: running it again (the same version or a newer one) gives the same result as a first install. It keeps
# the key, the customer's appsettings.Production.json and the geolocation file, replaces the program and restarts the
# service. A second run with nothing changed changes nothing but the restart.
#   --no-start   install and enable the service without starting it (an image build, where systemd is not running yet)
#   --new-key    replace the stored key (asked again, or INTRUSION_MCP_API_KEY): the old key stops working; a
#                propose key stays
#   --propose-key
#                store (or replace) a second key, with the propose role: it may read and propose fixes, never decide
#                them (for Claude Desktop through mcp-remote). Asked on the terminal, or read from
#                INTRUSION_MCP_PROPOSE_KEY (which alone is enough, without the option); only its SHA-256 is stored
#   --act-key    optional: a separate key with the act role, when the actions should not go through the main key
#                (by default the main key may ask for them while AGENT_ACTIONS is not off). Asked on the terminal, or
#                read from INTRUSION_MCP_ACT_KEY (which alone is enough); only its SHA-256 is stored
#   --with fail2ban,crowdsec,suricata,falco,modsecurity,wireguard,egressfilter,audit,remediation
#                also install and configure these security packages (guardians.sh), idempotently, in detection mode;
#                wireguard is the customer's VPN (VPN_ENDPOINT, VPN_SUBNET, VPN_PORT, VPN_LAN, VPN_DNS: see guardians.sh),
#                whose users the customer adds with xrc-vpn; egressfilter filters what goes out through that VPN
#                (needs wireguard with VPN_EGRESS=on): a resolver with a threat list, malicious networks in the
#                firewall, a block page, observing until a person approves blocking with xrc-remediate: xrc-egress; audit is the toolkit's own look at the host itself, as
#                root and read-only (accounts, SSH keys, what starts by itself), against a baseline: xrc-audit;
#                remediation is xrc-remediate, with which a person on the host approves (or rejects) the fixes agents
#                and SOC analysts propose: only catalogue fixes, applied by fixed code, nothing applies a fix by itself
#                (a boot-time unit only puts back the lockout fixes a reboot left on trial)
#   --env-file FILE
#                read the settings below (and the keys, the dashboard's user and password, the VPN's, the alerts') from
#                a file of KEY=value lines, root's only (chmod 600): the way to give secrets without the command line or
#                the shell's history. See install.env.example. A variable already in the environment wins over the file
#   --no-dashboard
#                do not publish the monitoring page (dashboard.sh: nginx on port 8471, HTTPS, internal network only; the map
#                is public, the other tabs ask for DASHBOARD_USER and DASHBOARD_PASSWORD)
# The server's public address for XRCopilotLab, optional, from the environment (sudo -E or VAR=… sudo ./install.sh):
# written to /etc/xrcopilotlab-intrusion-mcp/site.env, kept by later runs that give none (remove the file to forget it).
#   PUBLIC_URL      the address XRCopilotLab uses, on the customer's domain, published by their nginx with TLS
#                   (https://guardiano.cliente.it/intrusion-mcp); without it, a test tunnel or none.
#   SITE_TITLE      the monitoring page's title (default: Hevolus Intrusion MCP), at most 60 characters
#   SITE_LOGO       an image file (svg, png, webp, jpg) for the page's logo: copied to /etc/xrcopilotlab-intrusion-mcp/
#   TRUSTED_SOURCES the addresses and networks the administrators work from, separated by spaces or commas: IPv4/IPv6
#                   addresses or CIDR networks (TRUSTED_SOURCES="203.0.113.10 10.88.0.0/24 192.168.10.0/24"). Never
#                   attackers, never on the map: their activity is shown apart as administration. TRUSTED_SOURCES=none
#                   forgets them. With CrowdSec installed they are also its whitelist
#                   (/etc/crowdsec/parsers/s02-enrich/xrcopilotlab-trusted.yaml, with the VPN's networks, the networks
#                   behind its routers and loopback; also an allowlist on CrowdSec 1.6.8+): CrowdSec takes no new
#                   decision against them, and switching the bouncer on removes the ones it had already taken.
#   CROWDSEC_BOUNCER_COMMUNITY
#                   off (default) or on, with --with crowdsec: whether CrowdSec's firewall bouncer, once switched on by
#                   an approved fix (xrc-remediate approve, crowdsec-enable-bouncer), also blocks the community blocklist
#   Each is kept by later runs that do not give it.
# Alerts on the phone (Telegram) for a new dangerous address, a COMPROMISED server or a new incident: off until
# sudo xrc-alerts telegram (asks the bot's token, hidden, and finds the chat); xrc-alerts test, status, off. Or, without
# asking, from the environment or the --env-file (written to /etc/xrcopilotlab-intrusion-mcp/alerts.env, 0640):
#   TELEGRAM_BOT_TOKEN  the bot's token (@BotFather), with TELEGRAM_CHAT_ID; TELEGRAM_BOT_TOKEN=none switches them off
#   TELEGRAM_CHAT_ID    the chat the alerts go to (a number; sudo xrc-alerts telegram finds it the first time)
#   ALERTS_LANGUAGE     it (default) or en
#   ALERTS_PAGE_URL     the monitoring page's address, added to each message (https://…), or none
# Investigations of an address (intrusion_investigate, the page's «Indaga»): passive public sources only, asked only for
# the address being investigated. Written to /etc/xrcopilotlab-intrusion-mcp/site.env (0640), kept by later runs:
#   INVESTIGATION_CROWDSEC_CTI_KEY, INVESTIGATION_ABUSEIPDB_KEY, INVESTIGATION_GREYNOISE_KEY
#                       the free keys of the reputation services (each receives the address); none removes one
#   INVESTIGATION_RDAP  on (default) or off: the internet registry (who owns the network, where abuse goes)
#   INVESTIGATION_REVERSE_DNS on (default) or off: the address's name
# What external agents may do alone after an investigation (intrusion_act, POST /api/actions; xrc-actions on the
# server). Written to site.env (0640), kept by later runs:
#   AGENT_ACTIONS       off (default): nothing; evidence: keep an attacker's original log lines; block: also ban ONE
#                       attacker address (targeted or dangerous, seen in the last 24 hours, never trusted) for at most
#                       7 days, and remove such a ban. Network bans, abuse and AbuseIPDB reports always wait for
#                       sudo xrc-actions approve. Each action an agent takes alone is said on Telegram with its undo.
#   AGENT_ACTIONS_MAX_PER_HOUR   at most this many actions an hour per key (default 20)
#   AGENT_ACTIONS_MAX_HOURS      the longest ban an agent may ask for, 1-168 (default 168)
#   AGENT_ACTIONS_ABUSE_SIGNATURE  who signs the abuse reports agents send (name, company, contact), or none
#                       While it is not off, the main key (the one XRCopilotLab already uses) may ask for them.
#   INTRUSION_MCP_ACT_KEY        optional: a separate key for the actions (act role), see --act-key
# Every run records, as root, when it ran and the files it wrote (/var/lib/xrcopilotlab-toolkit: maintenance.log,
# managed.tsv): the toolkit does not report its own units, nor Falco's alerts on its own accounts and sudoers rule, as an
# intruder's.
# The server's place on the map is found automatically from its public IP (geolocated); nothing to configure.
set -euo pipefail

START=1
NEW_KEY=0
PROPOSE_KEY=0
ACT_KEY=0
DASHBOARD=1
WITH=()
ENV_FILE_IN=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --no-start) START=0 ;;
    --new-key)  NEW_KEY=1 ;;
    --propose-key) PROPOSE_KEY=1 ;;
    --act-key) ACT_KEY=1 ;;
    --no-dashboard) DASHBOARD=0 ;;
    --env-file) [[ $# -ge 2 ]] || { echo "--env-file needs a file" >&2; exit 2; }; ENV_FILE_IN="$2"; shift ;;
    --env-file=*) ENV_FILE_IN="${1#--env-file=}" ;;
    --with)     [[ $# -ge 2 ]] || { echo "--with needs a list, e.g. --with fail2ban,suricata" >&2; exit 2; }; IFS=, read -ra WITH <<< "$2"; shift ;;
    --with=*)   IFS=, read -ra WITH <<< "${1#--with=}" ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
  shift
done

APP_DIR=/opt/xrcopilotlab-intrusion-mcp
ETC_DIR=/etc/xrcopilotlab-intrusion-mcp
SERVICE=xrcopilotlab-intrusion-mcp
UNIT=/etc/systemd/system/$SERVICE.service
USER_NAME=xrcopilot-intrusion
HERE="$(cd "$(dirname "$0")" && pwd)"
NEW_VERSION="$(cat "$HERE/VERSION" 2>/dev/null || echo unknown)"
OLD_VERSION="$(cat "$APP_DIR/VERSION" 2>/dev/null || true)"
[[ -z "$OLD_VERSION" && -f "$APP_DIR/XrCopilotLab.Intrusion.Mcp.Server" ]] && OLD_VERSION="an earlier version"

[[ $EUID -eq 0 ]] || { echo "run as root: sudo $0" >&2; exit 1; }

# --env-file: KEY=value lines, read as data (never run as a script), only the toolkit's own settings. A variable already
# in the environment wins. Errors name the line, never its value (it may be a key or a token).
ENV_KEYS_RE='^(INTRUSION_MCP_(API_KEY|API_KEY_HASH|PROPOSE_KEY|ACT_KEY)|PUBLIC_URL|SITE_(TITLE|LOGO)|TRUSTED_SOURCES|CROWDSEC_BOUNCER_COMMUNITY|DASHBOARD_(USER|PASSWORD|ALLOW|PORT)|VPN_[A-Z0-9_]+|SURICATA_INTERFACE|EGRESS_[A-Z0-9_]+|TELEGRAM_(BOT_TOKEN|CHAT_ID)|ALERTS_(LANGUAGE|PAGE_URL)|INVESTIGATION_(CROWDSEC_CTI_KEY|ABUSEIPDB_KEY|GREYNOISE_KEY|RDAP|REVERSE_DNS)|AGENT_ACTIONS(_MAX_PER_HOUR|_MAX_HOURS|_ABUSE_SIGNATURE)?)$'
load_env_file() {
  local file="$1" line key value n=0
  [[ -f "$file" && -r "$file" ]] || { echo "--env-file: $file not found" >&2; exit 2; }
  if [[ -n "$(find "$file" -perm /077 2>/dev/null)" ]]; then echo "--env-file: $file is readable by others: chmod 600 $file" >&2; exit 2; fi
  while IFS= read -r line || [[ -n "$line" ]]; do
    n=$((n + 1)); line="${line%$'\r'}"
    [[ "$line" =~ ^[[:space:]]*(#.*)?$ ]] && continue
    [[ "$line" =~ ^[[:space:]]*(export[[:space:]]+)?([A-Z][A-Z0-9_]*)=(.*)$ ]] || { echo "--env-file: line $n is not KEY=value" >&2; exit 2; }
    key="${BASH_REMATCH[2]}"; value="${BASH_REMATCH[3]}"
    [[ "$key" =~ $ENV_KEYS_RE ]] || { echo "--env-file: line $n: $key is not a setting of the toolkit" >&2; exit 2; }
    if [[ "$value" =~ ^\"(.*)\"$ || "$value" =~ ^\'(.*)\'$ ]]; then value="${BASH_REMATCH[1]}"; fi
    [[ -n "${!key+x}" ]] && continue
    printf -v "$key" '%s' "$value"
    export "${key?}"
  done < "$file"
  echo "settings: $file"
}
[[ -z "$ENV_FILE_IN" ]] || load_env_file "$ENV_FILE_IN"
# The bot's token goes to xrc-alerts only, never in the environment of the other programs this script runs.
TG_TOKEN="${TELEGRAM_BOT_TOKEN:-}"; export -n TELEGRAM_BOT_TOKEN 2>/dev/null || true; unset TELEGRAM_BOT_TOKEN
# shellcheck source=guardians.sh
. "$HERE/guardians.sh"
# shellcheck source=dashboard.sh
. "$HERE/dashboard.sh"
for g in "${WITH[@]}"; do
  [[ " $GUARDIANS_SUPPORTED " == *" $g "* ]] || { echo "--with: unknown package '$g' (supported: $GUARDIANS_SUPPORTED)" >&2; exit 2; }
done
# The egress filter builds on the VPN: always after wireguard, whatever the order given.
if [[ " ${WITH[*]} " == *" egressfilter "* ]]; then
  rest=(); for g in "${WITH[@]}"; do [[ "$g" == egressfilter ]] || rest+=("$g"); done
  WITH=("${rest[@]}" egressfilter)
fi

# A package for the wrong processor would replace a working install with one that cannot start: refuse it first.
PKG_RID="$(cat "$HERE/RID" 2>/dev/null || true)"
case "$(uname -m)" in x86_64) HOST_RID=linux-x64 ;; aarch64|arm64) HOST_RID=linux-arm64 ;; *) HOST_RID="$(uname -m)" ;; esac
[[ -z "$PKG_RID" || "$PKG_RID" == "$HOST_RID" ]] || { echo "this package is for $PKG_RID, this server is $HOST_RID: use the $HOST_RID package" >&2; exit 1; }

# The alerts' settings are checked before anything changes, too (the xrc-alerts of this package).
if [[ -n "$TG_TOKEN${TELEGRAM_CHAT_ID:-}${ALERTS_LANGUAGE:-}${ALERTS_PAGE_URL:-}" ]]; then
  TELEGRAM_BOT_TOKEN="$TG_TOKEN" bash "$HERE/xrc-alerts" from-env --check
fi

# The investigations' settings are checked before anything changes, too.
for v in INVESTIGATION_CROWDSEC_CTI_KEY INVESTIGATION_ABUSEIPDB_KEY INVESTIGATION_GREYNOISE_KEY; do
  [[ -z "${!v:-}" || "${!v}" == none || "${!v}" =~ ^[A-Za-z0-9._-]{8,200}$ ]] || { echo "$v: 8-200 letters, digits, . _ - (or none)" >&2; exit 2; }
done
for v in INVESTIGATION_RDAP INVESTIGATION_REVERSE_DNS; do
  [[ -z "${!v:-}" || "${!v}" =~ ^(on|off)$ ]] || { echo "$v: on or off" >&2; exit 2; }
done

# The agents' actions too: a typo must not leave them freer than intended.
[[ -z "${AGENT_ACTIONS:-}" || "$AGENT_ACTIONS" =~ ^(off|evidence|block)$ ]] || { echo "AGENT_ACTIONS: off, evidence or block" >&2; exit 2; }
[[ -z "${AGENT_ACTIONS_MAX_PER_HOUR:-}" || "$AGENT_ACTIONS_MAX_PER_HOUR" =~ ^[1-9][0-9]{0,2}$ ]] || { echo "AGENT_ACTIONS_MAX_PER_HOUR: 1 to 999" >&2; exit 2; }
if [[ -n "${AGENT_ACTIONS_MAX_HOURS:-}" ]]; then
  [[ "$AGENT_ACTIONS_MAX_HOURS" =~ ^[1-9][0-9]{0,2}$ ]] && (( AGENT_ACTIONS_MAX_HOURS <= 168 )) || { echo "AGENT_ACTIONS_MAX_HOURS: 1 to 168" >&2; exit 2; }
fi
[[ -z "${AGENT_ACTIONS_ABUSE_SIGNATURE:-}" || "$AGENT_ACTIONS_ABUSE_SIGNATURE" =~ ^[^[:cntrl:]]{1,200}$ ]] || { echo "AGENT_ACTIONS_ABUSE_SIGNATURE: one line, at most 200 characters" >&2; exit 2; }

# The trusted sources are checked before anything changes: a typo must not leave the office on the map as an attacker.
TRUSTED_LINES=()
valid_ipv4() {
  local o='(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])'
  [[ "$1" =~ ^$o\.$o\.$o\.$o$ ]]
}
# Eight groups of 1-4 hex digits, or fewer around a single "::"; the last two may be an IPv4 address (::ffff:1.2.3.4).
valid_ipv6() {
  local a="$1" groups=() n=8 g i
  [[ "$a" == *:* && "$a" != *:::* ]] || return 1
  [[ "${a//::/}" == "${a/::/}" ]] || return 1
  if [[ "$a" == *.* ]]; then valid_ipv4 "${a##*:}" || return 1; a="${a%:*}:0:0"; fi
  [[ "$a" =~ ^[0-9A-Fa-f:]+$ ]] || return 1
  if [[ "$a" == *::* ]]; then
    [[ "$a" == ::* ]] && a="0$a"
    [[ "$a" == *:: ]] && a="${a}0"
    IFS=: read -ra groups <<< "${a/::/:}"
    (( ${#groups[@]} <= 7 )) || return 1
  else
    IFS=: read -ra groups <<< "$a"
    (( ${#groups[@]} == n )) || return 1
  fi
  for i in "${!groups[@]}"; do g="${groups[$i]}"; [[ "$g" =~ ^[0-9A-Fa-f]{1,4}$ ]] || return 1; done
}
if [[ -n "${TRUSTED_SOURCES:-}" && "${TRUSTED_SOURCES,,}" != none ]]; then
  IFS=', ' read -ra trusted_list <<< "$TRUSTED_SOURCES"
  for src in "${trusted_list[@]}"; do
    [[ -n "$src" ]] || continue
    addr="${src%/*}"; prefix=""
    if [[ "$src" == */* ]]; then prefix="${src#*/}"; fi
    # The same rules as the service (TrustedNetworks): no network wider than a /8 (IPv4) or a /32 (IPv6), and an IPv4
    # address written as IPv6 (::ffff:203.0.113.10) alone, without a prefix.
    if valid_ipv4 "$addr"; then min=8; max=32
    elif valid_ipv6 "$addr"; then min=32; max=128
    else echo "TRUSTED_SOURCES: '$src' is not an IPv4 or IPv6 address or network (e.g. 203.0.113.10, 192.168.77.0/24, 2001:db8::/48)" >&2; exit 2
    fi
    if [[ "$src" == */* ]]; then
      if [[ "$addr" == *:* && ( "$addr" == *.* || "${addr,,}" == ::ffff:* ) ]]; then
        echo "TRUSTED_SOURCES: '$src': an IPv4 address written as IPv6 goes without a prefix" >&2; exit 2
      fi
      if ! [[ "$prefix" =~ ^[0-9]{1,3}$ ]] || (( 10#$prefix < min || 10#$prefix > max )); then
        echo "TRUSTED_SOURCES: '$src': the network prefix must be $min-$max (nothing wider than /$min)" >&2; exit 2
      fi
    fi
    TRUSTED_LINES+=("Site__TrustedSources__${#TRUSTED_LINES[@]}=$src")
  done
fi

if [[ -n "$OLD_VERSION" ]]; then echo "upgrading $OLD_VERSION -> $NEW_VERSION"; else echo "installing $NEW_VERSION"; fi

# From here on the host changes: the window in which Falco's alerts on accounts, sudoers and units are this install's,
# closed whatever happens (an install stopped half-way still writes its end). On the way out, the links systemctl enable
# made to the units recorded are recorded too.
maintenance_mark start "$NEW_VERSION"
trap 'managed_record_links || true; maintenance_mark end "$NEW_VERSION" || true' EXIT

# The binary is self-contained but uses the system's ICU (dates, country names): a minimal image may not have it.
if ! ldconfig -p | grep -q 'libicuuc\.so'; then
  echo "libicu not found: installing it" >&2
  apt-get update -qq
  ICU_PKG="$(apt-cache pkgnames libicu | grep -E '^libicu[0-9]+$' | sort -V | tail -1)"
  [[ -n "$ICU_PKG" ]] || { echo "no libicu package found: install ICU, then run this script again" >&2; exit 1; }
  apt-get install -y -qq --no-install-recommends "$ICU_PKG"
fi

# nginx first (the page and ModSecurity live in it), then the guardians: the service below then starts with their logs
# (and groups) in place.
[[ $DASHBOARD -eq 1 ]] && dashboard_nginx
for g in "${WITH[@]}"; do "guardian_$g"; done
command -v fail2ban-client >/dev/null || echo "warning: fail2ban is not installed (--with fail2ban): the server will only see sshd logins" >&2

id -u "$USER_NAME" >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin "$USER_NAME"

# The program: --remove-destination unlinks each file first, so a running service keeps its old copy until the
# restart below instead of failing with "Text file busy".
install -d -m 0755 "$APP_DIR" "$APP_DIR/geo"
cp -r --remove-destination "$HERE/bin/." "$APP_DIR/"
chmod 0755 "$APP_DIR/XrCopilotLab.Intrusion.Mcp.Server"
printf '%s\n' "$NEW_VERSION" > "$APP_DIR/VERSION"

# The production settings are the customer's once installed (allowed countries, log paths): never overwritten.
if [[ ! -f "$APP_DIR/appsettings.Production.json" ]]; then
  install -m 0644 "$HERE/appsettings.Production.json" "$APP_DIR/appsettings.Production.json"
elif ! cmp -s "$HERE/appsettings.Production.json" "$APP_DIR/appsettings.Production.json"; then
  install -m 0644 "$HERE/appsettings.Production.json" "$APP_DIR/appsettings.Production.json.new"
  echo "kept your appsettings.Production.json; this version's defaults are in appsettings.Production.json.new"
fi

install -d -m 0750 -g "$USER_NAME" "$ETC_DIR"
# Replaces the lines of $ETC_DIR/env that start with the prefix, keeping every other line (the other key).
set_key_lines() {
  local prefix="$1"; shift
  touch "$ETC_DIR/env"
  ( umask 027 && { grep -v "^$prefix" "$ETC_DIR/env" || true; [[ $# -eq 0 ]] || printf '%s\n' "$@"; } > "$ETC_DIR/env.tmp" )
  chgrp "$USER_NAME" "$ETC_DIR/env.tmp"
  mv -f "$ETC_DIR/env.tmp" "$ETC_DIR/env"
}
if [[ -f "$ETC_DIR/env" && $NEW_KEY -eq 0 ]]; then
  echo "key: kept the one already stored (--new-key to replace it)"
elif [[ $START -eq 1 || $NEW_KEY -eq 1 || -n "${INTRUSION_MCP_API_KEY:-}" ]]; then
  if [[ -n "${INTRUSION_MCP_API_KEY:-}" ]]; then KEY="$INTRUSION_MCP_API_KEY"; else read -rsp "API key XRCopilotLab will send (X-API-Key): " KEY; echo; fi
  [[ ${#KEY} -ge 24 ]] || { echo "the key must be at least 24 characters" >&2; exit 1; }
  HASH=$(printf '%s' "$KEY" | sha256sum | cut -d' ' -f1)
  set_key_lines 'ApiKeys__Hash=' "ApiKeys__Hash=$HASH"
  unset KEY
  echo "key: stored (its SHA-256 only)"
fi

# The propose key (ApiKeys:Keys:1, role propose): only on request, and only next to the main key.
if [[ $PROPOSE_KEY -eq 1 || -n "${INTRUSION_MCP_PROPOSE_KEY:-}" ]]; then
  grep -q '^ApiKeys__Hash=' "$ETC_DIR/env" 2>/dev/null \
    || { echo "the propose key needs the main key first: run install.sh once without --no-start, or give INTRUSION_MCP_API_KEY" >&2; exit 1; }
  if [[ -n "${INTRUSION_MCP_PROPOSE_KEY:-}" ]]; then PKEY="$INTRUSION_MCP_PROPOSE_KEY"; else read -rsp "Propose key (may propose fixes, never decide): " PKEY; echo; fi
  [[ ${#PKEY} -ge 24 ]] || { echo "the propose key must be at least 24 characters" >&2; exit 1; }
  set_key_lines 'ApiKeys__Keys__1__' 'ApiKeys__Keys__1__Id=propose' \
    "ApiKeys__Keys__1__Hash=$(printf '%s' "$PKEY" | sha256sum | cut -d' ' -f1)" 'ApiKeys__Keys__1__Roles__0=propose'
  unset PKEY
  echo "propose key: stored (its SHA-256 only)"
fi

# The act key (ApiKeys:Keys:2, role act): only on request, and only next to the main key.
if [[ $ACT_KEY -eq 1 || -n "${INTRUSION_MCP_ACT_KEY:-}" ]]; then
  grep -q '^ApiKeys__Hash=' "$ETC_DIR/env" 2>/dev/null \
    || { echo "the act key needs the main key first: run install.sh once without --no-start, or give INTRUSION_MCP_API_KEY" >&2; exit 1; }
  if [[ -n "${INTRUSION_MCP_ACT_KEY:-}" ]]; then AKEY="$INTRUSION_MCP_ACT_KEY"; else read -rsp "Act key (may ask for the agents' actions of AGENT_ACTIONS): " AKEY; echo; fi
  [[ ${#AKEY} -ge 24 ]] || { echo "the act key must be at least 24 characters" >&2; exit 1; }
  set_key_lines 'ApiKeys__Keys__2__' 'ApiKeys__Keys__2__Id=act' \
    "ApiKeys__Keys__2__Hash=$(printf '%s' "$AKEY" | sha256sum | cut -d' ' -f1)" 'ApiKeys__Keys__2__Roles__0=act'
  unset AKEY
  echo "act key: stored (its SHA-256 only)"
fi

# The public address for XRCopilotLab (Connection:PublicUrl), checked before the file is written. The server's place
# on the map is found automatically from its public IP, so there is nothing to set for it.
# Replaces the line of $ETC_DIR/site.env that starts with the prefix, keeping the others.
set_site_line() {
  touch "$ETC_DIR/site.env"
  ( umask 027 && { grep -v "^$1" "$ETC_DIR/site.env" || true; printf '%s\n' "$2"; } > "$ETC_DIR/site.env.tmp" )
  chgrp "$USER_NAME" "$ETC_DIR/site.env.tmp" && mv -f "$ETC_DIR/site.env.tmp" "$ETC_DIR/site.env"
}
if [[ -n "${PUBLIC_URL:-}" ]]; then
  [[ "$PUBLIC_URL" =~ ^https://[^[:space:]]+$ ]] || { echo "PUBLIC_URL must be https://…" >&2; exit 2; }
  set_site_line 'Connection__PublicUrl=' "Connection__PublicUrl=${PUBLIC_URL%/}"
  echo "public URL: ${PUBLIC_URL%/}"
fi
# The page's title and logo for this installation; without them, the product's own.
if [[ -n "${SITE_TITLE:-}" ]]; then
  [[ ${#SITE_TITLE} -le 60 && "$SITE_TITLE" != *$'\n'* ]] || { echo "SITE_TITLE: one line, at most 60 characters" >&2; exit 2; }
  set_site_line 'Site__Title=' "Site__Title=$SITE_TITLE"
  echo "page title: $SITE_TITLE"
fi
if [[ -n "${SITE_LOGO:-}" ]]; then
  [[ -f "$SITE_LOGO" ]] || { echo "SITE_LOGO: $SITE_LOGO not found" >&2; exit 2; }
  ext="${SITE_LOGO##*.}"; ext="${ext,,}"
  [[ "$ext" =~ ^(svg|png|webp|jpg|jpeg)$ ]] || { echo "SITE_LOGO must be svg, png, webp or jpg" >&2; exit 2; }
  rm -f "$ETC_DIR"/logo.*
  install -m 0640 -g "$USER_NAME" "$SITE_LOGO" "$ETC_DIR/logo.$ext"
  set_site_line 'Site__LogoFile=' "Site__LogoFile=$ETC_DIR/logo.$ext"
  echo "page logo: $ETC_DIR/logo.$ext"
fi
# The investigations (checked above). A key's value is never printed.
for pair in CROWDSEC_CTI_KEY:CrowdsecCtiKey ABUSEIPDB_KEY:AbuseIpDbKey GREYNOISE_KEY:GreyNoiseKey; do
  v="INVESTIGATION_${pair%%:*}"; setting="${pair#*:}"
  [[ -n "${!v:-}" ]] || continue
  if [[ "${!v}" == none ]]; then set_site_line "Investigation__$setting=" "Investigation__$setting="; echo "investigation: $setting removed"
  else set_site_line "Investigation__$setting=" "Investigation__$setting=${!v}"; echo "investigation: $setting set"
  fi
done
for pair in RDAP:Rdap REVERSE_DNS:ReverseDns; do
  v="INVESTIGATION_${pair%%:*}"; setting="${pair#*:}"
  [[ -n "${!v:-}" ]] || continue
  set_site_line "Investigation__$setting=" "Investigation__$setting=$([[ ${!v} == on ]] && echo true || echo false)"
  echo "investigation: $setting ${!v}"
done
# The agents' actions (checked above). The main key, the one XRCopilotLab already uses, may ask for them while the level
# is not off (ApiKeys__Roles__0=act): no second key. A separate act key (--act-key) stays possible.
if [[ -n "${AGENT_ACTIONS:-}" ]]; then
  set_site_line 'Actions__Level=' "Actions__Level=$AGENT_ACTIONS"; echo "agent actions: $AGENT_ACTIONS"
  if [[ -f "$ETC_DIR/env" ]]; then
    if [[ "$AGENT_ACTIONS" == off ]]; then set_key_lines 'ApiKeys__Roles__'; echo "agent actions: the main key reads only"
    else set_key_lines 'ApiKeys__Roles__' 'ApiKeys__Roles__0=act'; echo "agent actions: the main key may ask for them"; fi
  fi
fi
[[ -z "${AGENT_ACTIONS_MAX_PER_HOUR:-}" ]] || { set_site_line 'Actions__MaxPerHour=' "Actions__MaxPerHour=$AGENT_ACTIONS_MAX_PER_HOUR"; echo "agent actions: at most $AGENT_ACTIONS_MAX_PER_HOUR an hour"; }
[[ -z "${AGENT_ACTIONS_MAX_HOURS:-}" ]] || { set_site_line 'Actions__MaxHours=' "Actions__MaxHours=$AGENT_ACTIONS_MAX_HOURS"; echo "agent actions: bans up to $AGENT_ACTIONS_MAX_HOURS hours"; }
if [[ -n "${AGENT_ACTIONS_ABUSE_SIGNATURE:-}" ]]; then
  if [[ "$AGENT_ACTIONS_ABUSE_SIGNATURE" == none ]]; then set_site_line 'Actions__AbuseSignature=' 'Actions__AbuseSignature='
  else set_site_line 'Actions__AbuseSignature=' "Actions__AbuseSignature=$AGENT_ACTIONS_ABUSE_SIGNATURE"; fi
  echo "agent actions: abuse signature set"
fi
# The trusted sources (checked above): all the old lines go, the new ones (if any) take their place.
if [[ -n "${TRUSTED_SOURCES:-}" ]]; then
  touch "$ETC_DIR/site.env"
  ( umask 027 && { grep -v '^Site__TrustedSources__' "$ETC_DIR/site.env" || true; [[ ${#TRUSTED_LINES[@]} -eq 0 ]] || printf '%s\n' "${TRUSTED_LINES[@]}"; } \
      > "$ETC_DIR/site.env.tmp" )
  chgrp "$USER_NAME" "$ETC_DIR/site.env.tmp" && mv -f "$ETC_DIR/site.env.tmp" "$ETC_DIR/site.env"
  if [[ ${#TRUSTED_LINES[@]} -eq 0 ]]; then echo "trusted sources: none"; else echo "trusted sources: ${TRUSTED_LINES[*]#*=}"; fi
fi
[[ -f "$ETC_DIR/site.env" ]] && echo "site settings: $ETC_DIR/site.env"
# CrowdSec's whitelist follows the trusted sources just written (and the VPN's networks): rewritten on every run where
# CrowdSec is installed, by the program just installed (xrc-crowdsec whitelist), with the service's own checks.
crowdsec_whitelist || true

[[ $DASHBOARD -eq 1 ]] && dashboard_setup

# The alerts on the phone: the command is always there (it is small); they stay off until sudo xrc-alerts telegram.
# alerts.env, if there is one, is the customer's: kept, only its mode and owner put right.
install -m 0755 "$HERE/xrc-alerts" /usr/local/sbin/xrc-alerts
# The local geolocation databases (city and network owner): the command is always there; sudo xrc-geo update fetches them.
install -m 0755 "$HERE/xrc-geo" /usr/local/sbin/xrc-geo
# The agents' actions: the executor is always there and does nothing while AGENT_ACTIONS is off and no act key exists.
actions_setup
if [[ -f "$ETC_DIR/alerts.env" ]]; then chgrp "$USER_NAME" "$ETC_DIR/alerts.env" && chmod 0640 "$ETC_DIR/alerts.env"; echo "alerts: $ETC_DIR/alerts.env kept"; fi
# Given in the environment or the --env-file: written there now (checked above); the service starts below with them.
if [[ -n "$TG_TOKEN${TELEGRAM_CHAT_ID:-}${ALERTS_LANGUAGE:-}${ALERTS_PAGE_URL:-}" ]]; then
  TELEGRAM_BOT_TOKEN="$TG_TOKEN" /usr/local/sbin/xrc-alerts from-env
fi
unset TG_TOKEN

install -m 0644 "$HERE/$SERVICE.service" "$UNIT"
managed_record "$UNIT"
if [[ $START -eq 1 ]]; then
  guardians_start "${WITH[@]}"
  actions_start
  [[ $DASHBOARD -eq 1 ]] && dashboard_start
  systemctl daemon-reload
  systemctl enable "$SERVICE" >/dev/null 2>&1
  # restart, not start: on a second run the new program and unit must take over.
  systemctl restart "$SERVICE"
  # The address the service listens on, from the settings in use (a customer may have changed it).
  URL="$(grep -o '"Urls": *"[^"]*"' "$APP_DIR/appsettings.Production.json" | sed 's/.*"\(http[^"]*\)"$/\1/')"
  URL="${URL:-http://127.0.0.1:8470}"
  # With the geolocation databases (DB-IP City and ASN, millions of ranges) the service needs up to a minute or two on
  # a small VPS before it answers: wait up to 3 minutes, saying so, rather than call a slow start a failure.
  for i in $(seq 1 180); do
    if curl -fsS "$URL/healthz" >/dev/null 2>&1; then break; fi
    [[ $i -eq 10 ]] && echo "the service is starting (loading the geolocation databases): waiting up to 3 minutes…"
    sleep 1
  done
  curl -fsS "$URL/healthz" && echo || { echo "the service does not answer: journalctl -u $SERVICE -n 50" >&2; exit 1; }
else
  systemctl enable "$SERVICE"
  [[ $DASHBOARD -eq 1 ]] && systemctl enable nginx >/dev/null 2>&1
  systemctl enable xrcopilotlab-actions.path xrcopilotlab-actions.timer >/dev/null 2>&1 || true
  [[ -f "$ETC_DIR/env" ]] || echo "installed, not started: write $ETC_DIR/env (ApiKeys__Hash=<sha256 of the key>) before the first start"
fi

if [[ -n "${DASHBOARD_NEW_PASSWORD:-}" ]]; then
  echo
  echo "Monitoring page: https://<this server>:$DASHBOARD_PORT  (the map is public; the other tabs ask for these)"
  echo "  user: $DASHBOARD_USER  password: $DASHBOARD_NEW_PASSWORD"
  echo "The password is shown only now. To change it: DASHBOARD_USER=… DASHBOARD_PASSWORD=… sudo -E ./install.sh"
fi
[[ -n "$OLD_VERSION" ]] && { echo "upgraded to $NEW_VERSION"; exit 0; }
cat <<'EOF'

Installed. The server listens on 127.0.0.1:8470 only (not 8080: CrowdSec's local API is there): publish it through the nginx already on the host, with TLS,
and allow only XRCopilotLab's outbound addresses (and, for Claude Desktop through mcp-remote, your computer's), for example:

  location /intrusion-mcp/ {
      modsecurity off;                 # with --with modsecurity: don't inspect our own API
      allow <XRCopilotLab address>;
      deny  all;
      proxy_pass http://127.0.0.1:8470/;
      proxy_http_version 1.1;
      proxy_buffering off;
  }

Geolocation (optional): sudo xrc-geo update downloads DB-IP's "IP to City Lite" and "IP to ASN Lite" (who owns each
network) into /opt/xrcopilotlab-intrusion-mcp/geo/ (dbip-city-lite.csv.gz, dbip-asn-lite.csv.gz); run it monthly
(https://db-ip.com/db/lite.php, CC BY 4.0) and run: systemctl restart xrcopilotlab-intrusion-mcp
EOF

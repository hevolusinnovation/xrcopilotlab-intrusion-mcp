#!/usr/bin/env bash
# Prova a mano l'agente A2A del toolkit da un terminale, come farebbe un agente esterno.
#
#   tests/smoke/a2a-act.sh <url-base> card                    la scheda agente (con la chiave)
#   tests/smoke/a2a-act.sh <url-base> investigate <ip>        l'indagine; dice chi decide ogni azione
#   tests/smoke/a2a-act.sh <url-base> act <ip> [ore]          blocca l'indirizzo (block-address), 1 ora se non dici altro
#   tests/smoke/a2a-act.sh <url-base> get <act-id>            lo stato di un'azione
#
# <url-base> è l'indirizzo del toolkit senza /a2a, per esempio https://<server> o https://<server>/intrusion-mcp.
# La chiave principale la chiede senza mostrarla (o la prende da XRC_KEY): mai sulla riga di comando, mai nel repository.
# Il blocco scade da solo; per toglierlo prima, sul server: sudo xrc-actions undo <act-id>.
# Serve curl; jq se c'è rende le risposte leggibili.
set -euo pipefail

usage() { sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
[[ $# -ge 2 ]] || usage
BASE=${1%/}; CMD=$2; shift 2
[[ "$BASE" =~ ^https?:// ]] || { echo "url-base: serve http:// o https://" >&2; exit 2; }

KEY=${XRC_KEY:-}
if [[ -z "$KEY" ]]; then read -rsp "Chiave principale: " KEY; echo >&2; fi
[[ -n "$KEY" ]] || { echo "nessuna chiave" >&2; exit 2; }

pretty() { if command -v jq >/dev/null; then jq "${@:-.}"; else cat; echo; fi; }

# Una chiamata JSON-RPC; la chiave passa da stdin di curl (-H @-), così non compare nella lista dei processi.
rpc() {
  printf 'X-API-Key: %s\n' "$KEY" | curl -sS --fail-with-body -H @- -H 'Content-Type: application/json' \
    "$BASE/a2a" -d "$1"
}

send() { # skill, data JSON
  local mid="prova-$(date +%Y%m%d-%H%M%S)-$RANDOM"
  rpc '{"jsonrpc":"2.0","id":1,"method":"message/send","params":{"message":{"messageId":"'"$mid"'","role":"user","parts":[{"kind":"data","data":'"$2"'}]}}}'
}

ip_ok() { [[ "$1" =~ ^[0-9a-fA-F:.]+$ ]] || { echo "indirizzo non valido: $1" >&2; exit 2; }; }

case "$CMD" in
  card)
    printf 'X-API-Key: %s\n' "$KEY" | curl -sS --fail-with-body -H @- "$BASE/.well-known/agent-card.json" \
      | pretty '{name, url, version, skills: [.skills[].id]}' ;;
  investigate)
    [[ $# -eq 1 ]] || usage; ip_ok "$1"
    send investigate '{"skill":"investigate","ip":"'"$1"'"}' \
      | pretty '.result | {state: .status.state, actions: [.artifacts[]?.parts[]?.data.actions[]? | {action: .id, decidedBy, possible, why}]}' ;;
  act)
    [[ $# -ge 1 && $# -le 2 ]] || usage; ip_ok "$1"
    HOURS=${2:-1}; [[ "$HOURS" =~ ^[0-9]+$ && "$HOURS" -ge 1 && "$HOURS" -le 168 ]] || { echo "ore: da 1 a 168" >&2; exit 2; }
    OUT=$(send act '{"skill":"act","action":"block-address","target":"'"$1"'","hours":'"$HOURS"',"reason":"prova a mano da tests/smoke/a2a-act.sh"}')
    echo "$OUT" | pretty '.error // (.result | {id, state: .status.state, message: [.status.message.parts[]?.text?]})'
    ID=$(echo "$OUT" | grep -o '"id":"act-[0-9a-f]\{12\}"' | head -1 | cut -d'"' -f4 || true)
    if [[ -n "$ID" ]]; then
      echo "Azione: $ID   stato più tardi: $0 $BASE get $ID   annullare sul server: sudo xrc-actions undo $ID" >&2
    fi ;;
  get)
    [[ $# -eq 1 && "$1" =~ ^act-[0-9a-f]{12}$ ]] || usage
    rpc '{"jsonrpc":"2.0","id":1,"method":"tasks/get","params":{"id":"'"$1"'"}}' \
      | pretty '.error // (.result | {id, state: .status.state, message: [.status.message.parts[]?.text?]})' ;;
  *) usage ;;
esac

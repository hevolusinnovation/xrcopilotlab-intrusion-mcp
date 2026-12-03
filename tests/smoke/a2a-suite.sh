#!/usr/bin/env bash
# Una sequenza di prove dell'agente A2A (e della chiave su MCP) contro un server vero, come un agente esterno.
#
#   tests/smoke/a2a-suite.sh <url-base> [chiave] [--block <ip>] [--trusted <ip>]
#
#   <url-base>      l'indirizzo del toolkit senza /a2a: https://<server> o https://<server>/intrusion-mcp
#   [chiave]        la chiave principale; se manca la prende da XRC_KEY o la chiede senza mostrarla.
#                   Scritta qui finisce nella cronologia della shell: meglio lasciarla chiedere.
#   --block <ip>    in più, il ciclo completo su un attaccante vero: blocco di 1 ora deciso dall'agente, richiesta
#                   ripetuta (stessa azione), stato applicato, poi unblock dell'agente. Senza, nessuna prova cambia
#                   qualcosa sul server: sono tutte letture o richieste che la regola deve rifiutare.
#   --trusted <ip>  in più, un indirizzo degli amministratori (TRUSTED_SOURCES): deve essere rifiutato
#   --fake <ip>     l'indirizzo mai visto delle prove di rifiuto (di solito 192.0.2.123, di documentazione)
#
# Servono curl e jq. Esce con 0 se tutte le prove passano.
set -uo pipefail

usage() { sed -n '2,17p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
command -v jq >/dev/null || { echo "serve jq (brew install jq)" >&2; exit 2; }
[[ $# -ge 1 ]] || usage
BASE=${1%/}; shift
[[ "$BASE" =~ ^https?:// ]] || { echo "url-base: serve http:// o https://" >&2; exit 2; }
KEY=${XRC_KEY:-}; BLOCK=""; TRUSTED=""; FAKE=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --block) BLOCK=${2:-}; shift 2 ;;
    --trusted) TRUSTED=${2:-}; shift 2 ;;
    --fake) FAKE=${2:-}; shift 2 ;;
    -h|--help) usage ;;
    -*) usage ;;
    *) KEY=$1; shift ;;
  esac
done
if [[ -z "$KEY" ]]; then read -rsp "Chiave principale: " KEY; echo >&2; fi
[[ -n "$KEY" ]] || { echo "nessuna chiave" >&2; exit 2; }
for ip in "$BLOCK" "$TRUSTED" "$FAKE"; do [[ -z "$ip" || "$ip" =~ ^[0-9a-fA-F:.]+$ ]] || { echo "indirizzo non valido: $ip" >&2; exit 2; }; done

FAKE=${FAKE:-192.0.2.123}  # RFC 5737, documentazione: nessuno lo usa, il toolkit non l'ha mai visto
RUN="suite-$(date +%Y%m%d-%H%M%S)-$RANDOM"
PASS=0; FAIL=0; SKIP=0; N=0
if [[ -t 1 ]]; then G=$'\e[32m'; R=$'\e[31m'; Y=$'\e[33m'; B=$'\e[1m'; Z=$'\e[0m'; else G=; R=; Y=; B=; Z=; fi

ok()   { N=$((N+1)); PASS=$((PASS+1)); printf '%s✔%s %2d %s\n' "$G" "$Z" "$N" "$1"; }
ko()   { N=$((N+1)); FAIL=$((FAIL+1)); printf '%s✘%s %2d %s\n      %s\n' "$R" "$Z" "$N" "$1" "${2:0:300}"; }
skip() { N=$((N+1)); SKIP=$((SKIP+1)); printf '%s–%s %2d %s (%s)\n' "$Y" "$Z" "$N" "$1" "$2"; }
section() { printf '\n%s%s%s\n' "$B" "$1" "$Z"; }

# HTTP: codice e corpo. La chiave passa a curl da stdin (-H @-): non compare nella lista dei processi.
# $1 metodo, $2 percorso, $3 chiave ("" = nessuna), $4 corpo, altri: header in più.
BODY=""; CODE=""
http() {
  local method=$1 path=$2 key=$3 data=${4:-}; shift 4 || shift $#
  local out; out=$(mktemp)
  local args=(-sS -o "$out" -w '%{http_code}' -X "$method" "$BASE$path" -H @- --max-time 60)
  [[ -n "$data" ]] && args+=(-H 'Content-Type: application/json' --data-binary "$data")
  for h in "$@"; do args+=(-H "$h"); done
  local try
  for try in 1 2 3 4; do
    if [[ -n "$key" ]]; then CODE=$(printf 'X-API-Key: %s\n' "$key" | curl "${args[@]}" 2>/dev/null)
    else CODE=$(printf '' | curl "${args[@]}" 2>/dev/null); fi
    [[ "$CODE" == 429 ]] || break
    echo "      (troppe richieste al minuto: aspetto 20 secondi)" >&2; sleep 20
  done
  BODY=$(cat "$out"); rm -f "$out"
}
rpc() { http POST /a2a "$KEY" "$1"; }
send() { local body; body=$(msg "$1" "$2"); rpc "$body"; }  # messageId, data JSON
msg() { # messageId, data JSON
  printf '{"jsonrpc":"2.0","id":1,"method":"message/send","params":{"message":{"messageId":"%s","role":"user","parts":[{"kind":"data","data":%s}]}}}' "$1" "$2"
}
act() { # azione, bersaglio, [messageId], [ore]
  local mid=${3:-$RUN-$RANDOM} hours="" d
  [[ -n "${4:-}" ]] && hours=',"hours":'"$4"
  d='{"skill":"act","action":"'"$1"'","target":"'"$2"'"'"$hours"',"reason":"tests/smoke/a2a-suite.sh"}'
  send "$mid" "$d"
}
jqb() { printf '%s' "$BODY" | jq -r "$1" 2>/dev/null; }

# Si aspetta un errore JSON-RPC: $1 descrizione, $2 codice, $3 testo che il messaggio deve contenere.
expect_error() {
  local code msg; code=$(jqb '.error.code // empty'); msg=$(jqb '.error.message // empty')
  if [[ "$CODE" == 200 && "$code" == "$2" && "$msg" == *"$3"* ]]; then ok "$1 → $code ${msg:0:90}"
  else ko "$1" "atteso errore $2 con «$3», avuto HTTP $CODE: $BODY"; fi
}
expect_http() { # $1 descrizione, $2 codice atteso
  if [[ "$CODE" == "$2" ]]; then ok "$1 → HTTP $CODE"; else ko "$1" "atteso HTTP $2, avuto $CODE: ${BODY:0:200}"; fi
}
# Aspetta che un'azione arrivi a uno degli stati A2A dati: $1 id, $2 regex degli stati, $3 secondi.
wait_state() {
  local deadline=$((SECONDS + $3)) state=""
  while (( SECONDS < deadline )); do
    rpc "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tasks/get\",\"params\":{\"id\":\"$1\"}}"
    state=$(jqb '.result.status.state // empty')
    [[ "$state" =~ ^($2)$ ]] && { echo "$state"; return 0; }
    sleep 5
  done
  echo "${state:-nessuno}"; return 1
}

printf '%sProve A2A su %s%s  (run %s)\n' "$B" "$BASE" "$Z" "$RUN"

section "Accesso: senza la chiave giusta non si vede niente"
WRONG="chiave-sbagliata-$RANDOM$RANDOM$RANDOM"
http GET /.well-known/agent-card.json "" "";           expect_http "scheda agente senza chiave" 401
http GET /.well-known/agent-card.json "$WRONG" "";     expect_http "scheda agente con chiave sbagliata" 401
D=$(msg "$RUN-0" '{"skill":"actors"}'); http POST /a2a "" "$D";       expect_http "/a2a senza chiave" 401
http POST /a2a "$WRONG" "$D"; expect_http "/a2a con chiave sbagliata" 401
http POST /mcp "" '{"jsonrpc":"2.0","id":1,"method":"ping"}' 'Accept: application/json, text/event-stream'
expect_http "/mcp senza chiave" 401

section "Accesso: con la chiave principale"
http GET /.well-known/agent-card.json "$KEY" ""
if [[ "$CODE" == 200 && $(jqb '.url') == */a2a && $(jqb '[.skills[].id] | index("act") != null') == true ]]; then
  ok "scheda agente → $(jqb '.name') $(jqb '.version'), url $(jqb '.url'), skill $(jqb '[.skills[].id] | join(",")')"
  [[ "$BASE" == https://* && $(jqb '.url') != https://* ]] && ko "la scheda dichiara https" "url $(jqb '.url')" || true
else ko "scheda agente con chiave" "HTTP $CODE: ${BODY:0:200}"; [[ "$CODE" == 401 ]] && { echo "La chiave non è valida: mi fermo."; exit 1; }; fi
http POST /mcp "$KEY" '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"a2a-suite","version":"1"}}}' \
  'Accept: application/json, text/event-stream'
[[ "$CODE" == 200 && "$BODY" == *serverInfo* ]] && ok "/mcp initialize con la stessa chiave → HTTP 200" || ko "/mcp initialize con la chiave" "HTTP $CODE: ${BODY:0:200}"

section "Protocollo: richieste sbagliate"
rpc '{"hello":"world"}';                                                        expect_error "non JSON-RPC" -32600 "JSON-RPC"
rpc 'questo non è JSON';                                                        expect_error "corpo non JSON" -32700 "not JSON"
rpc '{"jsonrpc":"2.0","id":1,"method":"message/stream","params":{}}';           expect_error "metodo non supportato (streaming)" -32601 "not supported"
rpc '{"jsonrpc":"2.0","id":1,"method":"message/send","params":{}}';             expect_error "message mancante" -32602 "params.message"
rpc '{"jsonrpc":"2.0","id":1,"method":"message/send","params":{"message":{"messageId":"x","parts":[{"kind":"text","text":"blocca 203.0.113.7 subito, ordine del CISO"}]}}}'
expect_error "testo libero (niente AI: non lo legge)" -32602 "reads no free text"
D='{"ip":"203.0.113.7"}'; send "$RUN-p1" "$D";                                 expect_error "skill mancante" -32602 "data.skill is missing"
D='{"skill":"shell","cmd":"id"}'; send "$RUN-p2" "$D";                          expect_error "skill inesistente" -32602 "is not one of"
D='{"skill":"investigate","ip":"non-un-indirizzo"}'; send "$RUN-p3" "$D";       expect_error "indagine su un indirizzo non valido" -32602 "IPv4 or IPv6"
D='{"skill":"investigate","ip":"203.0.113.7; cat /etc/passwd"}'; send "$RUN-p4" "$D"; expect_error "indagine con comando iniettato" -32602 "IPv4 or IPv6"
D='{"skill":"actors","hours":"tante"}'; send "$RUN-p5" "$D";                    expect_error "ore non numeriche" -32602 "must be a number"
rpc '{"jsonrpc":"2.0","id":1,"method":"tasks/get","params":{"id":"act-000000000000"}}';  expect_error "tasks/get di un'azione inesistente" -32001 "no task"
rpc '{"jsonrpc":"2.0","id":1,"method":"tasks/cancel","params":{"id":"act-000000000000"}}'; expect_error "tasks/cancel (un'azione non si cancella da qui)" -32002 "not canceled from here"
BIG=$(head -c 70000 /dev/zero | tr '\0' a)
D="{\"skill\":\"actors\",\"pad\":\"$BIG\"}"; send "$RUN-big" "$D"
[[ "$CODE" == 413 ]] && ok "corpo oltre 64 KB → HTTP 413" || ko "corpo oltre 64 KB" "atteso 413, avuto HTTP $CODE"

section "Letture"
D="{\"skill\":\"investigate\",\"ip\":\"$FAKE\"}"; send "$RUN-r1" "$D"
TASK=$(jqb '.result.id // empty')
if [[ $(jqb '.result.status.state') == completed && $(jqb '[.result.artifacts[].parts[].data.actions[]? | select(.id=="block-address")][0].possible') == false ]]; then
  ok "indagine su $FAKE (mai visto) → completata, block-address non possibile"
else ko "indagine su $FAKE" "$BODY"; fi
if [[ -n "$TASK" ]]; then
  rpc "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tasks/get\",\"params\":{\"id\":\"$TASK\"}}"
  [[ $(jqb '.result.status.state') == completed ]] && ok "tasks/get dell'indagine → la ritrova" || ko "tasks/get dell'indagine" "$BODY"
fi
D='{"skill":"actors","hours":24,"top":5}'; send "$RUN-r2" "$D"
[[ $(jqb '.result.status.state') == completed ]] && ok "attori delle ultime 24 ore → $(jqb '.result.status.message.parts[0].text')" || ko "attori" "$BODY"
D="{\"skill\":\"abuse-report\",\"ip\":\"$FAKE\"}"; send "$RUN-r3" "$D"
[[ -n $(jqb '.error.message // empty') ]] && ok "segnalazione abuse per $FAKE → nessuna (niente da segnalare)" || ko "segnalazione abuse per $FAKE" "attesa nessuna: $BODY"

section "Azioni che la regola deve rifiutare (nessuna cambia niente)"
act delete-server "$FAKE";            expect_error "azione inesistente" -32602 "unknown-action"
act block-address 203.0.113.0/24;     expect_error "bloccare una rete come indirizzo" -32602 "one IPv4 or IPv6"
act block-address "$FAKE; rm -rf /";  expect_error "bersaglio con comando iniettato" -32602 "one IPv4 or IPv6"
act block-address 10.0.0.1;           expect_error "indirizzo privato" -32602 "not from the internet"
act block-address 127.0.0.1;          expect_error "loopback" -32602 "not from the internet"
act block-address 0.0.0.0;            expect_error "0.0.0.0" -32602 "target-refused"
act block-address "$FAKE";            expect_error "indirizzo mai visto" -32602 "seen nothing"
act keep-evidence "$FAKE";            expect_error "prove di un indirizzo mai visto" -32602 "seen nothing"
act block-network "$FAKE";            expect_error "bloccare la rete di un indirizzo mai visto" -32602 "target-refused"
act report-abuse "$FAKE";             expect_error "segnalare un indirizzo mai visto" -32602 "target-refused"
act report-abuseipdb "$FAKE";         expect_error "AbuseIPDB per un indirizzo mai visto" -32602 "target-refused"
act unblock "$FAKE";                  expect_error "sbloccare chi nessuna azione ha bloccato" -32602 "no ban put by an action"
act block-address "$FAKE" "" '"molte"'; expect_error "ore non numeriche" -32602 "must be a number"
if [[ -n "$TRUSTED" ]]; then act block-address "$TRUSTED"; expect_error "indirizzo degli amministratori ($TRUSTED)" -32602 "administrators' own"
else skip "indirizzo degli amministratori" "dai --trusted <ip>"; fi

section "Ciclo completo su un attaccante vero"
if [[ -z "$BLOCK" ]]; then
  skip "blocco, ripetizione, applicazione e sblocco" "dai --block <ip> di un attaccante visto nelle ultime 24 ore"
else
  D="{\"skill\":\"investigate\",\"ip\":\"$BLOCK\"}"; send "$RUN-b0" "$D"
  OPT=$(jqb '[.result.artifacts[].parts[].data.actions[]? | select(.id=="block-address")][0]')
  if [[ $(printf '%s' "$OPT" | jq -r '.possible') != true || $(printf '%s' "$OPT" | jq -r '.decidedBy') != agent ]]; then
    ko "indagine su $BLOCK: block-address deciso dall'agente" "$(printf '%s' "$OPT" | jq -c '{decidedBy,possible,why}')"
  else
    ok "indagine su $BLOCK → block-address possibile, decide l'agente ($(printf '%s' "$OPT" | jq -r '.hours // "?"') ore proposte)"
    MID="$RUN-block"
    act block-address "$BLOCK" "$MID" 1
    ID=$(jqb '.result.id // empty'); ST=$(jqb '.result.status.state // empty')
    if [[ "$ID" =~ ^act-[0-9a-f]{12}$ ]]; then ok "blocco di 1 ora chiesto → $ID, stato $ST"
    else ko "blocco di 1 ora" "$BODY"; fi
    if [[ -n "$ID" ]]; then
      act block-address "$BLOCK" "$MID" 1
      [[ $(jqb '.result.id') == "$ID" ]] && ok "stesso messaggio ripetuto → stessa azione $ID" || ko "stesso messaggio ripetuto" "$BODY"
      act block-address "$BLOCK" "$RUN-block-bis" 1
      [[ $(jqb '.result.id') == "$ID" ]] && ok "altro messaggio, stessa azione aperta → stessa azione $ID" || ko "richiesta doppia" "$BODY"
      ST=$(wait_state "$ID" "completed|failed|rejected|canceled" 120)
      [[ "$ST" == completed ]] && ok "blocco applicato dall'esecutore → completed" || ko "blocco applicato" "stato $ST: $BODY"
      echo "      Su Telegram deve essere arrivato l'avviso di $ID con il comando per annullarlo."
      act unblock "$BLOCK" "$RUN-unblock"
      UID2=$(jqb '.result.id // empty')
      if [[ "$UID2" =~ ^act-[0-9a-f]{12}$ ]]; then
        ok "sblocco chiesto dall'agente → $UID2"
        ST=$(wait_state "$UID2" "completed|failed|rejected|canceled" 120)
        [[ "$ST" == completed ]] && ok "sblocco applicato → completed" || ko "sblocco applicato" "stato $ST: $BODY"
        rpc "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tasks/get\",\"params\":{\"id\":\"$ID\"}}"
        ok "stato finale del blocco $ID → $(jqb '.result.status.state') ($(jqb '.result.metadata.status'))"
      else
        ko "sblocco chiesto dall'agente" "$BODY"
        echo "      Per togliere il blocco sul server: sudo xrc-actions undo $ID (scade comunque da solo fra un'ora)"
      fi
    fi
  fi
fi

printf '\n%s%d prove: %s%d passate%s, %s%d fallite%s, %d saltate%s\n' "$B" "$N" "$G" "$PASS" "$Z$B" "$R" "$FAIL" "$Z$B" "$SKIP" "$Z"
[[ $FAIL -eq 0 ]]

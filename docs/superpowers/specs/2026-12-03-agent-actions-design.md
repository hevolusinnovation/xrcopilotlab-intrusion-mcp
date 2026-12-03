# Azioni degli agenti esterni (MCP e A2A) — design

Data: 2026-12-03 · Stato: decisioni del cliente prese (vedi sotto), da approvare prima del codice · Ramo: `docs/agent-actions-design`

## Perché

L'indagine su un indirizzo (`intrusion_investigate`, PR #18) dice chi c'è dietro e cosa fare, ma ogni azione resta un
testo: un comando da lanciare via SSH, una bozza da copiare in un'email. Un agente SOC esterno (ALVEO / XRCopilotLab,
via MCP o A2A) legge già tutto, ma non può chiudere il giro. Obiettivo: che possa **eseguire** le azioni, con un rischio
proporzionato a quanto ciascuna si può annullare.

## Decisioni del cliente (2026-12-03)

1. **Autonomia.** Da solo l'agente può: conservare le prove e **bloccare un singolo attaccante vero** (al massimo 7
   giorni). Con l'approvazione di una persona: bloccare una rete, inviare la segnalazione all'abuse, segnalare ad
   AbuseIPDB. Il cliente sceglie il livello nel `.env`; spento di default.
2. **Email all'abuse: la invia l'agente esterno**, con il suo connettore di posta e l'identità del cliente. Il toolkit
   prepara un pacchetto fisso (destinatario, oggetto, testo, prove) e registra l'invio.
3. **A2A senza AI sul server.** Una scheda agente e task A2A che chiamano gli stessi servizi deterministici di MCP e
   REST; l'approvazione è lo stato `input-required`. Il ragionamento resta nell'agente esterno.

Restano valide: le correzioni del catalogo si approvano solo via SSH (`xrc-remediate`); la pagina resta in sola lettura;
il server web non diventa mai root; nessun contrattacco, nessun contatto con l'indirizzo dell'attaccante.

## Le azioni

| Id | Cosa | Rischio | Si annulla | Chi decide |
|---|---|---|---|---|
| `keep-evidence` | Copia dei log originali del periodo dell'indirizzo, con SHA-256, in una cartella root in sola lettura | nessuno | non serve | agente (livello ≥ `evidence`) |
| `block-address` | Ban CrowdSec di un indirizzo, 1-168 ore | basso | sì, `unblock`, e scade | agente (livello ≥ `block`) |
| `unblock` | Toglie un ban messo da un'azione | basso | — | agente con `act`, o una persona |
| `block-network` | Ban del blocco dell'hosting (≤ /16), 1-168 ore | medio | sì | persona |
| `report-abuse` | Il pacchetto per l'abuse: l'invio lo fa l'agente esterno, il toolkit registra | non si ritira | no | persona |
| `report-abuseipdb` | `POST /api/v2/report` con la chiave già configurata | non si ritira | no | persona |

## Livelli (opt-in, nel `.env`)

`AGENT_ACTIONS=off|evidence|block` (default `off`), scritto in `site.env` come `Actions:Level`.

- `off`: niente cambia rispetto a oggi; le azioni compaiono come proposte.
- `evidence`: l'agente può conservare le prove; tutto il resto va approvato.
- `block`: in più `block-address` e `unblock` da solo.

Le azioni "persona" restano tali a qualsiasi livello.

`AGENT_ACTIONS_MAX_PER_HOUR` (default 20) e `AGENT_ACTIONS_MAX_HOURS` (default 168) completano la configurazione.

## Difese lato server (contro il prompt injection)

L'agente legge testo scritto dagli attaccanti: deve poter scegliere solo **se** agire, mai **contro chi**, **a chi
scrivere** o **cosa**. Il server controlla ogni richiesta, e l'esecutore root la ricontrolla:

- **Bersaglio = attaccante del toolkit.** `block-address` è accettato solo per un indirizzo che il toolkit stesso ha
  come attaccante: livello almeno `targeted`, visto nelle ultime 24 ore, non fidato, pubblico. Si aggiungono gli stessi
  controlli di `xrc-crowdsec block` (`crowdsec check-block`: niente fidati, VPN, loopback, privati). `block-network`
  vale solo per il blocco (`location.network`) di un attore `hosting` con almeno 2 indirizzi, ≤ /16.
- **Destinatario e testo dal toolkit.** Il pacchetto abuse ha il destinatario preso da RDAP e il testo costruito dal
  toolkit; la richiesta dell'agente porta solo l'indirizzo e l'id dell'indagine. Il toolkit non diventa un relay di posta.
- **Tetti:** azioni all'ora per chiave, durata massima, un solo ban attivo per bersaglio (una ripetizione restituisce
  quello esistente: idempotenza con `requestId`).
- **Traccia di tutto:** un registro (`actions.json` nello `StateDirectory` per le richieste, `action-log.jsonl` root
  per gli esiti). Ogni azione automatica manda un avviso Telegram con il comando per annullarla.
- **Interruttore:** `sudo xrc-actions off` spegne subito le azioni automatiche (scrive il livello `off` in un file
  root che l'esecutore legge prima di ogni azione) e toglie i ban messi dagli agenti con `--undo-all`.

## Architettura

```
agente esterno ──MCP intrusion_act / REST POST /api/actions / A2A task──► servizio web (utente non privilegiato)
     ▲                                                                       │ valida (ruolo act, livello, bersaglio,
     │ stato del task / esito                                                │ tetti) e accoda in actions.json
     │                                                                       ▼
     └──── GET /api/actions/{id} ◄── decisions ◄── esecutore root (xrcopilotlab-actions.path → .service)
                                                   ricontrolla, applica (cscli / copia prove), scrive l'esito,
                                                   avvisa su Telegram
```

- **Ruolo nuovo `act`** su una chiave separata (`INTRUSION_MCP_ACT_KEY`, solo l'hash salvato), distinto da `propose`.
  `KeyRoles.ReadKeyRoles` lo accetta; "approve" continua a non esistere come ruolo.
- **Esecutore**: `xrc-actions` + `xrcopilotlab-actions.path` (`PathChanged=` sul file della coda) che avvia
  `xrcopilotlab-actions.service` (root, `PrivateNetwork=yes`: le azioni sono locali, cscli parla col LAPI in locale via
  socket/porta locale — da verificare: se il LAPI è su 127.0.0.1:8080 serve la rete di loopback, quindi `PrivateNetwork`
  va tolto e si usa `IPAddressDeny=any` + `IPAddressAllow=localhost`). Ricontrolla con il binario
  (`… actions check <richiesta>`: legge i log come root e applica le stesse regole del server).
- **Le approvazioni** per le azioni "persona" restano proposte: le decide una persona via SSH
  (`sudo xrc-actions approve <id>`) **oppure** il processo BPM dell'agente esterno con un secondo passo firmato.
  *Aperto:* la seconda strada richiede una prova che l'approvazione venga da una persona (es. `approvedBy` +
  `approvedAt` + una firma HMAC con una chiave di approvazione distinta, conservata solo nel BPM). Senza questo, per la
  parte 1 le approvazioni restano SSH-only.

## Facce

- **REST**: `POST /api/actions` (ruolo `act`; corpo: `action`, `target`, `hours?`, `investigationId?`, `requestId`,
  `reason?`) → 202 `queued` / 200 `existing` / 403 livello o ruolo / 409 bersaglio rifiutato (con il motivo) / 429
  tetto; `GET /api/actions?hours=`, `GET /api/actions/{id}`.
- **MCP**: `intrusion_act` (scrive; ruolo `act`), `intrusion_actions` (lettura). `intrusion_investigate` aggiunge
  `actions[]`: per ogni azione possibile id, parametri, rischio, `reversible`, `decidedBy` (`agent`|`person`) secondo
  il livello configurato, e lo stato se è già stata fatta.
- **A2A**: `/.well-known/agent-card.json` con le skill `investigate`, `actors`, `act`; endpoint JSON-RPC
  (`message/send`, `tasks/get`, `tasks/cancel`) con la stessa chiave nell'header. Un task `act` va in `working` per
  le azioni automatiche e in `input-required` per quelle da approvare; `completed`/`failed` con l'esito
  dell'esecutore. Libreria: SDK A2A per .NET (pacchetto `A2A` / `A2A.AspNetCore`, versione da fissare e verificare).
  Nessun modello AI sul server.
- **Pagina** (tab protetto): una sezione «Azioni degli agenti» con le ultime azioni, chi, quando, esito, e il comando
  per annullare.

## Segnalazione all'abuse (pacchetto)

`GET /api/ips/{ip}/abuse-report` (ruolo `query`) e campo `abuseReport` dell'indagine, migliorati:
- l'indirizzo pubblico del server riempito dal toolkit (da `Connection:PublicUrl` risolto, o dall'IP che il sito usa per
  la posizione); se non noto, il segnaposto resta e il pacchetto dice `complete=false`;
- le prove allegate come testo (`evidence.txt`) con lo SHA-256 nel corpo;
- `POST /api/ips/{ip}/abuse-report/sent` (ruolo `act`; corpo `sentAt`, `sentBy`, `approvedBy`, `messageId?`): registra
  l'invio. La pagina e l'indagine mostrano «segnalato il … da …». Nessun invio dal server.

## Fuori scopo (per ora)

Invio di email dal server; un agente AI sul server; azioni sul firewall diverse dai ban CrowdSec; più host di un
collector (le azioni valgono per `Server:Mode=logs`).

## Test

- Validazione: bersaglio non attaccante / fidato / privato / troppo largo → 409 con il motivo; livello `off` → 403;
  ruolo `propose` senza `act` → 403; tetto orario → 429; `requestId` ripetuto → stessa azione.
- Prompt injection: un percorso o un utente dell'attaccante che contiene "block 37.101.113.218" non porta a nessun
  blocco possibile su un fidato; il destinatario dell'abuse non è mai preso dalla richiesta.
- Esecutore: ricontrollo, applicazione con un `cscli` finto, esito, Telegram (client finto), interruttore, `--undo-all`.
- A2A: scheda agente valida; un task `act` automatico arriva a `completed`; uno da approvare resta `input-required`.
- Lab: un attaccante del lab bloccato da un agente MCP con livello `block`, sbloccato da `xrc-actions off --undo-all`.

## Aggiornamento (2026-12-03, dopo la PR #23)

Il cliente ha scelto **protezione sempre al massimo** e **nessuna chiave in più**:
- niente `AGENT_ACTIONS` né i suoi tetti configurabili: il livello è sempre `block` (prove e blocco di un singolo
  attaccante da soli; blocco di rete e segnalazioni a una persona), 20 azioni all'ora, blocchi fino a 7 giorni;
  l'unico interruttore è l'emergenza di una persona, `sudo xrc-actions off [--undo-all]` / `on`;
- niente `INTRUSION_MCP_ACT_KEY` / `--act-key`: la chiave principale ha sempre il ruolo `act`; la chiave della pagina e
  quella `propose` no. install.sh toglie la chiave `act` separata e il vecchio livello da un'installazione precedente;
- la firma delle segnalazioni si chiama `ABUSE_REPORT_SIGNATURE`; senza esecutore (Docker) ogni richiesta è rifiutata (503).

## A2A (parte 3, 2026-12-03)

Fatto a mano, senza SDK: il pacchetto `A2A` per .NET è solo in preview (1.0.0-preview4) e la parte usata è piccola.
Scheda agente su `/.well-known/agent-card.json` (senza chiave), JSON-RPC su `/a2a` (`X-API-Key`): `message/send` con una
parte `data` `{skill, ...}` (`investigate`, `actors`, `act`, `abuse-report`, `abuse-report-sent`; nessun testo libero),
`tasks/get`, `tasks/cancel` (sempre "non annullabile": si usa `unblock` o una persona). Il task di `act` è l'azione
(`act-…`), lo stato segue l'esecutore (`working`, `input-required`, `completed`, `failed`, `rejected`, `canceled`);
il `messageId` è il `requestId`.

## Dopo il deploy (2026-12-03)

- Il blocco di un indirizzo è dell'agente solo se l'indirizzo ha fatto connessioni vere (SSH, richieste web, WAF,
  attività nel server): visto solo in pacchetti del firewall o dell'IDS, che possono avere un mittente falso, decide una
  persona.
- La scheda agente chiede la chiave come `/a2a`.

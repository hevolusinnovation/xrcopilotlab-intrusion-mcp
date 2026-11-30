# Correzioni approvate (parte 1 di 3) — design

Data: 2026-11-30 · Stato: bozza da approvare

Il refactoring complessivo porta il toolkit a funzionare come **server MCP** e/o **agente A2A** (ruoli scelti in
configurazione, un solo binario). Si fa in tre parti, in quest'ordine:

1. **Correzioni approvate** (questo documento): proporre, approvare, eseguire e verificare correzioni del server.
2. Ruolo A2A: agente Claude (Microsoft Agent Framework) che verifica, monitora e propone.
3. Invio dei dati a un monitoraggio esterno.

La parte 1 viene prima perché è il canale di scrittura che usano sia MCP (es. Claude Desktop) sia, poi, l'agente A2A.

## Perché

Oggi il toolkit vede i problemi del server (`intrusion_posture`, `intrusion_audit`, `intrusion_guardians`) e riceve
consigli approvati (`POST /api/advice`), ma **non può correggere niente**: il cliente deve leggere e fare a mano. Lo
scopo è chiudere il giro **vedere → proporre → approvare → correggere → verificare**, così che:

- un client MCP (Claude Desktop, XRCopilotLab) legga lo stato e **mandi proposte** per configurare meglio il server;
- una **persona** decida cosa si fa e lo esegua: a mano, o con un comando sul server che fa partire un'azione sicura e
  reversibile;
- il toolkit **controlli** che il problema sia sparito, e torni indietro da solo se la correzione rompe qualcosa.

Il cliente tipo non ha competenze di sicurezza: deve poter dire "sì" a una correzione senza rischiare di chiudersi
fuori dal proprio server.

## Obiettivi

- Un **registro unico "Da sistemare"** di proposte, da qualunque fonte: XRCopilotLab (`/api/advice`, contratto
  invariato), client MCP, in futuro l'agente A2A.
- Due tipi di proposta:
  - **azione del catalogo**: un'operazione predefinita, legata a un ID di verifica, che dopo l'approvazione può essere
    eseguita dall'esecutore con verifica e rollback;
  - **raccomandazione libera**: testo + comando facoltativo, che **una persona esegue a mano**; il toolkit la mostra e
    verifica se il problema è sparito (come l'advice di oggi).
- **Tool MCP di scrittura** per proporre, e di lettura per catalogo e stato delle proposte.
- **Approvazione solo da riga di comando root sul server** (`xrc-remediate`, via SSH): proporre si fa da remoto,
  decidere solo da dentro il server. La pagina resta in sola lettura.
- **Esecutore root separato**, opt-in, che applica solo azioni del catalogo con controllo prima, verifica dopo e
  rollback automatico.
- Tutto tracciato: chi ha proposto, chi ha approvato, cosa è stato fatto, l'esito.

## Non obiettivi (parte 1)

- L'agente A2A e la chiave Anthropic (parte 2); l'invio al monitoraggio esterno (parte 3).
- I livelli Osserva / Proteggi / Blindato: decisi a novembre, non implementati qui. Il catalogo è pensato per poterli
  costruire sopra (ogni azione ha un livello indicativo), ma la parte 1 non li introduce.
- Approvazione automatica, anche "solo per le azioni a basso rischio".
- Connettore nativo di Claude Desktop (header `Authorization: Bearer`): si usa il ponte `mcp-remote` con `X-API-Key`.
- Modalità `collector` (più host): la parte 1 vale solo per `Server:Mode=logs`, un server con il suo esecutore. In
  `simulated` i tool di proposta funzionano sul registro ma non c'è esecutore; in `collector` i tool MCP rispondono
  che non sono disponibili e `/api/fixes*` non è mappato (404).
- Approvare o confermare dalla pagina o da un'API: escluso per scelta dell'utente.
- Azioni che installano pacchetti o richiedono rete: restano manuali (comandi mostrati).

## Anti-obiettivi (fallimento anche se "funziona")

- **Il cliente resta chiuso fuori** dal server (SSH, sito, pagina) per una correzione.
- **Un testo arrivato da fuori viene eseguito**: un comando di una raccomandazione libera, un parametro inventato da un
  LLM, una riga di log scritta da un attaccante. L'esecutore esegue solo codice del catalogo, mai testo ricevuto.
- **Proporre basta per approvare**: un client MCP manipolato da un'istruzione nascosta nei log non deve poter cambiare
  il server.
- Il toolkit diventa una suite di gestione della sicurezza con editor di regole. Restano preset e poche domande.
- Il toolkit **attiva UFW** o scrive regole firewall: escluso (decisione di novembre).

## Vincoli dal progetto attuale

- Il servizio web gira come `xrcopilot-intrusion`, `ProtectSystem=strict`, `CapabilityBoundingSet=` vuoto, scrive solo
  in `StateDirectory` (`/var/lib/xrcopilotlab-intrusion-mcp`). **Deve restare così.**
- L'unico codice che gira come root è l'audit: lo stesso binario con `audit` come primo argomento, lanciato da
  `xrc-audit` / timer systemd. L'esecutore segue lo stesso schema.
- Gli ID di verifica sono stabili (`PostureChecks`, `HardeningChecks`, `AuditChecks`) e `AdviceVerifier` sa già dire
  `open` / `fixed` / `unknown`: le azioni del catalogo si agganciano a quelli.
- Il contratto di `/api/advice` è usato dai manifest di ALVEO/CYBERSOC: **non cambia** (body, codici, idempotenza per
  `id`). Gli advice esistenti diventano raccomandazioni libere del registro.
- La pagina di monitoraggio è **in sola lettura per scelta**: nginx (`dashboard.sh`) nega ogni metodo diverso da GET
  su `/api/` e il tasto "segna fatto" è stato tolto (commit 601c0c2). **Resta così.**
- L'audit root gira in una unità molto ristretta (`PrivateNetwork=true`, poche capability, un solo percorso
  scrivibile). L'esecutore deve restare comparabile: niente rete.
- Logica pura in `Core` (testata), persistenza e HTTP in `Server`, come `AdviceLedger` / `AdviceStore`.
- Ogni nuovo strumento: README aggiornato (architettura + dettagli), copertura nel lab.

## Approcci considerati

| | Approccio | Pro | Contro |
|---|---|---|---|
| **A (scelto)** | Un binario con ruoli in configurazione; il server web **registra le proposte**; un **esecutore root** (`… remediate`, lanciato a mano via `xrc-remediate`) approva ed esegue solo il catalogo | Il server esposto resta senza privilegi e non può approvare niente; stesso schema dell'audit; un solo prodotto | Chi non usa la riga di comando non può approvare (accettato) |
| B | Due processi: MCP quasi invariato + nuovo servizio agente separato | Isola meglio la futura chiave Anthropic | Due cose da installare e aggiornare; va contro "un progetto usabile in un modo o nell'altro" |
| C | Il server applica direttamente, girando come root | Semplice | Toglie tutto l'hardening proprio al processo esposto in rete: scartato |

Sul governo delle correzioni: l'utente ha scelto **"l'agente/client propone, una persona approva, il toolkit applica
solo azioni del catalogo con rollback"**, scartando l'auto-applicazione e i comandi liberi.

Sul canale di approvazione l'utente ha scelto **tutto solo da SSH** (approva, rifiuta, conferma con `xrc-remediate`),
scartando "rischiose da SSH e sicure dalla pagina" e "tutto dalla pagina". Motivo: la pagina resta in sola lettura e
un server web compromesso non può né approvare né confermare; confermare da una nuova sessione SSH dimostra già che
non si è rimasti chiusi fuori.

## Design

### Ruoli delle chiavi

Le chiavi di lettura (`ApiKeys:*`) acquistano un campo `Roles` (lista). Valori:

- `query` — leggere `/api` e `/mcp` (oggi l'unico ruolo; **default** se `Roles` manca, così nessuna configurazione
  esistente cambia significato);
- `propose` — creare proposte (tool MCP `intrusion_propose_fix`, `POST /api/fixes`); implica `query`.

Non esiste un ruolo per approvare: nessuna chiave, nessuna API e nessuna pagina può approvare o confermare.

`POST /api/advice` resta accettato con la chiave `query` come oggi (contratto invariato): quegli advice sono già
approvati a monte (`approvedBy`) e sono sempre raccomandazioni libere, mai azioni eseguibili.

### Il registro "Da sistemare"

Un registro unico di **proposte** (`Fix`), che estende l'advice di oggi:

- campi comuni: `id`, `kind` (`action` | `advice`), `findingId?`, `severity`, `title`, `reason` (testo), `source`
  (`xrcopilotlab`, `mcp:<keyId>`, poi `a2a:<…>`), `proposedBy` (id della chiave), `proposedAt`, `status`, storia degli
  stati con chi e quando;
- `kind = action`: `actionId` (del catalogo) e `parameters` (validati contro lo schema dell'azione);
- `kind = advice`: `recommendation`, `command?` (solo da mostrare), `approvedBy/approvedAt` se arriva da `/api/advice`.

Stati:

```
action:  proposed → approved → applying → awaiting-confirm → done(verified|unverified)
                 ↘ rejected            ↘ failed      ↘ rolled-back (timeout di conferma o verifica fallita)
         proposed → expired (non approvata entro 7 giorni)
advice:  received/proposed → done (segnata a mano) ; verifica open|fixed|unknown come oggi
```

Le transizioni dopo `proposed` le fa **solo** l'esecutore root. Gli advice esistenti (`advice.json`) vengono letti e migrati nel registro senza perdere niente; `GET /api/advice` e
il tool `intrusion_advice` continuano a rispondere come oggi (vista sugli item `kind = advice`).

Dove stanno i dati (due proprietari, nessuno scrive i file dell'altro):

- **proposte**: le scrive il server web nella sua `StateDirectory` (`/var/lib/xrcopilotlab-intrusion-mcp`);
- **decisioni ed esiti** (approvato, rifiutato, applicato, confermato, rollback, verifica): li scrive solo l'esecutore
  root in una directory sua (es. `/var/lib/xrcopilotlab-remediation`, gruppo del servizio in lettura, come lo stato
  dell'audit). Il server li legge e li unisce alle proposte per mostrare lo stato. Una proposta che il server dice
  "approvata" non conta: conta solo il file dell'esecutore.

Logica pura (validazione, transizioni ammesse, dedup, scadenze, limite elementi, unione proposte+esiti) in
`Core/Fixes`; persistenza in `Server/Fixes`.

### Il catalogo

Codice nel repository, mai configurazione esterna. Ogni azione dichiara:

- `id`, titolo e spiegazione in linguaggio semplice (italiano, per la pagina);
- `fixes`: gli ID di verifica che risolve;
- `parameters`: schema chiuso (spesso nessuno);
- `risk`: `low` | `lockout` (può chiudere fuori qualcuno) — le `lockout` richiedono **conferma** entro un tempo;
- `level` indicativo (`proteggi` | `blindato`), per i livelli futuri;
- `precheck`: condizioni senza le quali non si parte (es. "esiste almeno una chiave SSH autorizzata per un utente con
  sudo" prima di togliere le password);
- `apply`, `rollback`;
- `verify`: **controllo della configurazione effettiva fatto dall'esecutore**, non la sparizione del finding (alcuni
  finding dipendono dal traffico: `waf-detection-only` scatta solo con alert WAF, quelli SSH solo con la porta
  pubblica, quindi il loro silenzio non prova niente). Es. `sshd -T` riporta `passwordauthentication no`, `nginx -T`
  non contiene protocolli vecchi, `SecRuleEngine On` effettivo. Più un controllo di salute (servizio attivo, config
  valida); il controllo HTTP locale di sito e pagina è stato tolto (l'esecutore non ha rete, vedi Esecutore);
- `manual`: i comandi equivalenti da mostrare a chi preferisce farlo a mano o non ha installato l'esecutore.

Catalogo iniziale (proposta, rivedibile):

| Azione | Risolve | Rischio | Cosa fa / rollback |
|---|---|---|---|
| `enable-auto-updates` | `updates-auto-off` | low | abilita `unattended-upgrades` **se già installato** (precheck; altrimenti mostra i comandi manuali) / disabilita |
| `install-fail2ban` | `fail2ban-missing` | low | **solo manuale**: mostra `install.sh --with fail2ban` (serve rete e il pacchetto) |
| `ssh-disable-root-login` | `ssh-root-login` | lockout | drop-in `sshd_config.d` `PermitRootLogin no`, `sshd -t`, reload / rimuove il drop-in |
| `ssh-disable-password-auth` | `ssh-password-auth` | lockout | drop-in `PasswordAuthentication no` (precheck chiavi), `sshd -t`, reload / rimuove il drop-in |
| `nginx-modern-tls` | `tls-old-protocols` | lockout | `ssl_protocols TLSv1.2 TLSv1.3` in un file incluso, `nginx -t`, reload / ripristina il file |
| `waf-enable-blocking` | `waf-detection-only` | lockout | `SecRuleEngine On` (API del toolkit sempre esclusa), `nginx -t`, reload / `DetectionOnly` |

Esclusi di proposito: tutto ciò che tocca UFW/iptables, Docker, account e chiavi SSH degli utenti, e tutto ciò che
installa pacchetti (l'esecutore non ha rete). Un'azione "solo manuale" si può proporre come le altre; l'esecutore la
rifiuta e la pagina/CLI mostrano i comandi.

### Esecutore (`xrc-remediate`)

- Stesso binario, primo argomento `remediate` (come `audit`), lanciato come **root** dallo script `xrc-remediate`
  (si rilancia con `sudo` come `xrc-audit`). Installato **solo** con `install.sh --with remediation` (schema
  guardians). Gira in un'unità transitoria ristretta come l'audit (`systemd-run` con `PrivateNetwork=true`, capability
  e percorsi scrivibili limitati a quelli dell'azione: `sshd_config.d`, i file inclusi di nginx/ModSecurity, la
  configurazione di apt, la propria directory di stato).
- Comandi:
  - `xrc-remediate status` — proposte aperte e in corso. Per ogni proposta mostra **prima** la spiegazione del
    catalogo (cosa farà, rischio, come si torna indietro), **poi** il motivo dichiarato dal proponente, marcato come
    testo arrivato da fuori.
  - `xrc-remediate show <id>` — dettaglio, con i comandi `manual` equivalenti.
  - `xrc-remediate approve <id>` — chiede conferma interattiva (`s/N`), esegue `precheck`, applica, verifica. Un
    solo passo: niente coda, niente servizio in ascolto.
  - `xrc-remediate reject <id>`.
  - `xrc-remediate confirm <id>` — per le azioni `lockout`.
  - `xrc-remediate undo <id>` — torna indietro di proposito dopo `done`.
  - `xrc-remediate catalog`.
- **Non si fida della proposta**: rilegge l'azione dal catalogo **compilato nel binario**, valida i parametri contro
  lo schema; un `actionId` sconosciuto, un'azione "solo manuale" o parametri fuori schema = rifiuto registrato. Mai
  `bash -c` su testo ricevuto: ogni passo è codice C# o un comando fisso con argomenti validati.
- **Conferma-o-rollback** per le azioni `lockout`: dopo l'applicazione `approve` programma il rollback (default 10
  min, `systemd-run --on-active`) e stampa: *"Apri una NUOVA sessione SSH e lancia `xrc-remediate confirm <id>`. Se
  non ci riesci, fra 10 minuti torna tutto com'era."* Se la verifica di salute fallisce, rollback immediato.
  L'istruzione di conferma dipende dall'azione (campo `ConfirmInstruction` del catalogo): per le azioni SSH una nuova
  sessione SSH; per `nginx-modern-tls` e `waf-enable-blocking` aprire il sito e la pagina di monitoraggio da un browser,
  poi `sudo xrc-remediate confirm <id>` anche dalla sessione attuale.
- **Controllo di salute locale via HTTP: tolto.** L'esecutore gira con `PrivateNetwork=yes`, quindi non può
  raggiungere né il sito né la pagina in locale; la verifica resta sulla configurazione effettiva (`sshd -T`,
  `nginx -T`, `nginx -t`) e sul servizio attivo, e la prova che il sito risponde la fa la persona prima di confermare.
- **La rete di sicurezza non dipende da `proposals.json`.** Ogni decisione porta l'`ActionId` applicato (scritto su
  `applying` e ripetuto sulle successive): `confirm`, `undo` e `rollback-due` prendono l'azione solo da
  `decisions.json` e funzionano anche se la proposta manca, è cambiata o il file è danneggiato (file vecchi senza
  `ActionId`: si usa la proposta se c'è, altrimenti rifiuto esplicito). `approve --expect-action <id>`: lo script
  passa l'azione che ha mostrato e l'esecutore rifiuta se nel frattempo è cambiata.
- **Riavvio.** I timer di ritorno sono transitori: `xrcopilotlab-remediation-boot.service` (oneshot all'avvio, stessa
  sandbox) lancia `remediate rollback-overdue`, che riporta indietro le azioni `lockout` scadute o interrotte a metà e
  riprogramma i timer di quelle ancora nella finestra. Un timer scattato in anticipo (orologio spostato indietro) si
  riprogramma per il tempo che manca; i rollback aspettano il lock fino a 10 minuti.
- **Verifica**: l'esito `verified` / `unverified` viene dal `verify` dell'azione; in più l'esecutore lancia l'audit,
  così posture e pagina si aggiornano.
- Senza esecutore installato: le proposte si vedono (pagina, MCP) con i comandi `manual`; la persona li esegue a mano.
  Le raccomandazioni libere funzionano come gli advice di oggi.

### MCP

Nuovi tool (stesso `IntrusionTools`, istruzioni del server aggiornate):

- `intrusion_fix_catalog` (lettura): azioni disponibili, cosa risolvono, rischio, se l'esecutore è installato.
- `intrusion_propose_fix` (scrittura, ruolo `propose`): `actionId` + parametri + `findingId` + motivo, **oppure**
  raccomandazione libera (`title`, `recommendation`, `command?`). Risponde con l'id e lo stato `proposed`, e dice
  chiaramente che serve l'approvazione di una persona sul server: `xrc-remediate approve <id>` via SSH.
- `intrusion_fixes` (lettura): proposte con stato, storia ed esito della verifica.

Il tool di scrittura controlla il ruolo `propose` della chiave chiamante e restituisce un errore chiaro se manca;
`ReadOnly = false` solo su quello. Limiti di lunghezza come `AdviceLimits`; dedup: una proposta `action` aperta per
lo stesso `actionId` non viene duplicata (si restituisce quella esistente).

### REST

- `POST /api/fixes` (ruolo `propose`) — stesso contenuto del tool.
- `GET /api/fixes?hours=` (`query`), `GET /api/fixes/{id}`.
- `/api/advice` invariato.

### Pagina

Resta **in sola lettura** (nessuna modifica a nginx). La scheda "Da sistemare" diventa la vista del registro: per
ogni proposta fonte, cosa farà (testo del catalogo), rischio, motivo del proponente, stato; il comando da copiare per
decidere (`xrc-remediate approve <id>`) oppure, per le azioni manuali e le raccomandazioni libere, i comandi da
eseguire. Per `awaiting-confirm` un avviso ben visibile con il tempo che resta. Tutto il testo proveniente da fuori
resta escapato.

### Lab

Il server del lab (`lab-01`) installa l'esecutore, così la demo mostra il giro completo: Claude Desktop (o la console)
propone `ssh-disable-password-auth`, `xrc-remediate approve` sul server approva, l'esecutore applica, la mappa mostra gli attacchi SSH a
password che falliscono, la verifica diventa `verified`; e un caso di rollback (nessuna conferma).

### Collegare Claude Desktop (README)

Ponte `mcp-remote` in `claude_desktop_config.json` con `--header X-API-Key:${KEY}` e una chiave con ruolo `propose`
(che può solo proporre). Da verificare durante l'implementazione la sintassi corrente di `mcp-remote`.

## Lasciato al costruttore

- Nomi esatti di classi, file, opzioni di configurazione (`Remediation:*`), formato dei file di coda/esito.
- Come l'esecutore rilegge il registro senza conflitti con il server (lock o file per id).
- Come si comporta nel deploy Docker (`xrc-docker-start`), purché resti opt-in e con le stesse regole.
- Test: unitari per catalogo/transizioni/validazione in `Core`; integrazione dell'esecutore nel lab.
- Testo della pagina e del README (italiano semplice nella pagina, inglese nel README come il resto).

## Scelte mie da controllare

- Ruolo `query` come default; nessun ruolo né API per approvare.
- Scadenza delle proposte non approvate: 7 giorni. Finestra di conferma: 10 minuti.
- Catalogo iniziale delle sei azioni sopra, di cui `install-fail2ban` solo manuale e `enable-auto-updates` solo se il
  pacchetto c'è; esclusi firewall, Docker, account, installazioni.
- Verifica sulla configurazione effettiva (non sul silenzio del finding).
- Solo `Server:Mode=logs`; `collector` fuori dalla parte 1.
- Decisioni ed esiti scritti solo dall'esecutore root, in una directory sua.
- Gli advice da `/api/advice` restano sempre raccomandazioni libere.

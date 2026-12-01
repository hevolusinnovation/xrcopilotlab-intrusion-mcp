# Amministratori fidati e modifiche del toolkit — design

Data: 2026-12-01 · Stato: approvato dal cliente ("si procedi") · Ramo: `feat/trusted-admin`

## Perché

Su sentinel, dopo una giornata di manutenzione, la pagina mostra come **critici** l'IP dell'ufficio (37.101.113.218) e
il Mac dell'amministratore nella VPN (192.168.10.20), "porta sul retro", il badge **COMPROMESSO** e le posture
`incident-ssh-login`, `audit-persistence-new/changed` in rosso. Sono tutti falsi positivi:

- centinaia di accessi SSH **con chiave** (le password sono disattivate) e Suricata "SSH Scan" per le connessioni ravvicinate;
- alert Falco (account creato, file sudoers letto) causati da `install.sh`, collegati alla sessione SSH aperta (`ssh-session`);
- nuove unità systemd scritte da `install.sh` (`xrcopilotlab-egress-*`, `xrcopilotlab-remediation-boot`).

Un cliente non esperto o non capisce più cosa è vero, o smette di guardare. Ogni aggiornamento li rigenera.

## Obiettivi

1. **Indirizzi fidati**: reti/indirizzi da cui l'amministrazione lavora. Mai attaccanti, mai critici, mai sulla mappa;
   la loro attività resta visibile a parte come "accessi di amministrazione".
2. **Intrusione SSH solo se c'è una password**: `incident-ssh-login` e il tipo `LoginAfterFailures` scattano solo per un
   accesso riuscito con password (o keyboard-interactive), non con chiave.
3. **Modifiche del toolkit riconosciute**: i file che `install.sh` scrive (unità systemd, sudoers, utenti/gruppi) non
   diventano "persistenza nuova/cambiata" né "COMPROMESSO".

## Anti-obiettivi

- Non nascondere un compromesso vero: un alert Falco **fuori** dalle finestre d'installazione resta un alert, anche se
  la sessione è di un IP fidato (un PC dell'amministratore può essere compromesso). Viene solo etichettato "sessione di
  amministrazione" e non porta a `incident-ssh-login`.
- Nessun riconoscimento per **nome** (un attaccante può chiamare un servizio `xrcopilotlab-qualcosa`): solo per
  **hash** del contenuto che il toolkit ha scritto.

## Design

### 1. Indirizzi fidati
- Configurazione `Site:TrustedSources` (lista di IP/CIDR v4/v6), da `site.env` (`Site__TrustedSources__0=…`), scritta da
  `install.sh` con la variabile `TRUSTED_SOURCES="37.101.113.218 10.88.0.0/24 192.168.10.0/24"` (stesso stile di
  `SITE_TITLE`; validata; vuota = nessuna). Riga anche nel README e in `docs/vps-aruba.md`.
- `ThreatAnalyzer`: gli eventi il cui `SourceIp` sta in una rete fidata non entrano nei report degli attaccanti, nei punti
  della mappa, nelle campagne, nei totali degli attacchi; i ban (fail2ban/CrowdSec) restano veri e visibili.
- `SummaryResult` guadagna `AdminActivity`: per ogni indirizzo fidato visto, conteggi (accessi SSH riusciti, fallimenti,
  blocchi firewall, alert IDS/WAF) e ultimo evento. La pagina (scheda protetta "Stato server") mostra un riquadro
  "Accessi di amministrazione"; la Mappa pubblica no.
- `HostAlertLinker`: un alert collegato a una sessione SSH di un IP fidato prende `LinkedBy = "admin-session"` invece di
  `"ssh-session"`; resta tra gli `HostAlerts` (visibile, non nascosto) ma non fa scattare `incident-ssh-login`.
- Strumenti MCP e `/api/ips/{ip}` per un IP fidato rispondono con i dati e `trusted: true`.

### 2. Intrusione SSH solo con password
- `AcceptedLogin` porta già il metodo (`password|publickey|keyboard-interactive/pam`). `LoginAfterFailures` (e quindi
  `incident-ssh-login`) richiede un accesso riuscito con `password` o `keyboard-interactive/pam` dopo i fallimenti.
  Un accesso con chiave dopo fallimenti (tipico: password sbagliata, poi chiave) non è un'intrusione.

### 3. File scritti dal toolkit
- `install.sh` (e `xrc-egress`/`xrc-remediate` quando scrivono unità) registra ogni file di persistenza che scrive in un
  manifesto root-only-writable `/var/lib/xrcopilotlab-toolkit/managed.tsv`: percorso, sha256, quando.
  Leggibile dal servizio. Scrittura atomica, idempotente (sostituisce la voce dello stesso percorso).
  *Nota d'implementazione*: non in `/var/lib/xrcopilotlab-intrusion-mcp`, che è lo `StateDirectory` del servizio e di
  proprietà del suo utente (potrebbe sostituire un file di root lì dentro): una directory di root a parte, 0755, file 0644.
- `AuditChecks`: una voce di persistenza il cui `Hash` è uguale a quello del manifesto per lo stesso percorso è "del
  toolkit": esclusa da `audit-persistence-new/changed`. Se l'hash differisce, resta segnalata (qualcuno ha toccato un file
  del toolkit).
- **Finestre d'installazione**: `install.sh` scrive inizio e fine in `/var/lib/xrcopilotlab-toolkit/maintenance.log`
  (una riga per evento: `start|end <UTC ISO> <versione>`). Gli alert Falco di tipo account/sudoers/persistenza dentro una
  finestra (±2 min) sono etichettati "manutenzione del toolkit": visibili, non contano per il badge COMPROMESSO né per
  gli incidenti. Una finestra `start` senza `end` vale al massimo 60 minuti.

## Test
- Unit: reti fidate (v4/v6, CIDR, IP singolo, input non valido rifiutato), esclusione da report/mappa/totali, presenza in
  `AdminActivity`; `LinkedBy = admin-session`; `incident-ssh-login` non scatta con publickey e scatta con password;
  manifesto (stesso hash → escluso, hash diverso → segnalato, file mancante/illeggibile → comportamento di oggi);
  finestre (dentro/fuori, start senza end).
- Sul VPS: `TRUSTED_SOURCES` impostato, i due indirizzi spariscono dai critici e dalla mappa, compare il riquadro
  "Accessi di amministrazione"; reinstallazione → nessun nuovo "persistenza"/COMPROMESSO.

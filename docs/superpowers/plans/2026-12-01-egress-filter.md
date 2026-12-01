# Filtro in uscita (DNS + IP) — piano di implementazione

> **Per chi esegue:** un task alla volta, test prima del codice, commit a fine task. Checkbox `- [ ]` per seguire.

**Obiettivo:** sentinel filtra il traffico che esce dalla VPN: DNS con lista minacce e pagina "Bloccato da AES
Sentinel", IP malevoli respinti nel firewall; prima in osservazione, il blocco si accende con `xrc-remediate approve`.

**Architettura:** guardiano `egressfilter` (Unbound + RPZ, ipset, nginx per la pagina di blocco, timer di
aggiornamento) gestito dal comando root `xrc-egress`; il binario .NET genera le liste (`egress build`), legge gli eventi
(`EgressLogParser`), espone due controlli di postura e due azioni del catalogo. Le azioni cambiano solo **file di
modalità** e fanno ripartire unità di sistema: la sandbox dell'esecutore ha `PrivateNetwork=yes` e non può toccare
firewall o resolver.

**Tecnologie:** .NET 10, xUnit, bash, Unbound 1.19 (Ubuntu 24.04), ipset 7.19, iptables, rsyslog, nginx, systemd.

**Spec:** `docs/superpowers/specs/2026-12-01-egress-filter-design.md`

## Vincoli globali

- Lingua: testi per l'utente (pagina, messaggi, catalogo, docs) in **italiano**; commenti nel codice in inglese, come oggi.
- Indirizzi: resolver e pagina di blocco solo su `10.88.0.1` (e `<prefisso6>::1` se IPv6 della VPN è attivo), mai su
  internet. Lettura da `WG_SUBNET` / `WG_SUBNET6` di `/etc/xrcopilotlab-vpn/vpn.env`, non valori fissi.
- File di modalità: `/etc/xrcopilotlab-egress/dns-mode` e `/etc/xrcopilotlab-egress/ip-mode`, contenuto esattamente
  `observe` o `block` (+ newline). L'installazione scrive `observe` solo se il file non esiste.
- Allow list: `/etc/xrcopilotlab-egress/allow.list`, un dominio o una rete CIDR per riga, `#` commento.
- Stato: `/var/lib/xrcopilotlab-egress/` (liste generate, `state.json`), log eventi `/var/log/xrcopilotlab-egress.log`
  (rsyslog, `syslog:adm 0640`, logrotate 30 giorni).
- Zona RPZ: nome `xrc-threats`, file `/var/lib/xrcopilotlab-egress/threats.rpz`; dominio di prova sempre presente
  `xrc-egress-test.invalid`; IP di prova sempre nel set: `192.0.2.1/32` (TEST-NET-1).
- Set IP: `xrc-egress-bad4` (hash:net inet), `xrc-egress-bad6` (hash:net inet6). Catena `XRCEGRESS`, prefisso LOG
  `XRC-EGRESS ` (con spazio finale).
- Privacy: niente `log-queries`, si registra solo ciò che la RPZ applica e ciò che il set IP intercetta. Gli eventi di
  uscita **non** diventano attaccanti né punti sulla mappa.
- Liste: domini da HaGeZi TIF in formato RPZ (`https://raw.githubusercontent.com/hagezi/dns-blocklists/main/rpz/tif.medium.txt`,
  ripiego `tif.mini.txt` se Unbound supera 600 MB RSS); IP da Spamhaus DROP v4/v6
  (`https://www.spamhaus.org/drop/drop_v4.json`, `drop_v6.json`) e Feodo
  (`https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt`).
- Un aggiornamento che fallisce un controllo lascia le liste precedenti. Nuova lista accettata solo se ha almeno
  metà delle voci della precedente buona (e almeno 1000 domini / 100 reti alla prima).
- Nessun push su origin; nessuna modifica al checkout principale `/Users/gzileni/Hevolus/xrcopilotlab-intrusion-mcp`.

## Punti da sorvegliare in revisione

1. Allow list che contiene un dominio padre (`example.com`) deve togliere anche le voci figlie (`a.example.com`).
2. Riga di lista con caratteri strani (spazi, `;`, unicode, `..`) → scartata, mai copiata nella zona (iniezione di
   direttive RPZ/Unbound).
3. Riavvio del server: set IP ricaricati **prima** che WireGuard salga, altrimenti la regola punta a set vuoti
   o inesistenti e `xrc-vpn firewall up` fallisce.
4. Un evento di uscita con IP sorgente `192.168.10.x` non deve comparire tra gli attaccanti né in `banned`/mappa.
5. Rollback di un'azione: il file di modalità torna `observe` e l'unità viene riavviata anche se il file salvato
   mancava (prima installazione).

---

### Task 1: generatore delle liste (`egress build`)

**File:**
- Crea: `src/XrCopilotLab.Intrusion.Mcp.Core/Egress/EgressLists.cs`
- Crea: `src/XrCopilotLab.Intrusion.Mcp.Server/Egress/EgressCommand.cs`
- Modifica: `src/XrCopilotLab.Intrusion.Mcp.Server/Program.cs:28-33` (dispatch `egress` come `audit`/`remediate`)
- Test: `tests/XrCopilotLab.Intrusion.Mcp.Core.Tests/Egress/EgressListsTests.cs`, `.../Egress/EgressCommandTests.cs`

**Interfacce prodotte:**
- `public static class EgressLists` con:
  - `IReadOnlyList<string> ParseRpzDomains(IEnumerable<string> lines)` — prende `d CNAME .` e `*.d CNAME .`,
    restituisce domini minuscoli senza punto finale, unici, validi (`^[a-z0-9_]([a-z0-9_-]{0,62}[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]{0,62}[a-z0-9_])?)+$`, max 253).
  - `IReadOnlyList<string> ParseNetworks(IEnumerable<string> lines)` — righe testo (Feodo: IP per riga, `#` commento)
    e righe JSON Spamhaus (`{"cidr":"1.2.3.0/24",...}`); restituisce CIDR normalizzati (IP singolo → `/32` o `/128`).
  - `Allow ParseAllow(IEnumerable<string> lines)` → record con domini e reti.
  - `string BuildRpz(IReadOnlyList<string> domains, Allow allow, string blockV4, string? blockV6, long serial)` —
    intestazione `$TTL 300`, SOA/NS `localhost.`, poi per ogni dominio non coperto dall'allow list:
    `d A <blockV4>` e `*.d A <blockV4>` (+ AAAA se `blockV6`), più sempre `xrc-egress-test.invalid`.
  - `string BuildIpsetRestore(string set, IReadOnlyList<string> nets, Allow allow, bool v6)` — `create <set>-new
    hash:net family inet|inet6 maxelem 262144 -exist`, `flush <set>-new`, `add <set>-new <cidr>` (escluse le reti
    contenute in una rete dell'allow list), più `192.0.2.1/32` nel v4.
- `EgressCommand.Run(string[] args, TextWriter output)`: `egress build --domains <file> --ipv4 <file>... --ipv6 <file>...
  --allow <file> --out <dir> --block4 <ip> [--block6 <ip>] [--min-domains N] [--min-nets N]`. Scrive in `--out`
  `threats.rpz`, `bad4.ipset`, `bad6.ipset`, `counts.json` (`{"domains":n,"nets4":n,"nets6":n}`). Exit 0 ok, 1 lista
  rifiutata (sotto il minimo, file mancante), 2 uso sbagliato. Nessun accesso di rete.

- [ ] Test: `ParseRpzDomains` accetta le due forme, unifica, scarta `bad domain`, `a..b`, `x;y`, `ünï.com`, righe `;`/`$TTL`/SOA.
- [ ] Test: `ParseNetworks` legge JSON Spamhaus, testo Feodo, IP singoli; scarta `999.1.1.1`, `1.2.3.0/33`.
- [ ] Test: `BuildRpz` — allow `example.com` toglie `example.com` e `a.example.com`; dominio di prova sempre presente;
      nessuna riga diversa da `^(\*\.)?[a-z0-9_.-]+ (A|AAAA) [0-9a-f.:]+$` dopo l'intestazione.
- [ ] Test: `BuildIpsetRestore` — allow `10.0.0.0/8` toglie `10.1.0.0/16`; `192.0.2.1/32` sempre nel v4; nome `-new`.
- [ ] Test: `EgressCommand` con file temporanei: exit 0 e i quattro file; exit 1 con meno di `--min-domains`; exit 2 senza `--out`.
- [ ] Implementa, `dotnet test`, commit `feat(egress): generatore delle liste di blocco (egress build)`.

### Task 2: eventi di uscita

**File:**
- Modifica: `src/XrCopilotLab.Intrusion.Mcp.Core/Models/LogEvent.cs` (`LogEventKind.EgressBlock`, `LogOrigin.Egress`)
- Crea: `src/XrCopilotLab.Intrusion.Mcp.Core/Parsing/EgressLogParser.cs`
- Modifica: `src/XrCopilotLab.Intrusion.Mcp.Core/Sources/LogLines.cs` (`LogNames.Egress`, `LogSet.Egress`, `TryParse`)
- Modifica: `src/XrCopilotLab.Intrusion.Mcp.Server/Sources/FileLogSource.cs` (`EgressFiles`, default
  `/var/log/xrcopilotlab-egress.log*`), `deploy/linux/appsettings.Production.json`, `src/.../appsettings.json`
- Modifica: `src/XrCopilotLab.Intrusion.Mcp.Core/Analysis/ThreatAnalyzer.cs:89` (escludi `EgressBlock` dai report),
  `src/XrCopilotLab.Intrusion.Mcp.Core/Queries/IntrusionQueries.cs:152-165` (totale `EgressBlocks`)
- Modifica: `src/XrCopilotLab.Intrusion.Mcp.Server/wwwroot/index.html` (scheda protetta "Stato server": riquadro
  "Siti e indirizzi bloccati in uscita", ultimi 20, dominio/IP, dispositivo, osservato/bloccato)
- Test: `tests/.../EgressLogParserTests.cs`, aggiunte in `ThreatAnalyzerTests.cs`

**Formato righe** (dal file rsyslog, prefisso syslog standard letto da `SyslogLine.TryParse`):
- Unbound: programma `unbound`, testo contenente `rpz: applied [xrc-threats] <qname>. <azione> <client>@<porta> <qname>. <qtype> IN`.
  `<azione>` = `local-data` (blocco) o `disabled` (osservazione). → `LogEvent(Kind: EgressBlock, Origin: Egress,
  SourceIp: client, Path: qname senza punto, Rule: "dns", Detail: "block"|"observe", Protocol: qtype, Outbound: true)`.
- Kernel: programma `kernel`, testo con `XRC-EGRESS ` e `SRC=`, `DST=`, `PROTO=`, `DPT=` opzionale, e prefisso
  `XRC-EGRESS block ` o `XRC-EGRESS observe `. → `EgressBlock`, `Rule: "ip"`, `SourceIp: SRC`, `Path: DST`,
  `TargetPort: DPT`, `Protocol: PROTO`, `Detail` come sopra, `Outbound: true`.
- La riga reale di Unbound va confermata sul VPS nel Task 6; il parser accetta spazi multipli e il prefisso
  `[pid:thread] info: `.

- [ ] Test parser: riga unbound blocco, riga unbound osservazione, riga kernel con e senza DPT, riga UFW ignorata, riga con qname non valido scartata.
- [ ] Test: evento `EgressBlock` con `SourceIp` non crea un report in `ThreatAnalyzer.Reports` né un punto in `Summary`, ma conta in `Totals.EgressBlocks`.
- [ ] Implementa (parser, dispatch, opzioni, analyzer, totale, riquadro pagina con testo escapato come il resto della pagina).
- [ ] `dotnet test`, commit `feat(egress): eventi dei blocchi in uscita, fuori dalla mappa degli attacchi`.

### Task 3: stato del guardiano, postura, catalogo, azioni

**File:**
- Modifica: `src/XrCopilotLab.Intrusion.Mcp.Server/Sources/SystemHostInspector.cs:48-68` — due voci
  `GuardianFacts("egress-dns", …)` e `("egress-ip", …)`: `Installed` = esiste `/etc/xrcopilotlab-egress/dns-mode`
  (risp. `ip-mode`); `Mode` = `"detection"` per `observe`, `"blocking"` per `block`; `Log` =
  `/var/log/xrcopilotlab-egress.log`; `RulesUpdated` = mtime di `/var/lib/xrcopilotlab-egress/threats.rpz`
  (risp. `bad4.ipset`). Stesso nelle `SimulatedHostInspector`.
- Modifica: `src/XrCopilotLab.Intrusion.Mcp.Core/Guard/PostureChecks.cs` — `egress-dns-observe-only`,
  `egress-ip-observe-only` (Severity Low, area `"network"`), aggiunti a `ConfigurationIds`; testo pagina in
  `index.html` FINDINGS.
- Modifica: `src/XrCopilotLab.Intrusion.Mcp.Core/Fixes/FixCatalog.cs` — due voci (sotto).
- Crea: `src/XrCopilotLab.Intrusion.Mcp.Core/Remediation/Actions/EgressBlockingAction.cs` (una classe, due istanze
  statiche `Dns` e `Ip`); registra in `RemediationActions.cs`.
- Modifica sandbox (tre posti, uguali): `RemediateCommand.cs:39-45` `ReadWritePaths` + `-/etc/xrcopilotlab-egress`;
  `deploy/linux/xrc-remediate:30`; `deploy/linux/guardians.sh:597`.
- Test: `PostureTests.cs`, `FixCatalogTests.cs` (conteggio 8), `Remediation/ActionTests.cs` (conteggio 7 + casi),
  `RemediateCommandTests.cs` (sandbox contiene il nuovo percorso; i due test di uguaglianza restano verdi).

**Catalogo:**
| Id | Titolo | Fixes | Rischio | Livello |
|---|---|---|---|---|
| `egress-dns-blocking` | I siti malevoli vengono bloccati | `egress-dns-observe-only` | Lockout | `proteggi` |
| `egress-ip-blocking` | Gli indirizzi malevoli vengono bloccati | `egress-ip-observe-only` | Lockout | `proteggi` |
ManualCommands: `echo block | sudo tee /etc/xrcopilotlab-egress/dns-mode && sudo systemctl restart xrcopilotlab-egress-apply.service`
(e `ip-mode`). Confirm: "Da un dispositivo dell'ufficio o dal telefono con la VPN apri un sito qualunque e
http://xrc-egress-test.invalid (deve comparire la pagina di blocco), poi lancia `sudo xrc-remediate confirm {id}`".

**Azione** (`Id`, `ModeFile`, `CheckKey` = `dns`|`ip`):
- Precheck: il file di modalità esiste e vale `observe`; `/var/lib/xrcopilotlab-egress/state.json` esiste e riporta
  `<CheckKey>.loaded >= 1000` (dns) o `>= 100` (ip); `systemctl is-active unbound` per dns.
- Apply: `SaveAndWrite(modeFile, "block\n")`, poi `Systemctl(h, "restart", "xrcopilotlab-egress-apply.service")`;
  se fallisce, `Restore` + restart e `Fail`.
- Verify: rilegge `state.json` (riscritto da `xrcopilotlab-egress-apply.service`, che dopo aver applicato fa la prova
  dal vero: `dig @10.88.0.1 xrc-egress-test.invalid` = `10.88.0.1` e `dig @10.88.0.1 quad9.net` risolve, oppure
  `iptables -C XRCEGRESS … REJECT` presente e `ipset test xrc-egress-bad4 192.0.2.1`); richiede
  `<CheckKey>.mode == "block"` e `<CheckKey>.probe == "ok"` e `appliedAt` successivo all'inizio dell'Apply.
- Rollback: `Restore` del file di modalità; se mancava la copia, scrive `observe\n`; poi restart dell'unità.

- [ ] Test postura: entrambe scattano con `Mode == "detection"`, nessuna con `"blocking"` o guardiano assente.
- [ ] Test azioni con `FakeHostSystem`: precheck rifiuta modalità già `block`, `state.json` mancante, liste sotto il minimo;
      apply scrive `block` e fa restart; verify ok/ko su `state.json`; rollback rimette `observe` anche senza copia.
- [ ] Implementa, `dotnet test`, commit `feat(egress): postura e azioni del catalogo per accendere il blocco`.

### Task 4: lato server (bash, systemd, nginx)

**File:**
- Crea: `deploy/linux/xrc-egress` (root; `status`, `update`, `allow <dominio|cidr>`, `unallow`, `test <dominio>`,
  `apply` usato da systemd, `firewall-hook` usato da xrc-vpn). Niente comando per cambiare modalità.
- Modifica: `deploy/linux/guardians.sh` — `GUARDIANS_SUPPORTED` + `egressfilter`; `guardian_egressfilter()`; ramo in
  `guardians_start()`.
- Modifica: `deploy/linux/xrc-vpn` `firewall_up` — dopo `chains_up 4` (e 6), se `/usr/local/sbin/xrc-egress` esiste,
  `xrc-egress firewall-hook` che crea i set se mancano (`ipset create -exist`), crea/svuota `XRCEGRESS` e aggiunge in
  `XRCVPN-FWD` `-i wgxrc -m set --match-set xrc-egress-bad4 dst -j XRCEGRESS` (e v6). Deve stare prima delle ACCEPT di uscita.
- Modifica: `deploy/linux/install.sh` — nessuna nuova variabile obbligatoria; `--with egressfilter` richiede
  `wireguard` già installato con `WG_EGRESS=on`, altrimenti messaggio chiaro ed exit 1.

**`guardian_egressfilter`** (idempotente):
1. `apt_install unbound ipset dnsutils`; disattiva il resolver di default di Unbound su `127.0.0.1` solo se
   lo crea il pacchetto e non serve (non toccare systemd-resolved).
2. Scrive `/etc/unbound/unbound.conf.d/xrcopilotlab-egress.conf`: `interface: 10.88.0.1` (+ v6), `ip-freebind: yes`,
   `access-control: 0.0.0.0/0 refuse`, `10.0.0.0/8 allow`, `172.16.0.0/12 allow`, `192.168.0.0/16 allow`,
   `fd00::/8 allow`, `log-queries: no`, `use-syslog: yes`, `verbosity: 0`, `rpz` zona `xrc-threats` con `zonefile`,
   `rpz-log: yes`, `rpz-log-name: xrc-threats`, e `include: /etc/xrcopilotlab-egress/unbound-mode.conf`;
   `forward-zone "."` con `forward-tls-upstream: yes` verso `9.9.9.9@853#dns.quad9.net` e
   `149.112.112.112@853#dns.quad9.net`, `tls-cert-bundle: /etc/ssl/certs/ca-certificates.crt`.
   `xrc-egress apply` scrive `unbound-mode.conf` = `rpz-action-override: disabled` dentro la clausola rpz
   (osservazione) o vuoto (blocco) — conf strutturata in modo che l'include stia dentro `rpz:`.
3. rsyslog `/etc/rsyslog.d/20-xrcopilotlab-egress.conf`: righe `kernel` con `XRC-EGRESS ` e righe `unbound` con
   `rpz: applied` → `/var/log/xrcopilotlab-egress.log` (`syslog:adm 0640`), poi `stop`; logrotate giornaliero, 30.
4. Pagina di blocco: `/var/www/xrcopilotlab-egress/index.html` (italiano, titolo e logo da `site.env`/`logo.*`,
   nome del sito letto lato client da `location.hostname` e inserito come testo, non HTML), nginx
   `/etc/nginx/sites-available/xrcopilotlab-egress-block`: `listen 10.88.0.1:80 default_server;`
   `listen 10.88.0.1:443 ssl default_server;` con certificato autofirmato
   `/etc/nginx/xrcopilotlab-egress/tls.{crt,key}`, `try_files /index.html =404`, nessun log di accesso.
   `nginx -t` o si toglie il sito.
5. Unità: `xrcopilotlab-egress-apply.service` (oneshot, `ExecStart=/usr/local/sbin/xrc-egress apply`:
   ricarica i set salvati, ricostruisce `XRCEGRESS` secondo `ip-mode` con `LOG --log-prefix "XRC-EGRESS block "`
   o `observe ` limitato a 10/min, poi `REJECT` o `RETURN`; scrive `unbound-mode.conf` secondo `dns-mode`,
   `unbound-checkconf`, `systemctl reload-or-restart unbound`; prova e scrive `state.json` atomico),
   `Before=wg-quick@wgxrc.service`, `After=network-online.target`; `xrcopilotlab-egress-update.{service,timer}`
   (giornaliero, `RandomizedDelaySec=2h`, `Persistent=true`), che scarica in una cartella temporanea con
   `curl --fail --max-time 120 --max-filesize 100M`, chiama `<APP_DIR>/XrCopilotLab.Intrusion.Mcp.Server egress build`
   (percorso del binario come lo usa `xrc-remediate`), e se esce 0 sposta i file e lancia `apply`; se fallisce
   tiene i vecchi e scrive in syslog `xrc-egress: liste non aggiornate: <motivo>`. Hardening delle unità come
   `guardian_audit` (ProtectHome, PrivateTmp, NoNewPrivileges); l'apply ha bisogno della rete dell'host.
6. File di modalità `observe` se mancanti; allow list vuota con commento se mancante.
7. UFW (se attivo): `ufw allow in on wgxrc to any port 53`, `80,443/tcp` su `wgxrc`, con commento `xrcopilotlab-egress`.
8. Se `WG_DNS` in `vpn.env` è vuoto, lo imposta a `10.88.0.1` (+ v6) e lo dice.
9. Primo `xrc-egress update` (se fallisce, lo dice ma l'installazione continua in osservazione con liste vuote).

- [ ] `bash -n` su tutti gli script; `shellcheck` se disponibile, zero errori.
- [ ] Test C# che leggono i file del repo: il sandbox resta uguale nei tre posti; `guardians.sh` contiene
      `egressfilter` in `GUARDIANS_SUPPORTED`; `xrc-egress` non ha alcun sottocomando che scriva `dns-mode`/`ip-mode`
      (cerca `-mode` scritti solo in `apply` come lettura).
- [ ] Commit `feat(egress): guardiano egressfilter, xrc-egress, pagina di blocco, aggancio a xrc-vpn`.

### Task 5: documentazione

- README: riga nella tabella `--with` (1084-1091), riga nella tabella "What it reads" (711-727), nodo nel diagramma
  (290-345), le due azioni in "The catalogue" (564), nota privacy.
- `docs/guida-vpn.md`: nuova sezione "Il filtro dei siti malevoli" dopo "Il telefono fuori sede" (DNS `10.88.0.1` su
  FRITZ!Box e app WireGuard, `xrc-egress status/allow/test`, approvazione del blocco, informativa ai dipendenti).
- `docs/vps-aruba.md`: passo 13 "Filtro in uscita".
- Commit `docs(egress): filtro in uscita nella guida VPN, nel README e nel VPS`.

### Task 6: prova su sentinel (controller, non subagente)

- Installazione dal ramo con `install.sh --with egressfilter` sul VPS (stesso modo usato per le correzioni).
- Controlli: `xrc-egress status`; RSS di Unbound (`ps -o rss`) sotto 600 MB, altrimenti `tif.mini`; da ufficio
  `nslookup quad9.net 10.88.0.1` ok, `nslookup xrc-egress-test.invalid 10.88.0.1` risponde normale (osservazione)
  e compare una riga nel log e un evento nella pagina; riga reale di Unbound confrontata con il test del parser.
- Riavvio del server: WireGuard sale, set caricati, ufficio naviga.
- Il cliente imposta DNS `10.88.0.1` sul FRITZ!Box e approva le due azioni da SSH; prova pagina di blocco e
  `xrc-egress-test.invalid`; prova del rollback (non confermare una volta).

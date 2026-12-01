# Filtro in uscita per chi passa dalla VPN — design

Data: 2026-12-01 · Stato: bozza da approvare · Ramo: `feat/egress-filter`

## Perché

Con `xrc-vpn egress on` le sedi (oggi l'ufficio, FRITZ!Box `ufficio-fritz`) e i telefoni escono su internet da
sentinel. Oggi sentinel **osserva soltanto**: Suricata e CrowdSec segnalano, nessuno blocca. Il cliente vuole che
sentinel **fermi** le destinazioni malevole conosciute (phishing, malware, server di comando) per chi passa dalla VPN,
e che chi apre un sito bloccato veda una pagina **"Bloccato da AES Sentinel"** con il motivo.

Restano fuori, per scelta: decifrare HTTPS (rompe app e banche, legge dati personali), Suricata in blocco (livello 3,
dopo), la protezione dei dispositivi (aggiornamenti, antivirus).

## Obiettivi

1. **Filtro DNS** su sentinel: un resolver sull'indirizzo della VPN (`10.88.0.1`) che risponde ai dispositivi della VPN e
   delle sedi, chiede a Quad9 cifrato (DNS over TLS) e, per i domini in lista minacce, risponde con l'indirizzo della
   pagina di blocco.
2. **Blocco IP**: il traffico dalla VPN verso indirizzi in liste pubbliche di reti malevole viene respinto nel firewall
   di sentinel, anche quando il malware non chiede un nome al DNS.
3. **Pagina "Bloccato da AES Sentinel"** con nome del sito, motivo (lista che lo contiene), cosa fare.
4. Ogni blocco diventa un **evento** del toolkit (pagina protetta e MCP), mai sulla Mappa pubblica.
5. **Prima si osserva, poi si blocca** su approvazione: stesso schema del WAF. L'installazione mette il filtro in
   sola osservazione; il blocco vero lo accende una persona con `sudo xrc-remediate approve`, con verifica e rollback.

## Non obiettivi / anti-obiettivi

- **Non** registrare la navigazione delle persone: si registra **solo ciò che viene bloccato** (o che sarebbe bloccato
  in osservazione), mai tutte le richieste DNS. Sono dati di dipendenti (GDPR, art. 4 Statuto dei lavoratori): niente
  storico completo, conservazione limitata (30 giorni, come gli altri log del toolkit), visibile solo dietro password.
- **Non** rompere internet all'ufficio: se il resolver o le liste si guastano, si torna allo stato precedente; un
  aggiornamento delle liste fallito tiene le liste vecchie.
- **Non** cambiare niente per chi non installa il filtro (opt-in come ogni guardiano).

## Approcci considerati

| | Come | Pro | Contro |
|---|---|---|---|
| **A. Unbound + RPZ, ipset (scelto)** | resolver Unbound con una zona RPZ generata dalle liste; ipset + iptables nella catena VPN | pacchetti Ubuntu, modo "solo log" nativo (`rpz-action-override: disabled`), leggero | liste da generare noi |
| B. Pi-hole / AdGuard Home | appliance DNS completa | interfaccia propria | un altro pannello e un altro servizio web da proteggere; non segue lo schema osserva→approva |
| C. Solo Quad9 come DNS dei client | nessun software | zero manutenzione | nessuna pagina di blocco, nessun evento, nessun blocco IP |

Scelta: **A**, deciso con il cliente insieme a "pagina di blocco" e "1 + 2".

## Design

### Componenti sul server

- **Guardiano `egressfilter`** (`install.sh --with egressfilter`, in `guardians.sh`). Richiede `wireguard` con
  `VPN_EGRESS=on`; altrimenti si ferma con un messaggio chiaro. Installa `unbound` e `ipset`, scrive la propria
  configurazione, installa `xrc-egress`, il timer di aggiornamento e la pagina di blocco. Idempotente come gli altri.
- **Unbound** (`/etc/unbound/unbound.conf.d/xrcopilotlab-egress.conf`, scritto dal guardiano):
  - ascolta **solo** sugli indirizzi della VPN (`10.88.0.1`, `fd…::1`), non su internet; UFW apre la 53 solo
    sull'interfaccia `wgxrc`;
  - `access-control`: rete VPN e reti delle sedi (`LAN` dei router in `xrc-vpn`), tutto il resto rifiutato;
  - inoltro a Quad9 su TLS (`9.9.9.9@853#dns.quad9.net`, `149.112.112.112@853#dns.quad9.net`): Quad9 aggiunge già il
    proprio filtro;
  - zona RPZ `xrc-threats` dal file `/var/lib/xrcopilotlab-egress/threats.rpz`; `rpz-log: yes` con nome lista;
    **osservazione** = `rpz-action-override: disabled` (registra, non cambia la risposta), **blocco** = override tolto;
  - niente log delle query (`log-queries: no`): nel log finiscono solo le righe RPZ.
- **Voci RPZ**: per ogni dominio `d` della lista, `d A 10.88.0.1` e `*.d A 10.88.0.1` (dati locali RPZ: la risposta
  punta alla pagina di blocco). Le richieste AAAA di un dominio bloccato ricevono risposta vuota, quindi il browser
  usa l'IPv4 e arriva comunque alla pagina.
- **Liste** (scaricate dal timer, giornaliero, con tempo casuale):
  - domini: HaGeZi *Threat Intelligence Feeds* (variante scelta dall'implementatore in base alla memoria; il VPS ha
    4 GB, la zona deve stare sotto ~300 MB di RSS di Unbound);
  - IP: Spamhaus **DROP** (v4 e v6) e abuse.ch **Feodo Tracker** (botnet C2).
  - **Allow list** del cliente `/etc/xrcopilotlab-egress/allow.list` (un dominio o una rete per riga): vince sempre.
  - Controlli prima di sostituire: download completo, formato atteso, numero di voci in un intervallo plausibile
    (non meno di metà dell'ultima lista buona), `unbound-checkconf` sulla zona nuova. Se un controllo fallisce: si
    tengono le liste precedenti e si scrive un evento "liste non aggiornate".
  - Sostituzione atomica (file temporaneo + rename; `ipset swap`), poi `unbound-control auth_zone_reload xrc-threats`.
- **Blocco IP**: set `xrc-egress-bad4` / `xrc-egress-bad6` (`hash:net`). `xrc-vpn firewall up` aggiunge, se
  `xrc-egress` è installato, una regola nella catena `XRCVPN-FWD` **prima** delle regole di uscita:
  `-i wgxrc -m set --match-set xrc-egress-bad4 dst -j XRCEGRESS`. La catena `XRCEGRESS` fa `LOG` (prefisso
  `XRC-EGRESS `, con limite) e poi `RETURN` in osservazione o `REJECT` in blocco. Così la regola sopravvive ai riavvii
  di WireGuard.
- **Pagina di blocco**: un server nginx su `10.88.0.1:80` e `:443` (`default_server` solo su quegli indirizzi, non
  tocca il sito `sentinel`) che risponde con una pagina statica: titolo e logo della pagina di monitoraggio
  (`SITE_TITLE`/`SITE_LOGO`), nome del sito richiesto (`$host`, escapato), motivo "il sito è in una lista di minacce
  conosciute", cosa fare ("se pensi sia un errore, chiedi all'amministratore di aggiungerlo alla allow list").
  Su HTTPS usa un certificato autofirmato: il browser mostra prima un avviso (accettato dal cliente), sui siti con
  HSTS mostra solo l'errore.
- **`xrc-egress`** (comando root, come `xrc-vpn`): `status` (modo, numero di voci, ultimo aggiornamento),
  `update` (aggiorna ora), `allow <dominio|rete>` / `unallow`, `test <dominio>` (dice se è in lista). Il modo
  (osservazione/blocco) **non** si cambia da qui: solo dalle azioni del catalogo.

### Correzioni approvate (catalogo)

Due azioni nuove in `FixCatalog` / `RemediationActions`, separate per poterle annullare una alla volta:

| Id | Cosa fa | Verifica | Rischio |
|---|---|---|---|
| `egress-dns-blocking` | toglie `rpz-action-override: disabled`, `unbound-checkconf`, reload | Unbound attivo; un dominio di prova (`xrc-egress-test.invalid`, sempre nella zona) risponde `10.88.0.1`; i domini di controllo (es. `quad9.net`) risolvono normalmente | Lockout |
| `egress-ip-blocking` | `XRCEGRESS` passa da `RETURN` a `REJECT` | regola presente; un IP di prova riservato (TEST-NET, sempre nel set) è respinto; uscita verso 1.1.1.1 ancora possibile | Lockout |

Lockout = timer di rollback di 10 minuti e conferma: "da un dispositivo dell'ufficio apri un sito qualunque, poi
`sudo xrc-remediate confirm <id>`". Precheck: guardiano installato, liste caricate con almeno N voci, modo ancora
"osservazione". Rollback: ripristino del file salvato + reload, come il WAF. La sandbox dell'esecutore va estesa ai
percorsi di Unbound e al comando `ipset`/`iptables` (stesso meccanismo `ReadWritePaths` di oggi).

Due controlli di postura nuovi (`egress-dns-observe-only`, `egress-ip-observe-only`) scattano quando il guardiano è in
osservazione: la pagina protetta e i client MCP li vedono e possono proporre le azioni.

### Eventi

- Parser `UnboundRpzParser`: righe `rpz: applied [xrc-threats] <dominio> … <client IP>` → evento `egress-dns`
  (dominio, client, lista, modo osservazione/blocco).
- Le righe kernel `XRC-EGRESS ` arrivano già dal log del kernel: un parser (o un'estensione di `UfwLogParser`) le
  trasforma in evento `egress-ip` (IP di destinazione, client, protocollo/porta).
- Gli eventi vanno nella scheda protetta e nei tool MCP esistenti; **esclusi dalla Mappa pubblica**.

### Cosa cambia per i dispositivi

- `xrc-vpn`: `VPN_DNS=10.88.0.1` (con `fd…::1`) diventa il default quando il filtro è installato, così i nuovi QR dei
  telefoni lo hanno già. I telefoni già configurati: si cambia il DNS nell'app WireGuard.
- FRITZ!Box dell'ufficio: *Rete locale › Impostazioni IPv4 › Server DNS locale* = `10.88.0.1` (passo manuale,
  scritto nella guida). Il DNS del FRITZ stesso non funziona con "tutto il traffico" (visto il 2026-12-01): i client
  devono usare direttamente `10.88.0.1`.
- Documentazione: `docs/guida-vpn.md` (sezione filtro), README (architettura + guardiano), `docs/vps-aruba.md`.

## Test

- Unit (xUnit): generatore della zona RPZ e del set IP (allow list, duplicati, formati sbagliati, liste troppo
  corte rifiutate), parser RPZ e kernel, azioni del catalogo con `IHostSystem` finto (precheck/apply/verify/rollback,
  come `WafBlockingAction`), controlli di postura.
- Sul VPS reale (sentinel): installazione, osservazione per qualche ora (eventi visibili, nessun falso positivo sui
  siti di lavoro), poi approvazione delle due azioni da SSH da parte del cliente, prova dalla rete dell'ufficio con
  il dominio di prova e con un dominio di test pubblico, rollback provato.

## Lasciato all'implementatore

- La variante esatta della lista HaGeZi (in base alla memoria misurata sul VPS).
- Se la generazione delle liste sta in `xrc-egress` (bash/awk) o in un sottocomando del binario .NET (testabile con
  xUnit). Preferenza: generatore nel binario .NET (`xrcopilotlab-intrusion-mcp egress build`), `xrc-egress` lo chiama.
- Il testo esatto della pagina di blocco, in italiano, nello stile della pagina di monitoraggio.

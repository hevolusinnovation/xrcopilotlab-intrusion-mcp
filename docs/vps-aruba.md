# Un VPS Aruba come server centrale per casa e ufficio

Questa guida porta, passo per passo, da un VPS appena comprato su Aruba Cloud a due sedi (casa e ufficio, ciascuna con
un FRITZ!Box) collegate tra loro in VPN, con il server di monitoraggio acceso. Il VPS è il **primo server di ingresso**:
i router delle sedi lo chiamano, lui le mette in contatto e intanto controlla chi bussa da internet.

Che cosa fa la VPN e come si gestiscono gli utenti è spiegato nella [guida alla VPN](guida-vpn.md); qui ci sono solo i
passi per il VPS, con i costi.

```mermaid
flowchart LR
  subgraph CASA["Casa 192.168.178.0/24"]
    PC1[PC, TV, NAS] --- F1[FRITZ!Box]
  end
  subgraph UFFICIO["Ufficio 192.168.10.0/24"]
    PC2[PC, stampante] --- F2[FRITZ!Box]
  end
  F1 -->|"VPN, in uscita"| VPS["VPS Aruba<br/>VPN + monitoraggio"]
  F2 -->|"VPN, in uscita"| VPS
  TEL[Telefono fuori sede] -->|VPN| VPS
  ATT[Chi attacca da internet] -.->|"bloccato e mostrato sulla mappa"| VPS
  F1 -.->|"internet, linea propria"| NET((Internet))
  F2 -.->|"internet, linea propria"| NET
```

**I passi in breve:**

1. comprare il VPS;
2. mettere in sicurezza il primo accesso;
3. aprire solo le porte che servono;
4. installare il pacchetto;
5. cambiare la rete dell'ufficio;
6. creare le sedi;
7. configurare i FRITZ!Box;
8. verificare;
9. aggiungere il telefono.

Tempo: circa un'ora, più l'attesa per l'attivazione del VPS.

## Quanto costa

Prezzi letti su [arubacloud.com/vps](https://www.arubacloud.com/vps/) il **14 novembre 2026**, **IVA esclusa**.
Il prezzo in promozione vale per i **primi 3 mesi**, per le attivazioni fino al 12 gennaio 2027; poi si paga il prezzo
di listino. Controllateli al momento dell'acquisto.

| Piano | vCPU | RAM | Disco | Traffico/mese | Primi 3 mesi | Poi, al mese | Va bene per |
|---|---|---|---|---|---|---|---|
| VPS H.1-1 | 1 | 1 GB | 20 GB SSD | 2 TB | 2,99 € | non indicato | troppo piccolo: no |
| VPS H.1-2 | 1 | 2 GB | 40 GB SSD | 5 TB | 3,99 € | non indicato | solo VPN, fail2ban e CrowdSec, senza Suricata |
| **VPS H.2-4** | **2** | **4 GB** | **40 GB SSD** | **25 TB** | **3,00 €** | **5,49 €** | **consigliato: tutto, Suricata compreso** |
| VPS H.4-8 | 4 | 8 GB | 80 GB SSD | 50 TB | 5,00 € | 10,49 € | se il VPS ospita anche altro (sito, gestionale) |
| Cloud VPS O2A4 (OpenStack) | 2 | 4 GB | 40 GB NVMe | 25 TB | — | 6,29 € | alternativa all'H.2-4, se a quel piano Falco manca (passo 2) |

Il piano consigliato, **VPS H.2-4**, costa **meno dell'H.1-2** pur avendo il doppio delle risorse. Ha 2 vCPU e 4 GB di
RAM: bastano per la VPN, il monitoraggio, fail2ban, CrowdSec, Falco e Suricata, che da solo chiede circa 1,5 GB. I
25 TB di traffico sono molto più di quanto due sedi si scambiano anche con copie notturne di file.

**Quanto si spende in un anno, con il VPS H.2-4:**

| | IVA esclusa | IVA 22% inclusa |
|---|---|---|
| Primo anno (3 mesi a 3,00 € + 9 mesi a 5,49 €) | 58,41 € | 71,26 € |
| Dal secondo anno (12 mesi a 5,49 €) | 65,88 € | 80,37 € |
| Al mese, a regime | 5,49 € | 6,70 € |

**Cosa non costa niente:**

- WireGuard sui FRITZ!Box, che è compreso in FRITZ!OS 7.50 e successivi (l'aggiornamento è gratuito);
- l'app WireGuard per telefono e PC;
- il pacchetto di monitoraggio con tutti i suoi componenti (fail2ban, CrowdSec, Suricata, Falco, WireGuard), che sono
  software libero.

**Facoltativo:**

- un **nome a dominio** (per esempio `vpn.miaazienda.it`), solo se volete un nome al posto dell'IP del VPS o se
  XRCopilotLab deve raggiungere il server da internet (passo 10);
- le **snapshot** e i **backup** del VPS offerti da Aruba, con il loro prezzo nel pannello. Non sono indispensabili: la
  configurazione da salvare è piccola (vedi passo 11).

## 1. Comprare il VPS

Sul sito di Aruba Cloud, *VPS* › **VPS H.2-4** › *Configura*:

- **sistema operativo**: Linux, modello **Ubuntu Server 24.04 LTS** (64 bit);
- **accesso**: aggiungete la vostra **chiave SSH** se il pannello lo permette (*Aggiungi chiave SSH*). Se non ne avete
  una, sul vostro computer:
  ```bash
  ssh-keygen -t ed25519 -C "vps-aruba"      # premete Invio alle domande, mettete una passphrase
  cat ~/.ssh/id_ed25519.pub                 # questa riga va incollata nel pannello
  ```
  Senza chiave, Aruba vi manda la password di `root` per email: la cambierete al passo 2;
- **nome del server**: per esempio `vps-sedi`.

A VPS attivo, il pannello mostra il suo **indirizzo IP pubblico** (da qui in avanti: `IP_VPS`). Annotatelo.

## 2. Primo accesso e messa in sicurezza

Dal vostro computer:

```bash
ssh root@IP_VPS
```

Sul VPS, come `root`:

```bash
apt update && apt full-upgrade -y                       # aggiornamenti
timedatectl set-timezone Europe/Rome                    # ora italiana nei log
adduser admin                                           # il vostro utente, con una password robusta
usermod -aG sudo admin
mkdir -p /home/admin/.ssh && cp ~/.ssh/authorized_keys /home/admin/.ssh/ 2>/dev/null
chown -R admin:admin /home/admin/.ssh && chmod 700 /home/admin/.ssh
```

Se non avevate una chiave SSH, copiatela ora dal vostro computer con `ssh-copy-id admin@IP_VPS`.

**Prima di chiudere la sessione di root**, aprite un secondo terminale e controllate di poter entrare come `admin`:

```bash
ssh admin@IP_VPS
sudo whoami                                             # deve rispondere: root
```

Funziona? Allora spegnete l'accesso con la password e quello diretto di `root`:

```bash
sudo tee /etc/ssh/sshd_config.d/10-sicurezza.conf <<'EOF'
PermitRootLogin no
PasswordAuthentication no
EOF
sudo systemctl restart ssh
```

Due controlli per il pacchetto di monitoraggio:

```bash
ls /sys/kernel/btf/vmlinux     # c'è? Falco funziona. Non c'è? Togliete falco al passo 4 (o scegliete il piano O2A4)
free -h; nproc                 # circa 4 GB e 2 CPU
```

## 3. Aprire solo le porte che servono

Il VPS deve rispondere da internet solo a due cose: **SSH** (per voi) e **UDP 51820** (la VPN). La pagina di
monitoraggio resta raggiungibile solo dalle sedi, attraverso la VPN.

```bash
sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw allow OpenSSH                       # meglio ancora, se casa o ufficio hanno un IP fisso:
                                             #   sudo ufw allow from <IP fisso> to any port 22 proto tcp
sudo ufw allow 51820/udp                     # la VPN
sudo ufw allow in on wgxrc to any port 8471 proto tcp     # la pagina di monitoraggio, solo dalla VPN
sudo ufw route allow in on wgxrc out on wgxrc             # il passaggio tra le sedi
sudo ufw enable
sudo ufw status verbose
```

Se il pannello Aruba offre anche un firewall per il VPS, impostatelo nello stesso modo: TCP 22 e UDP 51820 in entrata,
tutto il resto chiuso. Le due regole su `wgxrc` riguardano il traffico che arriva dentro la VPN, che il firewall del
pannello non vede.

Il pacchetto non accende e non modifica mai UFW: le regole sono vostre.

## 4. Installare il pacchetto

Sul **vostro computer**, scaricate il pacchetto per processori Intel/AMD e copiatelo sul VPS:

```bash
gh release download -R hevolusinnovation/xrcopilotlab-intrusion-mcp -p '*linux-x64.tar.gz' -p SHA256SUMS
scp xrcopilotlab-intrusion-mcp-*-linux-x64.tar.gz SHA256SUMS admin@IP_VPS:/tmp/
```

Senza `gh`, scaricate gli stessi due file dalla pagina
[delle release](https://github.com/hevolusinnovation/xrcopilotlab-intrusion-mcp/releases/latest).

Sul **VPS**:

```bash
cd /tmp && sha256sum -c SHA256SUMS --ignore-missing      # deve dire: OK
tar -xzf xrcopilotlab-intrusion-mcp-*-linux-x64.tar.gz && cd xrcopilotlab-intrusion-mcp-*-linux-x64

sudo VPN_LAN=none VPN_ENDPOINT=IP_VPS \
     DASHBOARD_ALLOW="10.88.0.0/24 192.168.178.0/24 192.168.10.0/24" \
     TRUSTED_SOURCES="IP_PUBBLICO_UFFICIO 10.88.0.0/24 192.168.10.0/24" \
     ./install.sh --with fail2ban,crowdsec,suricata,falco,wireguard,audit,remediation
```

- `VPN_LAN=none`: il VPS non ha una rete sua, fa solo da punto d'incontro (la rete del provider resta fuori dalla VPN);
- `VPN_ENDPOINT`: l'IP pubblico del VPS, a cui si collegano i FRITZ!Box e il telefono;
- `DASHBOARD_ALLOW`: la pagina di monitoraggio si apre solo dalla VPN e dalle due sedi;
- `TRUSTED_SOURCES`: gli indirizzi da cui **voi** amministrate il server (l'IP pubblico dell'ufficio, la rete della
  VPN, la rete della sede da cui lavorate), separati da spazi o virgole, IPv4/IPv6 o reti CIDR. Non diventano mai
  attaccanti né punti sulla mappa: i vostri accessi SSH, i blocchi del firewall e gli alert che generano compaiono a parte,
  nel riquadro «Accessi di amministrazione» della scheda «Stato server». Un ban resta un ban. Un valore che non è un
  indirizzo o una rete (o una rete più larga di /8 in IPv4, /32 in IPv6) ferma l'installazione; `TRUSTED_SOURCES=none`
  li dimentica, senza la variabile restano quelli di prima. Attenzione: fidarsi di tutta la rete della VPN
  (`10.88.0.0/24`) vuol dire fidarsi di **ogni** utente VPN; se nella VPN ci sono anche persone o sedi che non
  amministrano il server, mettete solo gli indirizzi VPN dei vostri dispositivi (es. `10.88.0.5`);
- se al passo 2 mancava `/sys/kernel/btf/vmlinux`, togliete `falco` dall'elenco;
- `audit` guarda il server stesso (account, chiavi SSH, cosa parte da solo); `remediation` installa `xrc-remediate`,
  con cui **voi** approvate le correzioni proposte da un agente (passo 12). Da sole non cambiano niente.

L'installazione vi chiede una **chiave di almeno 24 caratteri**, quella che userà XRCopilotLab (passo 10). Se non vi
serve subito, mettetene comunque una lunga e conservatela. Alla fine stampa:

- la **password della pagina di monitoraggio** (utente `admin`), una volta sola: salvatela in un gestore di password;
- le impostazioni della VPN, con *Internal network: none: central server*.

Date a voi stessi il permesso di gestire la VPN (poi uscite e rientrate nel VPS):

```bash
sudo usermod -aG vpn-admin admin
```

## 5. Cambiare la rete dell'ufficio

Le due sedi devono avere **reti diverse**, e i FRITZ!Box nascono tutti con `192.168.178.0/24`. Lasciate quella di casa
e cambiate quella dell'ufficio. Sul FRITZ!Box dell'ufficio, *Rete domestica › Rete › Impostazioni di rete › Indirizzi
IPv4*:

- indirizzo IPv4: `192.168.10.1`;
- maschera di sottorete: `255.255.255.0`.

I dispositivi dell'ufficio prendono il nuovo indirizzo da soli (al più, spegneteli e riaccendeteli). Le stampanti e i NAS
con un IP fisso vanno aggiornati a mano, nella rete `192.168.10.x`.

## 6. Creare le sedi sul VPS

```bash
umask 077                                        # i file che seguono li può leggere solo il vostro utente
xrc-vpn add casa-fritz    --lan 192.168.178.0/24 > casa-fritz.conf
xrc-vpn add ufficio-fritz --lan 192.168.10.0/24  > ufficio-fritz.conf
xrc-vpn reissue casa-fritz > casa-fritz.conf     # casa è stata creata prima: così conosce anche l'ufficio
```

Copiate i due file sul vostro computer e **cancellateli dal VPS**: contengono le chiavi dei router, che il server non
conserva.

```bash
# sul vostro computer
scp admin@IP_VPS:'*-fritz.conf' .
# sul VPS
rm ~/casa-fritz.conf ~/ufficio-fritz.conf
```

## 7. Configurare i FRITZ!Box

Serve FRITZ!OS **7.50 o successivo** (*Sistema › Aggiornamento*). Su ciascun FRITZ!Box, con il suo file:

1. se ci sono connessioni WireGuard di prova, **cancellatele**;
2. *Internet › Abilitazioni › VPN (WireGuard)* › **Aggiungi connessione**;
3. **Collegare reti** (LAN-LAN), poi **"La connessione è già configurata, importa le impostazioni"** (il testo può
   cambiare un poco secondo la versione);
4. caricate `casa-fritz.conf` a casa e `ufficio-fritz.conf` in ufficio, e confermate (il FRITZ!Box può chiedere di
   premere un tasto sull'apparecchio);
5. cancellate il file dal computer.

Nessuna porta da aprire sui FRITZ!Box: sono loro a chiamare il VPS, e il *keepalive* tiene il collegamento acceso
anche dietro una linea senza IP pubblico (CGNAT).

> **Da verificare sul vostro FRITZ!Box.** Il file usa come indirizzo del tunnel quello della VPN (`10.88.0.2/32`).
> Alcune versioni di FRITZ!OS, per collegare due reti, vogliono invece l'indirizzo del FRITZ!Box nella sua rete. Se
> l'importazione rifiuta il file, cambiate la riga `Address`: a casa `192.168.178.1/24`, in ufficio `192.168.10.1/24`.
> Il VPS accetta entrambe le forme.

## 8. Verificare

Sul VPS:

```bash
xrc-vpn list
```

Le due sedi devono avere un ultimo collegamento di pochi minuti fa:

```
NAME                     KIND    ADDRESS         LAST CONNECTION
casa-fritz               router  10.88.0.2       0 min ago
ufficio-fritz            router  10.88.0.3       0 min ago
```

Da un PC di casa:

- `ping 192.168.10.1` deve far rispondere il FRITZ!Box dell'ufficio;
- la stampante o le cartelle dell'ufficio si raggiungono con il loro indirizzo `192.168.10.x`;
- **https://10.88.0.1:8471** apre la pagina di monitoraggio (utente `admin`, la password del passo 4). Il browser
  avvisa che il certificato non è riconosciuto: è normale, il certificato è del VPS.

Internet continua a uscire dalla linea di ciascuna sede: il VPS porta solo il traffico tra le sedi. Se il VPS si ferma,
le sedi perdono il collegamento tra loro, non internet.

## 9. Il telefono fuori sede

```bash
xrc-vpn add mario-telefono
```

Inquadrate il QR con l'app WireGuard (passi nella [guida alla VPN](guida-vpn.md#aggiungere-un-telefono-o-un-portatile)).
Il telefono raggiunge casa, ufficio e la pagina di monitoraggio. Quando è sul Wi-Fi di casa o dell'ufficio, la VPN può
restare spenta.

## 10. Collegarlo a XRCopilotLab (facoltativo)

Per far leggere all'assistente gli allarmi del VPS serve un indirizzo `https://` raggiungibile da internet, con un nome
a dominio e un certificato. In breve:

1. puntate un nome (`guardiano.miaazienda.it`) sull'IP del VPS;
2. aprite la porta 443 (`sudo ufw allow 443/tcp`);
3. pubblicate l'API con nginx e un certificato Let's Encrypt (gratuito);
4. registrate l'indirizzo e la chiave del passo 4 in XRCopilotLab.

I dettagli sono nel README, in inglese: [Where it answers](../README.md#3-where-it-answers) e
[Register it in XRCopilotLab](../README.md#register-it-in-xrcopilotlab). Senza questo passo tutto il resto funziona:
la VPN, la protezione e la pagina di monitoraggio.

## 11. Manutenzione

| Cosa | Come | Quando |
|---|---|---|
| Aggiornamenti di sicurezza di Ubuntu | Automatici (Ubuntu li installa da solo); ogni tanto `sudo apt full-upgrade` e un riavvio | Ogni mese |
| Aggiornare il pacchetto | Scaricate la nuova versione e rilanciate `sudo ./install.sh --with ...` come al passo 4: tiene chiave, password, utenti VPN, chiave propose, correzioni già decise | A ogni nuova versione |
| Correzioni proposte | `sudo xrc-remediate status` (passo 12), oppure la scheda protetta della pagina di monitoraggio | Quando arriva una proposta |
| Avvisi | `sudo xrc-alerts status` / `test` (passo 15) | Dopo un aggiornamento |
| Chi è collegato | `xrc-vpn list`, oppure la pagina di monitoraggio | Quando volete |
| Un telefono perso, una persona che se ne va | `xrc-vpn revoke <nome>`: l'effetto è immediato | Subito |
| Salvare la configurazione | `sudo tar -czf vpn-backup.tgz /etc/xrcopilotlab-vpn /etc/wireguard`, conservato in un posto sicuro (contiene la chiave del VPS) | Dopo ogni modifica agli utenti |

Con quella copia, un VPS nuovo riprende le stesse chiavi: i FRITZ!Box e i telefoni non vanno riconfigurati, basta
cambiare l'IP con `xrc-vpn endpoint` e poi `reissue`. Per non cambiare mai l'IP, usate un nome a dominio come endpoint
fin dall'inizio.

## 12. Correzioni proposte da un agente (facoltativo)

Un agente, per esempio Claude Desktop sul vostro computer, può leggere lo stato del server e **proporre** correzioni
(togliere l'accesso SSH con password, attivare il blocco del firewall web, ...). Non può applicarle: decidete voi, dal
VPS, con `xrc-remediate`. Serve `remediation` nell'elenco del passo 4.

1. **Una seconda chiave**, che può leggere e proporre ma mai decidere (almeno 24 caratteri, per esempio
   `openssl rand -hex 24`). Dalla cartella del pacchetto sul VPS:

   ```bash
   sudo ./install.sh --with fail2ban,crowdsec,suricata,falco,wireguard,audit,remediation --propose-key
   ```

   La chiede sul terminale e ne salva solo l'impronta. Rilanciato con `--propose-key` la sostituisce.
2. **Claude Desktop**: la configurazione con `mcp-remote` e questa chiave è nel README, in inglese:
   [Connect Claude Desktop](../README.md#connect-claude-desktop). L'indirizzo è quello del passo 10, senza la porta
   8470 (il toolkit ascolta solo su 127.0.0.1). Se il sito del dominio inoltra tutto alla pagina di monitoraggio,
   aggiungete al blocco 443 la `location = /mcp` del README: la pagina risponde 404 su `/mcp` apposta. Il sito deve
   far entrare l'indirizzo del vostro computer (ufficio o VPN). Non usate *Impostazioni › Connettori* di Claude: quei
   connettori chiamano dai server di Anthropic, non mandano la chiave e vengono respinti (403).
3. **Decidere**, collegati al VPS:

   ```bash
   sudo xrc-remediate status            # le proposte: prima cosa farà la correzione, poi il motivo di chi propone
   sudo xrc-remediate show <id>         # i dettagli e i comandi per farla a mano
   sudo xrc-remediate approve <id>      # chiede conferma, applica, controlla
   sudo xrc-remediate reject <id>
   ```

   Il motivo scritto da chi propone è testo arrivato da fuori: decidete leggendo cosa farà la correzione, non il motivo.

Le correzioni che possono chiudervi fuori (SSH, sito) restano **in prova 10 minuti**: il comando dice come confermarle
(per SSH da una **nuova** sessione, per il sito aprendolo dal browser) con `sudo xrc-remediate confirm <id>`. Se non
confermate, o se il VPS si riavvia nel frattempo, il server torna da solo com'era. Per tornare indietro dopo:
`sudo xrc-remediate undo <id>`.

## 13. Filtro in uscita (facoltativo)

Se il VPS fa uscire su internet il traffico delle persone (`xrc-vpn egress on`), potete farlo passare da un filtro che
riconosce i siti e gli indirizzi malevoli (phishing, malware). Parte **solo a osservare**; il blocco lo approvate voi
da SSH. Aggiungete `egressfilter` all'elenco del passo 4 e rilanciate l'installazione:

```bash
sudo ./install.sh --with fail2ban,crowdsec,suricata,falco,wireguard,audit,remediation,egressfilter
sudo xrc-egress status
```

Poi il DNS `10.88.0.1` sui FRITZ!Box e sui telefoni, l'approvazione del blocco con `xrc-remediate` e l'informativa ai
dipendenti: è tutto in [Il filtro dei siti malevoli](guida-vpn.md#il-filtro-dei-siti-malevoli-facoltativo). Il VPS deve
poter raggiungere Quad9 sulla porta 853 (TLS): se `xrc-egress status` dice che «quad9.net non risolve», controllate che il provider non la blocchi.

## 14. CrowdSec che blocca davvero (facoltativo)

CrowdSec riconosce attacchi che fail2ban non vede (per esempio chi prova le password SSH una volta ogni qualche minuto,
per ore), ma da solo non blocca niente. L'installazione mette anche il suo **bouncer** (il pezzo che blocca nel
firewall), **spento**. Gli indirizzi di `TRUSTED_SOURCES` (passo 4), la rete della VPN, le reti dietro i FRITZ!Box, gli
indirizzi da cui si collegano adesso e il server stesso sono in una lista bianca: CrowdSec non prende nuove decisioni
contro di loro, e quando il bouncer si accende quelle già prese vengono tolte. Le semplici scansioni non vengono mai
bloccate, e la lista della community è esclusa. Se un bouncer l'avevate già installato voi, il toolkit non lo tocca.

Quando la pagina segnala «CrowdSec riconosce gli attacchi ma non ne blocca nessuno», un agente può proporre la
correzione `crowdsec-enable-bouncer` (passo 12). Per accenderlo:

```bash
sudo xrc-remediate status
sudo xrc-remediate approve <id>      # resta in prova 10 minuti
# da una NUOVA sessione SSH (non quella aperta), dall'indirizzo da cui lavorate di solito,
# e aprendo la pagina di monitoraggio, poi:
sudo xrc-remediate confirm <id>
sudo xrc-crowdsec status             # acceso, regole nel firewall, quanti indirizzi blocca
```

Per bloccare anche la lista della community di CrowdSec, installate con `CROWDSEC_BOUNCER_COMMUNITY=on`. Dopo la
conferma un blocco sbagliato non torna indietro da solo: se un giorno restate fuori, entrate dalla **console web del
pannello Aruba** e lanciate `sudo cscli decisions delete --ip <il vostro indirizzo>`. Per spegnerlo:
`sudo xrc-remediate undo <id>` (toglie anche le sue regole dal firewall). Un aggiornamento del pacchetto non lo spegne.

## 15. Avvisi sul telefono (Telegram, facoltativo)

Un messaggio Telegram quando compare un indirizzo **pericoloso**, quando il server risulta **compromesso** o per un
**incidente** nuovo (al massimo 10 l'ora).

1. Su Telegram aprite **@BotFather**, scrivete `/newbot` e seguite le istruzioni: alla fine vi dà il **token** del bot.
   Non scrivetelo in chat, email o note: va solo sul VPS.
2. Sul VPS:

   ```bash
   sudo xrc-alerts telegram     # chiede il token (non si vede mentre lo incollate), poi mostra un codice
   ```

   Aprite il bot su Telegram e mandategli **esattamente il codice** mostrato (per esempio `xrc-1a2b3c4d`): il comando
   trova la vostra chat, vi chiede se nome e nome utente sono i vostri, salva, riavvia il servizio e manda un
   **messaggio di prova**.
3. Facoltativo: `sudo xrc-alerts page https://10.88.0.1:8471` aggiunge il link della pagina a ogni messaggio;
   `sudo xrc-alerts language en` li manda in inglese.

`sudo xrc-alerts test` manda un'altra prova, `sudo xrc-alerts status` dice se sono accesi, `sudo xrc-alerts off` li
spegne. Il VPS deve poter raggiungere `api.telegram.org` (HTTPS in uscita).

## Quando qualcosa non va

| Problema | Cosa controllare |
|---|---|
| `xrc-vpn list` dice *never* per una sede | Che il file sia stato importato nel FRITZ!Box giusto; UDP 51820 aperto su UFW e sul firewall del pannello (`sudo ufw status`); la riga `Address` (passo 7) |
| Le sedi sono collegate ma non si vedono | Che le reti siano diverse (passo 5); `xrc-vpn reissue casa-fritz` dopo l'aggiunta dell'ufficio; la regola `ufw route allow in on wgxrc out on wgxrc` (passo 3); il firewall dei PC (Windows non risponde al ping da altre reti finché non lo si permette) |
| La pagina https://10.88.0.1:8471 non si apre | La regola UFW sulla porta 8471 (passo 3); `DASHBOARD_ALLOW` con le reti delle sedi (passo 4) |
| Claude Desktop non raggiunge il server | Nel log di nginx: 404 su `/mcp` = manca la `location = /mcp` nel sito del dominio (passo 12); 403 = l'indirizzo del computer non è tra gli `allow`; 401 = arriva al toolkit, la chiave è sbagliata |
| Non riesco più a entrare in SSH | Dalla console web del pannello Aruba entrate e controllate `/etc/ssh/sshd_config.d/10-sicurezza.conf` e `sudo ufw status` |
| Nessun avviso su Telegram | `sudo xrc-alerts status` e `sudo xrc-alerts test`; `journalctl -u xrcopilotlab-intrusion-mcp -g Alerts` (un errore si registra una volta, senza token) |
| Il bouncer di CrowdSec non si accende | `sudo xrc-crowdsec status` e `journalctl -u xrcopilotlab-crowdsec-bouncer-apply -u crowdsec-firewall-bouncer`; il motivo del rifiuto è in `sudo xrc-remediate show <id>` |
| Falco non parte | Il kernel del VPS non ha BTF (`ls /sys/kernel/btf/vmlinux`): rilanciate l'installazione senza `falco`, o scegliete il piano O2A4 |

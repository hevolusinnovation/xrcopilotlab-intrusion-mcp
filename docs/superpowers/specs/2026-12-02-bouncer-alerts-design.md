# Bouncer di CrowdSec e avvisi Telegram — design

Data: 2026-12-02 · Stato: approvato dal cliente ("si procedi", canale: Telegram) · Ramo: `feat/bouncer-alerts`

## Perché

Su un server reale CrowdSec riconosce attacchi veri (es. un brute force SSH lento, sotto la soglia di fail2ban, da due
indirizzi per 16 ore) ma non li blocca: il toolkit lo installa solo in osservazione, senza bouncer. E nessuno se ne
accorge finché non apre la pagina: serve un avviso sul telefono quando compare qualcosa di **pericoloso**.

## Parte 1 — Bouncer firewall di CrowdSec (opt-in, approvato)

- `install.sh --with crowdsec` installa anche `crowdsec-firewall-bouncer-iptables` (repository di CrowdSec già usato),
  **spento** (`systemctl disable --now`), con la configurazione scritta dal toolkit:
  - `mode: iptables`, `iptables_chains: [INPUT]` soltanto (il traffico in uscita della VPN ha il suo filtro);
  - `scenarios_not_containing`: le scansioni (`http-probing`, `http-crawl-non_statics`, `http-sensitive-files`,
    `http-open-proxy`, `http-bad-user-agent`, `http-admin-interface-probing`, `port-scan`/`scan`), allineate a
    `AttackCatalog.CrowdsecPromotes` (una sola lista di verità: un test confronta le due);
  - `origins` decisioni locali (`crowdsec`, `cscli`) e lista della community (`CAPI`): decisione presa nel design,
    documentata; un'opzione per escludere `CAPI` (`CROWDSEC_BOUNCER_COMMUNITY=off`).
- **Lista bianca** degli indirizzi fidati: `/etc/crowdsec/parsers/s02-enrich/xrcopilotlab-trusted.yaml` generato da
  `TRUSTED_SOURCES` (stesso valore di `Site:TrustedSources`), più `127.0.0.1/8`, `::1` e la rete della VPN se presente;
  ricaricato (`systemctl reload crowdsec`). Così né CrowdSec né il bouncer possono decidere contro gli amministratori.
- **Azione del catalogo** `crowdsec-enable-bouncer` (Lockout, livello `blindato`): precheck (pacchetto installato,
  configurazione del toolkit presente, lista bianca presente e non vuota quando `TRUSTED_SOURCES` è impostato,
  servizio spento); apply `systemctl enable --now crowdsec-firewall-bouncer`; verify `is-active` + regole/ipset del
  bouncer presenti (letti da un file di stato scritto da un'unità root, come il filtro in uscita, perché la sandbox ha
  `PrivateNetwork=yes` e non vede né iptables né l'API di CrowdSec); rollback `systemctl disable --now`. Conferma:
  "apri una NUOVA sessione SSH e la pagina di monitoraggio, poi `sudo xrc-remediate confirm {id}`".
- Controllo di postura `crowdsec-no-bouncer` (Low, configurazione) quando CrowdSec è attivo e il bouncer spento, e ha
  visto attacchi mirati nel periodo: propone l'azione.
- L'installatore **non spegne** un bouncer acceso da un'approvazione (stessa regola del WAF: una reinstallazione non
  annulla una correzione approvata).

## Parte 2 — Avvisi Telegram

- Il servizio, a ogni aggiornamento dei dati (o ogni minuto), confronta lo stato con l'ultimo inviato e manda un
  messaggio quando compare: un indirizzo **pericoloso** nuovo, il badge **COMPROMESSO** che si accende (alert dentro il
  server non di amministrazione/manutenzione, C2), un **incidente** di postura nuovo (`incident-*`). Uno per evento,
  con deduplica (stato in `StateDirectory`, finestra 24 ore per indirizzo) e un tetto (max 10 messaggi l'ora; oltre,
  uno "e altri N").
- Messaggio breve, nella lingua scelta (`Alerts:Language` it|en, default it), con: cosa, indirizzo e paese, spiegazione
  in parole semplici (stessi codici dei livelli), ora, link alla pagina (`Site:PublicUrl` se c'è). Niente dati di
  amministrazione, niente comandi o percorsi lunghi non sanificati (testo da log = dati non fidati: escape per
  Telegram, `parse_mode` assente o HTML con escape).
- Configurazione: `Alerts:Telegram:BotToken` e `Alerts:Telegram:ChatId` in un file **solo root e gruppo del servizio**
  (`/etc/xrcopilotlab-intrusion-mcp/alerts.env`, 0640). Il token **non passa mai in chat né nella riga di comando**:
  comando `sudo xrc-alerts telegram` che chiede il token con input nascosto, scopre il `chat_id` dall'ultimo messaggio
  ricevuto dal bot (`getUpdates`) dopo aver chiesto all'utente di scrivere al bot, salva, riavvia il servizio e manda un
  messaggio di prova. `sudo xrc-alerts test` manda una prova; `sudo xrc-alerts off` li spegne.
- Rete: solo `https://api.telegram.org`; un errore di invio si registra nel log e si riprova al giro dopo, mai blocca il
  servizio. Senza configurazione: nessun invio, nessun errore.

## Test

- Bouncer: config scritta (chains, filtri scenari = `CrowdsecPromotes`), whitelist da `TRUSTED_SOURCES` (validazione,
  vuota), azione precheck/apply/verify/rollback con `FakeHostSystem`, sandbox invariata o estesa nei tre posti,
  reinstallazione che non spegne un bouncer acceso, postura `crowdsec-no-bouncer`.
- Avvisi: nuovo pericoloso → un messaggio; stesso indirizzo nelle 24 ore → nessuno; tetto orario; testo IT/EN; escape
  di testi ostili; nessun invio senza configurazione; errore HTTP gestito (client finto).
- Nessun dato di un'installazione reale nei test (RFC 5737, token finti).

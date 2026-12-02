# Livelli di minaccia sulla mappa — design

Data: 2026-12-02 · Stato: approvato dal cliente ("procedi") · Ramo: `feat/threat-levels`

## Perché

Su un server esposto a internet quasi ogni indirizzo risulta "alta · scansione del sito, exploit web": chi chiede
`/.env` una volta e riceve 404 ha lo stesso aspetto di chi ha trovato un punto debole. La mappa diventa un fascio di
linee e il cliente non distingue gli attacchi veri dal rumore di fondo di internet.

## Obiettivi

1. Ogni indirizzo ha un **livello** deciso da **cosa è successo** (non da cosa è stato tentato):
   - `noise` — **rumore**: solo scansioni automatiche respinte o senza esito (porte chiuse/blocchi firewall, pagine
     inesistenti 4xx, richieste fermate da WAF/firewall, alert IDS di scansione), pochi tentativi, nessun accesso.
   - `targeted` — **mirato**: prova davvero qualcosa sul server: forza bruta SSH/web oltre la soglia, exploit verso
     percorsi che esistono (risposta non 404), richieste ripetute per più di un'ora, indirizzo in lista nera
     (CrowdSec/blacklist), ban di fail2ban/CrowdSec.
   - `dangerous` — **pericoloso**: qualcosa è passato: risposta 2xx/3xx a una richiesta d'attacco (exploit, file
     sensibili), accesso riuscito sospetto (`LoginAfterFailures`, paese inatteso), attività dentro il server collegata
     (`ssh-session`, `web-exploit`), C2/IDS in uscita, prompt injection riuscita.
   Le soglie stanno in `IntrusionPolicy` (configurabili), con valori di default documentati.
2. **Mappa**: di default solo `targeted` e `dangerous`; un interruttore "mostra il rumore (N)" accende anche `noise`.
   Colori: rosso `dangerous`, arancione `targeted`, grigio `noise` (punti piccoli, senza linee). Vale per la scheda
   pubblica e per quella protetta; la scelta resta nel browser (localStorage).
3. **Riepilogo del rumore**: una riga "Rumore di fondo: N indirizzi, M blocchi del firewall, nessuno è passato"
   (o "… K sono passati" se un rumore è stato promosso a un livello superiore — non può, per costruzione: allora
   la frase è sempre "nessuno è passato").
4. **Tabella**: filtri per livello (chip con i conteggi), ordinata pericoloso → mirato → rumore; ogni riga ha una
   **spiegazione in parole semplici** generata dai fatti ("ha cercato file di configurazione, nessuno trovato";
   "213 richieste a /wp-login.php, tutte respinte"; "la pagina /admin ha risposto 200 a un exploit").
5. **Badge COMPROMESSO**: solo se c'è almeno un `dangerous` di tipo "dentro il server" (host activity, C2) — come oggi
   ma derivato dal livello; il testo dice cosa è passato.
6. **Bilingue**: ogni testo nuovo (livelli, interruttore, riepilogo, spiegazioni, filtri, tooltip) in **italiano e
   inglese** con il meccanismo i18n esistente della pagina (`data-i18n`, `t()`), commutato dal selettore IT/EN. Le
   spiegazioni sono generate lato client da campi strutturati (codice + numeri + percorso), non come frasi dal server,
   così la lingua cambia senza ricaricare.
7. **API/MCP**: `IpReport` guadagna `level` (`noise|targeted|dangerous`) e `explanation` strutturata
   (`{ code, count, path?, status?, … }`); `SummaryResult` guadagna `byLevel` (conteggi) e `noiseSummary`
   (indirizzi, blocchi firewall, richieste respinte). Gli strumenti MCP espongono `level`; un parametro `minLevel`
   (default `targeted`) su summary/attaccanti, così un agente non spreca contesto sul rumore.

## Anti-obiettivi

- Non nascondere nulla: il rumore è nascosto **solo sulla mappa per default**; resta nei totali, nella tabella (filtro)
  e nell'API.
- Non cambiare cosa viene bloccato: è solo classificazione e presentazione.
- Nessun dato di un'installazione reale nel repository (indirizzi RFC 5737 negli esempi e nei test).

## Test

- Unit: classificazione per casi tipici (scanner porte; `/.env` 404; wp-login 213 richieste respinte → targeted; exploit
  200 → dangerous; LoginAfterFailures → dangerous; host activity → dangerous; blacklist → targeted; ban → targeted),
  soglie da `IntrusionPolicy`, `byLevel`/`noiseSummary`, `minLevel`.
- Pagina: chiavi i18n presenti in entrambe le lingue per ogni nuova stringa (test che legge `index.html` e confronta le
  chiavi IT/EN); nessuna stringa nuova scritta fuori dal dizionario.

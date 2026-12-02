namespace XrCopilotLab.Intrusion.Mcp.Core.Fixes;

/// <summary>What a fix can cost if it goes wrong: Lockout can cut the person off from the server or the site.</summary>
public enum FixRisk { Low, Lockout }

/// <param name="Fixes">The ids of the posture checks this action makes stop firing.</param>
/// <param name="Level">"proteggi" or "blindato": the hardening level the action belongs to.</param>
/// <param name="ManualOnly">True when the executor never applies it: a person runs <paramref name="ManualCommands"/>.</param>
/// <param name="ConfirmInstruction">
/// Lockout actions only: how the person proves the change did not lock them out before confirming it. <c>{id}</c>
/// stands for the proposal id.
/// </param>
public sealed record FixActionInfo(string Id, string Title, string Explanation, IReadOnlyList<string> Fixes,
    FixRisk Risk, string Level, bool ManualOnly, IReadOnlyList<string> ManualCommands, string UndoExplanation,
    string? ConfirmInstruction = null)
{
    /// <summary>The confirm instruction for one proposal, or null for an action that needs no confirmation.</summary>
    public string? ConfirmFor(string id) => ConfirmInstruction?.Replace("{id}", id, StringComparison.Ordinal);
}

/// <summary>The only actions a root executor may ever apply. Data only: nothing here runs anything.</summary>
public static class FixCatalog
{
    public static IReadOnlyList<FixActionInfo> All { get; } =
    [
        new("enable-auto-updates", "Aggiornamenti di sicurezza automatici",
            "Il server installa da solo ogni notte le correzioni di sicurezza, senza aspettare che qualcuno entri a farlo.",
            ["updates-auto-off"], FixRisk.Low, "proteggi", false,
            ["sudo apt-get install -y unattended-upgrades && sudo dpkg-reconfigure -plow unattended-upgrades"],
            "Si torna indietro disattivando gli aggiornamenti automatici: da quel momento le correzioni vanno installate a mano."),
        new("install-fail2ban", "Blocco di chi prova le password SSH",
            "Installa fail2ban: chi sbaglia la password più volte di seguito resta fuori dal server per un po'. Va eseguito da una persona.",
            ["fail2ban-missing"], FixRisk.Low, "proteggi", true,
            ["sudo ./install.sh --with fail2ban"],
            "Si torna indietro fermando e disinstallando fail2ban; gli indirizzi già bloccati vengono liberati."),
        new("ssh-disable-root-login", "Niente accesso diretto come root",
            "Chiude l'accesso SSH all'utente root: si entra con un utente normale e si diventa amministratori solo quando serve.",
            ["ssh-root-login"], FixRisk.Lockout, "proteggi", false,
            ["printf 'PermitRootLogin no\\n' | sudo tee /etc/ssh/sshd_config.d/10-no-root.conf && sudo systemctl reload ssh"],
            "Si torna indietro togliendo il file di configurazione creato e ricaricando SSH; se non hai un altro utente con cui entrare rischi di restare fuori.",
            "Apri una NUOVA sessione SSH (non questa) e lancia `sudo xrc-remediate confirm {id}`: un nuovo accesso dimostra che puoi ancora entrare."),
        new("ssh-disable-password-auth", "Niente password per entrare via SSH",
            "Si entra solo con le chiavi SSH: le password indovinate dagli attaccanti non servono più a nulla. Prima verifica di avere una chiave che funziona.",
            ["ssh-password-auth"], FixRisk.Lockout, "blindato", false,
            ["printf 'PasswordAuthentication no\\n' | sudo tee /etc/ssh/sshd_config.d/10-no-passwords.conf && sudo systemctl reload ssh"],
            "Si torna indietro togliendo il file di configurazione creato e ricaricando SSH; senza una chiave valida si resta fuori dal server.",
            "Apri una NUOVA sessione SSH (non questa) e lancia `sudo xrc-remediate confirm {id}`: un nuovo accesso dimostra che puoi ancora entrare."),
        new("nginx-modern-tls", "Solo le versioni moderne di TLS",
            "Il server web smette di accettare le vecchie versioni di TLS, che hanno attacchi noti e che nessun browser attuale richiede. Se un sito imposta da solo i vecchi protocolli nel proprio file, quel file va cambiato a mano e il controllo continuerà a segnalarlo.",
            ["tls-old-protocols"], FixRisk.Lockout, "proteggi", false,
            ["sudo sed -i.bak 's/^\\s*ssl_protocols .*/    ssl_protocols TLSv1.2 TLSv1.3;/' /etc/nginx/nginx.conf && sudo nginx -t && sudo systemctl reload nginx"],
            "Se l'ha applicata l'esecutore: `sudo xrc-remediate undo <id>` rimette la copia salvata in /var/lib/xrcopilotlab-remediation/backups/<id>/. Se è stata applicata a mano con il comando qui sopra: rimetti nginx.conf.bak e ricarica nginx. Chi usava un dispositivo molto vecchio potrebbe non riuscire più a collegarsi.",
            "Apri il sito e la pagina di monitoraggio da un browser e controlla che rispondano, poi lancia `sudo xrc-remediate confirm {id}` (anche dalla sessione attuale)."),
        new("waf-enable-blocking", "Il firewall web blocca davvero",
            "Il firewall web smette di limitarsi a osservare e blocca le richieste che riconosce come attacchi. Una richiesta legittima scambiata per un attacco verrebbe respinta.",
            ["waf-detection-only"], FixRisk.Lockout, "blindato", false,
            ["sudo sed -i.bak 's/^SecRuleEngine .*/SecRuleEngine On/' /etc/modsecurity/xrcopilotlab/main.conf && sudo nginx -t && sudo systemctl reload nginx"],
            "Se l'ha applicata l'esecutore: `sudo xrc-remediate undo <id>` rimette la copia salvata in /var/lib/xrcopilotlab-remediation/backups/<id>/. Se è stata applicata a mano con il comando qui sopra: rimetti main.conf.bak (o SecRuleEngine DetectionOnly) e ricarica nginx.",
            "Apri il sito e la pagina di monitoraggio da un browser e controlla che rispondano, poi lancia `sudo xrc-remediate confirm {id}` (anche dalla sessione attuale)."),
        EgressEntry("egress-dns-blocking", "I siti malevoli vengono bloccati",
            "Chi è collegato alla VPN non riesce più ad aprire i siti che compaiono negli elenchi dei siti malevoli (phishing, malware, comando e controllo): al loro posto vede una pagina di avviso. Un sito legittimo finito per errore nell'elenco verrebbe bloccato: si sblocca subito con `sudo xrc-egress allow <sito>`.",
            "egress-dns-observe-only", "dns-mode",
            "Da un dispositivo dell'ufficio o dal telefono con la VPN apri un sito qualunque e http://xrc-egress-test.invalid (deve comparire la pagina di blocco), poi lancia `sudo xrc-remediate confirm {id}`."),
        EgressEntry("egress-ip-blocking", "Gli indirizzi malevoli vengono bloccati",
            "Il traffico della VPN verso gli indirizzi di internet usati dai criminali (reti dirottate, centri di comando dei malware) viene fermato. Un indirizzo legittimo finito per errore nell'elenco verrebbe bloccato: si sblocca subito con `sudo xrc-egress allow <indirizzo>`.",
            "egress-ip-observe-only", "ip-mode",
            "Da un dispositivo dell'ufficio o dal telefono con la VPN apri un sito qualunque (deve funzionare), poi prova `curl -m 5 http://192.0.2.1` (indirizzo di prova sempre nella lista: deve fallire subito con «Connection refused»), poi lancia `sudo xrc-remediate confirm {id}`."),
        new("crowdsec-enable-bouncer", "CrowdSec blocca davvero chi attacca",
            "CrowdSec smette di limitarsi a riconoscere gli attacchi: gli indirizzi che banna per un attacco vero (come un tentativo lento di indovinare le password, mai per una semplice scansione) vengono fermati dal firewall del server. Prima di accenderlo le decisioni contro gli indirizzi fidati vengono tolte, e non ne nascono di nuove: TRUSTED_SOURCES, la VPN e le reti dietro i suoi router, gli indirizzi da cui si collegano adesso, il server stesso. La lista della community è esclusa (salvo CROWDSEC_BOUNCER_COMMUNITY=on).",
            ["crowdsec-no-bouncer"], FixRisk.Lockout, "blindato", false,
            ["echo on | sudo tee /etc/xrcopilotlab-crowdsec/bouncer-mode && sudo systemctl restart xrcopilotlab-crowdsec-bouncer-apply.service"],
            "Se l'ha applicata l'esecutore: `sudo xrc-remediate undo <id>` spegne il bouncer e toglie le sue regole dal firewall. A mano: `echo off | sudo tee /etc/xrcopilotlab-crowdsec/bouncer-mode && sudo systemctl restart xrcopilotlab-crowdsec-bouncer-apply.service`. Un indirizzo bloccato per errore si libera con `sudo cscli decisions delete --ip <indirizzo>`.",
            "Apri una NUOVA sessione SSH (non questa) dall'indirizzo da cui lavori di solito, e la pagina di monitoraggio da un browser, poi lancia `sudo xrc-remediate confirm {id}`. Dopo la conferma un blocco sbagliato non torna indietro da solo: se un giorno resti fuori, entra dalla console del provider e lancia `sudo cscli decisions delete --ip <il tuo indirizzo>` o `sudo xrc-remediate undo {id}`."),
    ];

    // The two egress entries differ only by the mode file they switch.
    private static FixActionInfo EgressEntry(string id, string title, string explanation, string fixes, string modeFile, string confirm) =>
        new(id, title, explanation, [fixes], FixRisk.Lockout, "proteggi", false,
            [$"echo block | sudo tee /etc/xrcopilotlab-egress/{modeFile} && sudo systemctl restart xrcopilotlab-egress-apply.service"],
            $"Se l'ha applicata l'esecutore: `sudo xrc-remediate undo <id>` rimette l'osservazione. A mano: `echo observe | sudo tee /etc/xrcopilotlab-egress/{modeFile} && sudo systemctl restart xrcopilotlab-egress-apply.service`.",
            confirm);

    /// <summary>The action with this exact id (case-sensitive), or null.</summary>
    public static FixActionInfo? Find(string? id) =>
        id is null ? null : All.FirstOrDefault(a => string.Equals(a.Id, id, StringComparison.Ordinal));
}

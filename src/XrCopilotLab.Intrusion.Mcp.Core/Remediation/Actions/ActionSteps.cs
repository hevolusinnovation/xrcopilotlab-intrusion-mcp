using System.Security.Cryptography;
using System.Text;

namespace XrCopilotLab.Intrusion.Mcp.Core.Remediation.Actions;

/// <summary>
/// The steps the catalogue actions share: saving a file before it changes, putting it back, and asking systemd about a
/// service. Under <c>backupDir</c>, for a file <c>&lt;name&gt;</c>:
/// <list type="bullet">
/// <item><c>&lt;name&gt;</c> + <c>&lt;name&gt;.ok</c>: the original content; the copy counts only once its marker is
/// there, written after the copy was read back intact (a copy torn by a crash is never restored).</item>
/// <item><c>&lt;name&gt;.absent</c>: there was no original, so a rollback deletes instead of writing.</item>
/// <item><c>&lt;name&gt;.applied</c>: the SHA-256 of what Apply wrote, so a rollback never overwrites a file someone
/// changed after the fix.</item>
/// </list>
/// </summary>
internal static class ActionSteps
{
    public const string ChangedByHand = "file cambiato dopo la correzione: ripristina a mano";

    public static StepResult Ok(string detail) => new(true, detail);
    public static StepResult Fail(string detail) => new(false, detail);

    /// <summary>
    /// Saves <paramref name="path"/> under <paramref name="backupDir"/>, records the hash of <paramref name="content"/>,
    /// then writes it to <paramref name="path"/>. Nothing reaches <paramref name="path"/> unless the copy is complete.
    /// A complete copy already there is kept: it is the original, taken before an earlier attempt changed anything.
    /// </summary>
    public static StepResult SaveAndWrite(IHostSystem h, string backupDir, string path, string content)
    {
        var b = new Backup(backupDir, path);
        string? current;
        try
        {
            if (!h.Exists(b.Ok) && !h.Exists(b.Absent))
            {
                if (h.ReadFile(path) is { } original)
                {
                    h.WriteFile(b.Copy, original);
                    if (h.ReadFile(b.Copy) != original) return Fail($"la copia di {path} non corrisponde all'originale, nulla è stato cambiato");
                    h.WriteFile(b.Ok, "");
                }
                else h.WriteFile(b.Absent, "");
                if (!h.Exists(b.Ok) && !h.Exists(b.Absent)) return Fail($"impossibile registrare la copia di {path}, nulla è stato cambiato");
            }
            h.WriteFile(b.Applied, Hash(content));
            // What a torn write puts back: the file as it is right now, read just before the write (null only when
            // it really is not there). Not the saved copy: it may be unreadable, and a null would delete the file.
            current = h.ReadFile(path);
        }
        catch (Exception ex)
        {
            return Fail($"impossibile salvare la copia di {path}, nulla è stato cambiato: {ex.Message}");
        }
        if (WriteOrPutBack(h, path, content, current) is { } error)
            return Fail($"scrittura di {path} non riuscita: {error}");
        return Ok($"{path} scritto");
    }

    /// <summary>
    /// Writes <paramref name="content"/>; if the write throws (it may have left half a file), puts
    /// <paramref name="fallback"/> back at once, or deletes the file when the fallback is null (it did not exist).
    /// Null on success, otherwise what happened.
    /// </summary>
    private static string? WriteOrPutBack(IHostSystem h, string path, string content, string? fallback)
    {
        try
        {
            h.WriteFile(path, content);
            return null;
        }
        catch (Exception ex)
        {
            try
            {
                if (fallback is null) h.DeleteFile(path);
                else h.WriteFile(path, fallback);
                return $"{ex.Message}; rimesso il contenuto precedente";
            }
            catch (Exception again)
            {
                return $"{ex.Message}; ATTENZIONE: impossibile rimettere il contenuto precedente ({again.Message}), il file può essere danneggiato: va sistemato a mano";
            }
        }
    }

    /// <summary>
    /// Puts <paramref name="path"/> back as <see cref="SaveAndWrite"/> found it. No complete copy: nothing is touched,
    /// Apply never got as far as changing the file. A file that is neither the original nor what Apply wrote was
    /// changed by someone else: refused, untouched. <paramref name="hadCopy"/> says the service must be reloaded (even
    /// when the file already matches: an earlier rollback may have stopped before its reload); <paramref name="before"/>
    /// is what the file held when this rollback started, when the rollback wrote or deleted it.
    /// </summary>
    public static StepResult Restore(IHostSystem h, string backupDir, string path, out bool hadCopy, out (bool Changed, string? Content) before) =>
        Restore(h, backupDir, path, out hadCopy, out before, out _);

    private static StepResult Restore(IHostSystem h, string backupDir, string path, out bool hadCopy,
        out (bool Changed, string? Content) before, out string? original)
    {
        var b = new Backup(backupDir, path);
        hadCopy = false;
        before = (false, null);
        var absent = h.Exists(b.Absent);
        original = null;
        if (!absent && (!h.Exists(b.Ok) || (original = h.ReadFile(b.Copy)) is null))
            return Ok($"nessuna copia di {path}: niente da ripristinare");

        var current = h.ReadFile(path);
        if (current == original) // both null: the original was absent and the file is gone
        {
            hadCopy = true;
            return Ok($"{path} è già come prima");
        }
        if (current is null || h.ReadFile(b.Applied)?.Trim() != Hash(current))
            return Fail($"{path}: {ChangedByHand}");

        hadCopy = true;
        before = (true, current);
        if (original is null)
        {
            h.DeleteFile(path);
            return Ok($"{path} rimosso (prima non c'era)");
        }
        // A torn write puts back what Apply wrote: its hash still matches, so the rollback can be tried again.
        if (WriteOrPutBack(h, path, original, current) is { } error)
        {
            hadCopy = false;
            return Fail($"ripristino di {path} non riuscito: {error}");
        }
        return Ok($"{path} ripristinato dalla copia");
    }

    /// <summary>
    /// <see cref="Restore"/>, then <paramref name="test"/> (when given and the file changed) and a reload of the first of
    /// <paramref name="units"/> that takes it. A restored file that fails the test is put back as it was before the
    /// rollback and nothing is reloaded. Nothing restored, nothing reloaded.
    /// </summary>
    public static StepResult RestoreAndReload(IHostSystem h, string backupDir, string path, string[]? test, params string[] units)
    {
        var restore = Restore(h, backupDir, path, out var hadCopy, out var before, out var original);
        if (!restore.Ok || !hadCopy || units.Length == 0) return restore;
        if (test is [var program, .. var args] && before.Changed)
        {
            var check = h.Run(program, args);
            if (check.ExitCode != 0)
            {
                // Back to what the rollback found; if that write tears, the original is better than half a file.
                var putBack = WriteOrPutBack(h, path, before.Content!, original) is { } error ? "rimessa in modo incompleto: " + error : "rimesso com'era";
                return Fail($"{restore.Detail}, ma {string.Join(' ', test)} lo rifiuta ({Short(check.Output)}): {putBack}, va controllato a mano");
            }
        }
        var reload = Systemctl(h, "reload", units);
        return reload.ExitCode == 0
            ? Ok(restore.Detail + ", servizio ricaricato")
            : Fail(restore.Detail + ", ma il servizio non si ricarica: " + Short(reload.Output));
    }

    /// <summary>Runs <c>systemctl verb</c> on the first unit that accepts it (Debian/Ubuntu call sshd "ssh").</summary>
    public static CommandResult Systemctl(IHostSystem h, string verb, params string[] units)
    {
        CommandResult last = new(1, "nessuna unità");
        foreach (var unit in units)
        {
            last = h.Run("systemctl", verb, unit);
            if (last.ExitCode == 0) return last;
        }
        return last;
    }

    /// <summary>True when one of the units is <c>active</c>.</summary>
    public static bool Active(IHostSystem h, params string[] units) =>
        units.Any(u => h.Run("systemctl", "is-active", u) is { ExitCode: 0 } r && r.Output.Trim() == "active");

    /// <summary>The output of a command, trimmed and cut short, for a detail line.</summary>
    public static string Short(string output)
    {
        var text = output.Trim();
        return text.Length <= 400 ? text : text[..400] + "…";
    }

    /// <summary>The lines of a text that are not blank or comments, trimmed.</summary>
    public static IEnumerable<string> ActiveLines(string text) =>
        text.Split('\n').Select(l => l.Trim()).Where(l => l.Length > 0 && l[0] != '#');

    private static string Hash(string content) => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(content)));

    private readonly record struct Backup(string Copy, string Ok, string Absent, string Applied)
    {
        public Backup(string backupDir, string path) : this(Name(backupDir, path), Name(backupDir, path) + ".ok",
            Name(backupDir, path) + ".absent", Name(backupDir, path) + ".applied") { }

        private static string Name(string backupDir, string path) => backupDir.TrimEnd('/') + "/" + Path.GetFileName(path);
    }
}

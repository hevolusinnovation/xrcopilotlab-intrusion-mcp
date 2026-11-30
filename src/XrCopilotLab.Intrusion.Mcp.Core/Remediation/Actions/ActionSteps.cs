namespace XrCopilotLab.Intrusion.Mcp.Core.Remediation.Actions;

/// <summary>
/// The steps the catalogue actions share: saving a file before it changes, putting it back, and asking systemd about a
/// service. A backup is <c>backupDir/&lt;file name&gt;</c> with the original content, or <c>&lt;file name&gt;.absent</c>
/// when there was no original, so a rollback deletes instead of writing a file that never existed.
/// </summary>
internal static class ActionSteps
{
    private const string AbsentSuffix = ".absent";

    public static StepResult Ok(string detail) => new(true, detail);
    public static StepResult Fail(string detail) => new(false, detail);

    /// <summary>
    /// Saves <paramref name="path"/> under <paramref name="backupDir"/> and reads the copy back. A copy already there is
    /// kept: it is the original, taken before an earlier attempt of the same proposal changed anything.
    /// </summary>
    public static StepResult Save(IHostSystem h, string backupDir, string path)
    {
        var (copy, absent) = BackupPaths(backupDir, path);
        if (h.Exists(copy) || h.Exists(absent)) return Ok($"copia di {path} già presente");
        try
        {
            if (h.ReadFile(path) is { } original)
            {
                h.WriteFile(copy, original);
                if (h.ReadFile(copy) != original) return Fail($"la copia di {path} non corrisponde all'originale");
            }
            else
            {
                h.WriteFile(absent, "");
                if (!h.Exists(absent)) return Fail($"impossibile registrare che {path} non esiste");
            }
            return Ok($"copia di {path} salvata");
        }
        catch (Exception ex)
        {
            return Fail($"impossibile salvare la copia di {path}: {ex.Message}");
        }
    }

    /// <summary>
    /// Puts <paramref name="path"/> back as <see cref="Save"/> found it. With no copy at all nothing is touched: Apply
    /// never got as far as changing the file. <paramref name="hadCopy"/> says a copy was there, so the service must be
    /// reloaded even when the file already matches it (an earlier rollback may have stopped before its reload).
    /// </summary>
    public static StepResult Restore(IHostSystem h, string backupDir, string path, out bool hadCopy)
    {
        var (copy, absent) = BackupPaths(backupDir, path);
        if (h.ReadFile(copy) is { } original)
        {
            hadCopy = true;
            if (h.ReadFile(path) == original) return Ok($"{path} è già come prima");
            h.WriteFile(path, original);
            return Ok($"{path} ripristinato dalla copia");
        }
        hadCopy = h.Exists(absent);
        if (hadCopy) return Ok(h.DeleteFile(path) ? $"{path} rimosso (prima non c'era)" : $"{path} non c'è già più");
        return Ok($"nessuna copia di {path}: niente da ripristinare");
    }

    /// <summary>
    /// <see cref="Restore"/>, then a reload of the first of <paramref name="units"/> that takes it. Nothing restored, nothing
    /// reloaded: the rollback of an Apply that never ran changes nothing at all.
    /// </summary>
    public static StepResult RestoreAndReload(IHostSystem h, string backupDir, string path, params string[] units)
    {
        var restore = Restore(h, backupDir, path, out var hadCopy);
        if (!hadCopy || units.Length == 0) return restore;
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

    private static (string Copy, string Absent) BackupPaths(string backupDir, string path)
    {
        var copy = backupDir.TrimEnd('/') + "/" + Path.GetFileName(path);
        return (copy, copy + AbsentSuffix);
    }
}

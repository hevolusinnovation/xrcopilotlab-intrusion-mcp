using System.Globalization;
using System.Text;
using XrCopilotLab.Intrusion.Mcp.Core.Egress;

namespace XrCopilotLab.Intrusion.Mcp.Server.Egress;

/// <summary>
/// <c>… egress build</c>: turns the downloaded block lists into the files the egress filter loads (the RPZ zone, two
/// ipset restore scripts, counts.json). No network access: the downloads are done by xrc-egress. The output directory
/// is only touched when every check passes, and each file is replaced atomically, so a refused list leaves the
/// previous one in place. Exit 0 ok, 1 list refused, 2 usage.
/// <para>Options: <c>--domains &lt;file&gt;</c> (RPZ text), <c>--ipv4 &lt;file&gt;...</c> and <c>--ipv6 &lt;file&gt;...</c>
/// (text or Spamhaus NDJSON; each flag takes one or more files and may repeat, networks are sorted by family
/// whichever flag listed them), <c>--allow &lt;file&gt;</c>, <c>--out &lt;dir&gt;</c>, <c>--block4 &lt;ip&gt;</c>,
/// <c>--block6 &lt;ip&gt;</c>, <c>--min-domains N</c> (default 1000), <c>--min-nets N</c> (default 100, IPv4 only).</para>
/// The SOA serial is the UTC time in Unix seconds: it only has to grow between builds.
/// </summary>
public static class EgressCommand
{
    private const int DefaultMinDomains = 1000;
    private const int DefaultMinNets = 100;

    private const string Usage = """
        uso: egress build --domains <file> --ipv4 <file>... --ipv6 <file>... --allow <file> --out <cartella>
                          --block4 <ip> [--block6 <ip>] [--min-domains N] [--min-nets N]
        """;

    public static int Run(string[] args, TextWriter output) => Run(args, output, TimeProvider.System);

    internal static int Run(string[] args, TextWriter output, TimeProvider clock)
    {
        if (args.Length == 0 || args[0] != "build" || !TryParse(args[1..], out var o))
        {
            output.WriteLine(Usage);
            return 2;
        }

        try
        {
            var domainLines = File.ReadAllLines(o.Domains);
            var netLines = o.Ipv4.Concat(o.Ipv6).SelectMany(File.ReadAllLines).ToList();
            var allow = o.Allow is null ? new EgressLists.Allow([], []) : EgressLists.ParseAllow(File.ReadAllLines(o.Allow));

            var domains = EgressLists.FilterDomains(EgressLists.ParseRpzDomains(domainLines), allow);
            var nets = EgressLists.ParseNetworks(netLines);
            var nets4 = EgressLists.FilterNets(nets, allow, false, o.Block4);
            var nets6 = EgressLists.FilterNets(nets, allow, true, o.Block6);

            if (domains.Count < o.MinDomains)
            {
                output.WriteLine($"Lista rifiutata: {domains.Count} domini validi, ne servono almeno {o.MinDomains}.");
                return 1;
            }
            if (nets4.Count < o.MinNets)
            {
                output.WriteLine($"Lista rifiutata: {nets4.Count} reti IPv4 valide, ne servono almeno {o.MinNets}.");
                return 1;
            }

            var serial = clock.GetUtcNow().ToUnixTimeSeconds();
            Directory.CreateDirectory(o.Out);
            WriteAll(o.Out,
            [
                ("threats.rpz", EgressLists.BuildRpz(domains, allow, o.Block4, o.Block6, serial)),
                ("bad4.ipset", EgressLists.BuildIpsetRestore("xrc-egress-bad4", nets4, allow, false, o.Block4)),
                ("bad6.ipset", EgressLists.BuildIpsetRestore("xrc-egress-bad6", nets6, allow, true, o.Block6)),
                ("counts.json", $"{{\"domains\":{domains.Count},\"nets4\":{nets4.Count},\"nets6\":{nets6.Count}}}\n"),
            ]);
            output.WriteLine($"Liste generate: {domains.Count} domini, {nets4.Count} reti IPv4, {nets6.Count} reti IPv6.");
            return 0;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            output.WriteLine($"Lista rifiutata: {e.Message}");
            return 1;
        }
        catch (ArgumentException e)
        {
            output.WriteLine($"Parametro non valido: {e.Message}");
            return 2;
        }
    }

    /// <summary>
    /// All-or-nothing as far as a filesystem allows: every file is written to a temp name first and the targets are
    /// checked, so a failure before the renames leaves the previous files untouched. The renames themselves are the
    /// only step that is not transactional (a rename failing midway cannot be undone here).
    /// </summary>
    private static void WriteAll(string dir, (string Name, string Content)[] files)
    {
        var temps = new List<(string Tmp, string Target)>();
        try
        {
            foreach (var (name, content) in files)
            {
                var target = Path.Combine(dir, name);
                if (Directory.Exists(target)) throw new IOException($"{name} è una cartella");
                var tmp = Path.Combine(dir, $".{name}.{Guid.NewGuid():N}.tmp");
                temps.Add((tmp, target));
                File.WriteAllText(tmp, content, new UTF8Encoding(false));
            }
            foreach (var (tmp, target) in temps) File.Move(tmp, target, overwrite: true);
        }
        finally
        {
            foreach (var (tmp, _) in temps) if (File.Exists(tmp)) File.Delete(tmp);
        }
    }

    private sealed record Options(string Domains, List<string> Ipv4, List<string> Ipv6, string? Allow, string Out,
        string Block4, string? Block6, int MinDomains, int MinNets);

    private static bool TryParse(string[] args, out Options o)
    {
        o = null!;
        var single = new Dictionary<string, string>();
        var multi = new Dictionary<string, List<string>> { ["--ipv4"] = [], ["--ipv6"] = [] };
        for (var i = 0; i < args.Length; i++)
        {
            var key = args[i];
            if (multi.TryGetValue(key, out var list))
            {
                var start = list.Count;
                while (i + 1 < args.Length && !args[i + 1].StartsWith("--", StringComparison.Ordinal)) list.Add(args[++i]);
                if (list.Count == start) return false;
            }
            else if (key is "--domains" or "--allow" or "--out" or "--block4" or "--block6" or "--min-domains" or "--min-nets")
            {
                if (i + 1 >= args.Length || single.ContainsKey(key)) return false;
                single[key] = args[++i];
            }
            else return false;
        }

        if (!single.TryGetValue("--domains", out var domains) || !single.TryGetValue("--out", out var outDir)
            || !single.TryGetValue("--block4", out var block4)) return false;
        if (!TryInt(single, "--min-domains", DefaultMinDomains, out var minDomains)
            || !TryInt(single, "--min-nets", DefaultMinNets, out var minNets)) return false;
        o = new Options(domains, multi["--ipv4"], multi["--ipv6"], single.GetValueOrDefault("--allow"), outDir, block4,
            single.GetValueOrDefault("--block6"), minDomains, minNets);
        return true;
    }

    private static bool TryInt(Dictionary<string, string> d, string key, int fallback, out int value)
    {
        value = fallback;
        return !d.TryGetValue(key, out var s) || (int.TryParse(s, NumberStyles.None, CultureInfo.InvariantCulture, out value) && value >= 0);
    }
}

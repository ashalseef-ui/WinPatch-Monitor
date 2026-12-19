using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.RegularExpressions;

namespace WinPatchMonitor;

// One update that Windows Update Agent reports as applicable but not installed on a target.
internal sealed record MissingUpdate(
    string Kb, string Title, string UpdateId, string Classification, string Product, string Severity,
    DateTime? Released, long SizeBytes, string Reboot, bool Downloaded, bool Mandatory);

internal sealed record PlannedUpdate(int Order, int GroupRank, string Group, bool Preview, MissingUpdate U);

// Install-order rules. Computed at read time from stored fields, so changing a rule never needs a rescan.
//   1 Servicing stack  ->  2 Cumulative / rollup  ->  3 .NET  ->  4 Other  ->  5 Definitions / MSRT
// Inside each group: oldest release first, then KB number.
internal static class UpdatePlan
{
    internal static readonly string[] GroupNames =
    {
        "", "1 Servicing stack", "2 Cumulative / rollup", "3 .NET Framework", "4 Other updates", "5 Definitions / MSRT"
    };

    static bool Has(string s, string needle) => s.Contains(needle, StringComparison.OrdinalIgnoreCase);

    internal static int RankOf(MissingUpdate u)
    {
        string t = u.Title ?? "";
        if (Has(t, "Servicing Stack")) return 1;
        if (Has(t, ".NET")) return 3;                                       // before the rollup test: ".NET ... Cumulative Update" is not the OS cumulative
        if (Has(t, "Malicious Software Removal") || Has(t, "Security Intelligence") || Has(t, "Definition Update")
            || Has(u.Classification ?? "", "Definition")) return 5;
        bool rollupWord = Has(t, "Cumulative Update") || Has(t, "Rollup") || Has(t, "Quality Update");
        bool osTitle = Has(t, "Windows") || Has(t, "server operating system");   // newer Server titles say "Microsoft server operating system"
        if (rollupWord && osTitle) return 2;
        return 4;
    }

    // Preview / optional (non-security) releases. Normally not wanted on production servers.
    internal static bool IsPreview(MissingUpdate u) => Has(u.Title ?? "", "Preview");

    static long KbNumber(string kb)
    {
        var m = Regex.Match(kb ?? "", @"\d+");
        return m.Success && long.TryParse(m.Value, out long n) ? n : long.MaxValue;
    }

    internal static List<PlannedUpdate> Order(IEnumerable<MissingUpdate> updates)
    {
        var ordered = updates
            .Select(u => (U: u, Rank: RankOf(u)))
            .OrderBy(x => x.Rank)
            .ThenBy(x => x.U.Released ?? DateTime.MaxValue)
            .ThenBy(x => KbNumber(x.U.Kb))
            .ThenBy(x => x.U.Title, StringComparer.OrdinalIgnoreCase)
            .ToList();
        var list = new List<PlannedUpdate>(ordered.Count);
        for (int i = 0; i < ordered.Count; i++)
            list.Add(new PlannedUpdate(i + 1, ordered[i].Rank, GroupNames[ordered[i].Rank], IsPreview(ordered[i].U), ordered[i].U));
        return list;
    }

    internal static string FormatSize(long bytes)
    {
        if (bytes <= 0) return "";
        double mb = bytes / 1048576.0;
        return mb >= 1024 ? $"{mb / 1024:0.0} GB" : $"{mb:0.#} MB";
    }
}

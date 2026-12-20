using System;
using System.Collections.Generic;
using System.Data;
using System.Globalization;
using System.Linq;
using System.Net.Http;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

namespace WinPatchMonitor;

// Risk prioritization for MISSING WINDOWS UPDATES (third-party software is not covered yet).
// Feeds are downloaded on THIS computer only; scanned servers never need internet access.
//   CISA KEV   known-exploited list, including the "used in ransomware campaigns" flag
//   MSRC CVRF  which CVEs each KB fixes, CVSS base score and Microsoft's exploitability notes
//   EPSS       FIRST.org probability that a CVE will be exploited in the next 30 days
internal static class RiskFeeds
{
    const string KevUrl = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
    const string MsrcUpdatesUrl = "https://api.msrc.microsoft.com/cvrf/v3.0/updates";
    const string EpssUrl = "https://api.first.org/data/v1/epss";

    internal static string KbDigits(string? kb) => Regex.Match(kb ?? "", @"\d+").Value;

    static string Str(JsonElement e, string name)
        => e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() ?? "" : "";

    static HttpClient NewClient(int minutes)
    {
        var http = new HttpClient(NetDefaults.Handler()) { Timeout = TimeSpan.FromMinutes(minutes) };
        http.DefaultRequestHeaders.UserAgent.ParseAdd("WinPatchMonitor/1.0");
        http.DefaultRequestHeaders.Accept.ParseAdd("application/json");
        return http;
    }

    // Downloads all feeds and stores them. Never throws; returns one line per problem.
    internal static async Task<List<string>> RefreshAsync(IProgress<string>? progress, CancellationToken ct)
    {
        var errors = new List<string>();
        void Say(string m) => progress?.Report(m);

        // 1) CISA KEV
        try
        {
            Say("Downloading CISA known-exploited list...");
            using var http = NewClient(2);
            using var stream = await http.GetStreamAsync(KevUrl, ct);
            using var doc = await JsonDocument.ParseAsync(stream, cancellationToken: ct);
            var list = new List<KevEntry>();
            if (doc.RootElement.TryGetProperty("vulnerabilities", out var arr))
                foreach (var v in arr.EnumerateArray())
                {
                    string cve = Str(v, "cveID");
                    if (cve.Length == 0) continue;
                    list.Add(new KevEntry(cve, Str(v, "vendorProject"), Str(v, "product"), Str(v, "vulnerabilityName"), Str(v, "dateAdded"), Str(v, "dueDate"),
                        string.Equals(Str(v, "knownRansomwareCampaignUse"), "Known", StringComparison.OrdinalIgnoreCase)));
                }
            if (list.Count == 0) throw new InvalidOperationException("The KEV file contained no entries.");
            Store.SaveKev(list);
            Store.SetRiskMeta("kev_checked", DateTime.UtcNow.ToString("yyyy-MM-dd HH:mm") + " UTC");
            Store.SetRiskMeta("kev_count", list.Count.ToString(CultureInfo.InvariantCulture));
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested) { errors.Add("CISA KEV: " + ex.Message); }
        ct.ThrowIfCancellationRequested();

        // 2) Microsoft: KB -> CVE, only for the KBs that are actually missing somewhere
        try
        {
            var missing = Store.LoadMissing().Select(m => m.U).Where(u => !UpdatePlan.IsPreview(u)).ToList();
            var kbs = new HashSet<string>(missing.Select(u => KbDigits(u.Kb)).Where(k => k.Length > 0));
            if (kbs.Count == 0) Say("No missing updates recorded yet; skipping the Microsoft CVE map (run Check missing updates first).");
            else
            {
                DateTime floor = DateTime.UtcNow.AddMonths(-24), cutoff;
                var dates = missing.Where(u => u.Released != null).Select(u => u.Released!.Value).ToList();
                cutoff = dates.Count > 0 ? dates.Min().AddDays(-40) : DateTime.UtcNow.AddMonths(-12);
                if (cutoff < floor) cutoff = floor;

                using var http = NewClient(6);
                Say("Reading the Microsoft security update list...");
                var months = new List<(string Id, string Url)>();
                using (var udoc = JsonDocument.Parse(await http.GetStringAsync(MsrcUpdatesUrl, ct)))
                    foreach (var u in udoc.RootElement.GetProperty("value").EnumerateArray())
                    {
                        string id = Str(u, "ID"), title = Str(u, "DocumentTitle"), url = Str(u, "CvrfUrl");
                        if (!Regex.IsMatch(id, @"^\d{4}-[A-Za-z]{3}$") || !title.Contains("Security Update", StringComparison.OrdinalIgnoreCase) || url.Length == 0) continue;
                        if (!DateTime.TryParse(Str(u, "InitialReleaseDate"), CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out var rel) || rel < cutoff) continue;
                        months.Add((id, url));
                    }
                int okMonths = 0;
                foreach (var (id, url) in months.OrderBy(m => m.Id))
                {
                    ct.ThrowIfCancellationRequested();
                    try
                    {
                        Say($"Reading Microsoft security updates {id} ({okMonths + 1}/{months.Count})...");
                        using var stream = await http.GetStreamAsync(url, ct);
                        using var doc = await JsonDocument.ParseAsync(stream, cancellationToken: ct);
                        var rows = new List<KbCve>();
                        if (doc.RootElement.TryGetProperty("Vulnerability", out var vulns))
                            foreach (var v in vulns.EnumerateArray())
                            {
                                string cve = Str(v, "CVE");
                                if (cve.Length == 0) continue;
                                var fixedKbs = new HashSet<string>();
                                if (v.TryGetProperty("Remediations", out var rem) && rem.ValueKind == JsonValueKind.Array)
                                    foreach (var r in rem.EnumerateArray())
                                    {
                                        if (!r.TryGetProperty("Type", out var t) || t.ValueKind != JsonValueKind.Number || t.GetInt32() != 2) continue;   // 2 = vendor fix
                                        if (!r.TryGetProperty("Description", out var d)) continue;
                                        var m = Regex.Match(Str(d, "Value").Trim(), @"^(?:KB)?(\d{6,8})$", RegexOptions.IgnoreCase);
                                        if (m.Success && kbs.Contains(m.Groups[1].Value)) fixedKbs.Add(m.Groups[1].Value);
                                    }
                                if (fixedKbs.Count == 0) continue;
                                double cvss = 0;
                                if (v.TryGetProperty("CVSSScoreSets", out var sets) && sets.ValueKind == JsonValueKind.Array)
                                    foreach (var s in sets.EnumerateArray())
                                        if (s.TryGetProperty("BaseScore", out var bs) && bs.ValueKind == JsonValueKind.Number) cvss = Math.Max(cvss, bs.GetDouble());
                                bool exploited = false, likely = false;
                                if (v.TryGetProperty("Threats", out var threats) && threats.ValueKind == JsonValueKind.Array)
                                    foreach (var th in threats.EnumerateArray())
                                    {
                                        if (!th.TryGetProperty("Description", out var d)) continue;
                                        string text = Str(d, "Value");
                                        if (text.Contains("Exploited:Yes", StringComparison.OrdinalIgnoreCase)) exploited = true;
                                        if (text.Contains("Exploitation More Likely", StringComparison.OrdinalIgnoreCase)) likely = true;
                                    }
                                foreach (var kb in fixedKbs) rows.Add(new KbCve(kb, cve, cvss, exploited, likely));
                            }
                        Store.SaveKbCves(rows);
                        okMonths++;
                    }
                    catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested) { errors.Add("Microsoft " + id + ": " + ex.Message); }
                }
                if (okMonths > 0) Store.SetRiskMeta("msrc_checked", DateTime.UtcNow.ToString("yyyy-MM-dd HH:mm") + " UTC (" + okMonths + " monthly releases)");
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested) { errors.Add("Microsoft security updates: " + ex.Message); }
        ct.ThrowIfCancellationRequested();

        // 3) EPSS for every CVE we know about
        try
        {
            var cves = Store.LoadKbCveIds();
            if (cves.Count > 0)
            {
                using var http = NewClient(2);
                var all = new List<EpssEntry>();
                for (int i = 0; i < cves.Count; i += 80)
                {
                    ct.ThrowIfCancellationRequested();
                    Say($"Downloading EPSS scores ({Math.Min(i + 80, cves.Count)}/{cves.Count})...");
                    string url = EpssUrl + "?limit=100&cve=" + string.Join(",", cves.Skip(i).Take(80));
                    using var doc = JsonDocument.Parse(await http.GetStringAsync(url, ct));
                    if (!doc.RootElement.TryGetProperty("data", out var data)) continue;
                    foreach (var e in data.EnumerateArray())
                        if (double.TryParse(Str(e, "epss"), NumberStyles.Float, CultureInfo.InvariantCulture, out var sc))
                            all.Add(new EpssEntry(Str(e, "cve"), sc, double.TryParse(Str(e, "percentile"), NumberStyles.Float, CultureInfo.InvariantCulture, out var pc) ? pc : 0));
                }
                Store.SaveEpss(all);
                Store.SetRiskMeta("epss_checked", DateTime.UtcNow.ToString("yyyy-MM-dd HH:mm") + " UTC");
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested) { errors.Add("EPSS: " + ex.Message); }
        return errors;
    }
}

// Ranks missing Windows updates. Computed at read time from the stored feeds, so rule changes never need a rescan.
//   1 Fix now : fixes a CVE that CISA lists as exploited AND used in ransomware campaigns
//   2 Urgent  : fixes a CVE on the CISA KEV list, or one Microsoft marks "Exploited: Yes"
//   3 High    : EPSS >= 10 %, Microsoft "Exploitation More Likely", or CVSS >= 9
//   4 Medium  : CVSS >= 7, or Microsoft severity Critical / Important
//   5 Low     : everything else
internal static class RiskModel
{
    internal static readonly string[] Labels = { "", "1 Fix now", "2 Urgent", "3 High", "4 Medium", "5 Low" };

    internal sealed record Item(string Kb, string Title, int Rank, double Score, string Basis, int Devices, List<string> Hosts, int Cves, int KevCves, int RansomCves,
        int MsExploited, double MaxCvss, double MaxEpss, string KevDue, DateTime? Released, string TopCves, bool HasCveData, List<string> KevIds, List<string> RansomIds);

    internal static List<Item> Compute()
    {
        var kev = Store.LoadKev();
        var map = Store.LoadKbCves().GroupBy(k => k.Kb).ToDictionary(g => g.Key, g => g.ToList());
        var epss = Store.LoadEpss();
        var items = new List<Item>();
        var byKb = Store.LoadMissing().Where(m => !UpdatePlan.IsPreview(m.U))
            .GroupBy(m => { string d = RiskFeeds.KbDigits(m.U.Kb); return d.Length > 0 ? d : "id:" + m.U.UpdateId; });
        foreach (var g in byKb)
        {
            var first = g.First().U;
            var hosts = g.Select(x => x.Host).Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(h => h, StringComparer.OrdinalIgnoreCase).ToList();
            map.TryGetValue(g.Key, out var rows); rows ??= new List<KbCve>();
            var kevIds = rows.Where(r => kev.ContainsKey(r.Cve)).Select(r => r.Cve).Distinct().OrderBy(x => x).ToList();
            var ransomIds = kevIds.Where(c => kev[c].Ransomware).ToList();
            int msExploited = rows.Count(r => r.Exploited);
            bool likely = rows.Any(r => r.Likely);
            double maxCvss = rows.Count > 0 ? rows.Max(r => r.Cvss) : 0;
            double maxEpss = rows.Select(r => epss.TryGetValue(r.Cve, out var e) ? e.Score : 0).DefaultIfEmpty(0).Max();
            string due = kevIds.Select(c => kev[c].DueDate).Where(d => d.Length > 0).OrderBy(d => d, StringComparer.Ordinal).FirstOrDefault() ?? "";
            string sev = first.Severity ?? "";
            bool sevHigh = sev.Equals("Critical", StringComparison.OrdinalIgnoreCase) || sev.Equals("Important", StringComparison.OrdinalIgnoreCase);

            int rank; string basis;
            if (ransomIds.Count > 0) { rank = 1; basis = "CISA KEV + ransomware"; }
            else if (kevIds.Count > 0) { rank = 2; basis = "CISA KEV (exploited)"; }
            else if (msExploited > 0) { rank = 2; basis = "Microsoft: exploited"; }
            else if (maxEpss >= 0.10 || likely || maxCvss >= 9) { rank = 3; basis = maxEpss >= 0.10 ? "EPSS >= 10%" : likely ? "Microsoft: exploitation more likely" : "CVSS >= 9"; }
            else if (maxCvss >= 7 || sevHigh) { rank = 4; basis = rows.Count > 0 ? "CVSS >= 7" : "Microsoft severity (no CVE data)"; }
            else { rank = 5; basis = rows.Count > 0 ? "Lower CVSS / EPSS" : "No CVE data"; }

            double score = (ransomIds.Count > 0 ? 1000 : 0) + (kevIds.Count > 0 ? 800 : 0) + (msExploited > 0 ? 700 : 0) + (likely ? 100 : 0)
                         + maxEpss * 300 + maxCvss * 10 + Math.Min(hosts.Count, 100) * 0.5 + (rows.Count == 0 && sevHigh ? 40 : 0);
            string top = string.Join(", ", kevIds.Concat(rows.Select(r => r.Cve).Except(kevIds).OrderByDescending(c => epss.TryGetValue(c, out var e) ? e.Score : 0)).Take(5));
            string kbLabel = g.Key.StartsWith("id:") ? "" : "KB" + g.Key;
            items.Add(new Item(kbLabel, first.Title ?? "", rank, Math.Round(score, 1), basis, hosts.Count, hosts, rows.Count, kevIds.Count, ransomIds.Count, msExploited,
                maxCvss, maxEpss, due, g.Select(x => x.U.Released).Where(d => d != null).DefaultIfEmpty(null).Min(), top, rows.Count > 0, kevIds, ransomIds));
        }
        return items.OrderBy(i => i.Rank).ThenByDescending(i => i.Score).ToList();
    }

    internal static DataTable FleetTable(List<Item> items)
    {
        var t = new DataTable();
        foreach (var (n, ty) in new (string, Type)[] { ("Priority", typeof(string)), ("Score", typeof(double)), ("KB", typeof(string)), ("Update", typeof(string)), ("Devices", typeof(int)),
            ("Why", typeof(string)), ("CVEs", typeof(int)), ("KEV", typeof(int)), ("Ransomware", typeof(int)), ("MSExploited", typeof(int)), ("MaxCVSS", typeof(double)),
            ("MaxEPSSPct", typeof(double)), ("KEVDue", typeof(string)), ("Released", typeof(string)), ("TopCVEs", typeof(string)), ("Hosts", typeof(string)) })
            t.Columns.Add(n, ty);
        t.BeginLoadData();
        foreach (var i in items)
            t.Rows.Add(Labels[i.Rank], i.Score, i.Kb, i.Title, i.Devices, i.Basis, i.Cves, i.KevCves, i.RansomCves, i.MsExploited, Math.Round(i.MaxCvss, 1), Math.Round(i.MaxEpss * 100, 1),
                i.KevDue, i.Released?.ToString("yyyy-MM-dd") ?? "", i.TopCves, string.Join(", ", i.Hosts.Take(8)) + (i.Hosts.Count > 8 ? $" (+{i.Hosts.Count - 8})" : ""));
        t.EndLoadData();
        return t;
    }

    // Per device: how many missing KBs of each priority and how many distinct exploited / ransomware CVEs are still unpatched.
    internal static DataTable DeviceTable(List<Item> items)
    {
        var t = new DataTable();
        foreach (var (n, ty) in new (string, Type)[] { ("Host", typeof(string)), ("Priority", typeof(string)), ("Score", typeof(double)), ("FixNow", typeof(int)), ("Urgent", typeof(int)),
            ("High", typeof(int)), ("MissingKBs", typeof(int)), ("ExploitedCVEs", typeof(int)), ("RansomwareCVEs", typeof(int)) })
            t.Columns.Add(n, ty);
        var perHost = new Dictionary<string, List<Item>>(StringComparer.OrdinalIgnoreCase);
        foreach (var i in items) foreach (var h in i.Hosts) { if (!perHost.TryGetValue(h, out var l)) perHost[h] = l = new List<Item>(); l.Add(i); }
        var rows = perHost.Select(kv =>
        {
            var l = kv.Value; int worst = l.Min(x => x.Rank);
            return (Host: kv.Key, Worst: worst, Score: l.Max(x => x.Score), Fix: l.Count(x => x.Rank == 1), Urg: l.Count(x => x.Rank == 2), High: l.Count(x => x.Rank == 3), Total: l.Count,
                Kev: l.SelectMany(x => x.KevIds).Distinct(StringComparer.OrdinalIgnoreCase).Count(), Ran: l.SelectMany(x => x.RansomIds).Distinct(StringComparer.OrdinalIgnoreCase).Count());
        }).OrderBy(r => r.Worst).ThenByDescending(r => r.Score).ThenBy(r => r.Host, StringComparer.OrdinalIgnoreCase);
        t.BeginLoadData();
        foreach (var r in rows) t.Rows.Add(r.Host, Labels[r.Worst], r.Score, r.Fix, r.Urg, r.High, r.Total, r.Kev, r.Ran);
        t.EndLoadData();
        return t;
    }

    internal static string FeedInfo()
    {
        try
        {
            var m = Store.LoadRiskMeta();
            string G(string k, string none = "never") => m.TryGetValue(k, out var v) && v.Length > 0 ? v : none;
            return $"CISA KEV: {G("kev_checked")} ({G("kev_count", "0")} entries)   |   Microsoft CVE map: {G("msrc_checked")}   |   EPSS: {G("epss_checked")}";
        }
        catch (Exception ex) { return "Feed status unavailable: " + ex.Message; }
    }
}

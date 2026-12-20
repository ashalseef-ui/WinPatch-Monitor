using System;
using System.Collections.Generic;
using System.Data;
using System.IO;
using System.Linq;
using System.Net;
using System.Text;

namespace WinPatchMonitor;

// Daily report: one self-contained HTML page (open it, mail it, or drop it on a share) plus CSV files for the details.
// Built only from the local database, so it never touches the network.
internal static class Report
{
    static string E(object? v) => WebUtility.HtmlEncode(v is null or DBNull ? "" : Convert.ToString(v) ?? "");

    static void Table(StringBuilder sb, string[] headers, IEnumerable<string[]> rows, string empty)
    {
        var list = rows.ToList();
        if (list.Count == 0) { sb.Append("<p class=\"none\">").Append(E(empty)).Append("</p>"); return; }
        sb.Append("<div class=\"wrap\"><table><thead><tr>");
        foreach (var h in headers) sb.Append("<th>").Append(E(h)).Append("</th>");
        sb.Append("</tr></thead><tbody>");
        foreach (var r in list)
        {
            sb.Append("<tr>");
            foreach (var c in r) sb.Append("<td>").Append(E(c)).Append("</td>");
            sb.Append("</tr>");
        }
        sb.Append("</tbody></table></div>");
    }

    static int Rank(string[] order, string state) { int i = Array.IndexOf(order, state); return i < 0 ? 99 : i; }

    static string Cut(string? s, int n) => string.IsNullOrEmpty(s) ? "" : s.Length <= n ? s : s.Substring(0, n) + "...";

    internal static string Build(int staleDays, int changeDays = 90)
    {
        var grid = Store.LoadGrid(staleDays);
        var software = Store.LoadApplications();
        var changes = Store.LoadSoftwareChanges(null, changeDays);
        string F(DataRow r, string c) => r[c] is DBNull ? "" : Convert.ToString(r[c]) ?? "";

        var byState = grid.AsEnumerable().GroupBy(r => F(r, "Compliance")).ToDictionary(g => g.Key, g => g.Count());
        int N(string k) => byState.TryGetValue(k, out var n) ? n : 0;
        var sb = new StringBuilder();
        sb.Append("<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>WinPatch Monitor report</title><style>")
          .Append("body{font:14px Segoe UI,Arial,sans-serif;color:#1e293b;margin:24px;background:#f8fafc}h1{margin:0 0 4px}h2{margin:28px 0 8px;font-size:17px}")
          .Append(".sub{color:#64748b;margin-bottom:16px}.kpis{display:flex;flex-wrap:wrap;gap:10px}.k{background:#fff;border:1px solid #e2e8f0;border-radius:8px;padding:10px 16px;min-width:120px}")
          .Append(".k b{display:block;font-size:24px}.bad b{color:#dc2626}.warn b{color:#d97706}.ok b{color:#16a34a}.wrap{overflow-x:auto}")
          .Append("table{border-collapse:collapse;background:#fff;font-size:13px}th,td{border:1px solid #e2e8f0;padding:5px 9px;text-align:left;vertical-align:top}th{background:#f1f5f9}.none{color:#64748b}</style></head><body>");
        sb.Append("<h1>WinPatch Monitor report</h1><div class=\"sub\">Generated ").Append(E(DateTime.Now.ToString("yyyy-MM-dd HH:mm")))
          .Append(" | stale after ").Append(staleDays).Append(" days | read-only monitoring data from the last scans</div>");

        sb.Append("<div class=\"kpis\">");
        void K(string label, int n, string cls) => sb.Append("<div class=\"k ").Append(cls).Append("\"><b>").Append(n).Append("</b>").Append(E(label)).Append("</div>");
        K("Devices", grid.Rows.Count, ""); K("Compliant", N("Compliant"), "ok"); K("Stale", N("Stale"), N("Stale") > 0 ? "bad" : "");
        K("Updates pending", N("Updates pending"), N("Updates pending") > 0 ? "warn" : ""); K("Updates check failed", N("Updates check failed"), N("Updates check failed") > 0 ? "bad" : "");
        K("Reboot pending", N("Reboot pending"), N("Reboot pending") > 0 ? "warn" : "");
        K("Scan failed", N("Scan failed"), N("Scan failed") > 0 ? "bad" : ""); K("Not scanned / no data", N("Not scanned") + N("No patch data"), "");
        int osOut = grid.AsEnumerable().Count(r => F(r, "OSSupport") == "Out of support"), osSoon = grid.AsEnumerable().Count(r => F(r, "OSSupport") == "Ends soon");
        K("OS out of support", osOut, osOut > 0 ? "bad" : ""); K("OS support ends soon", osSoon, osSoon > 0 ? "warn" : "");
        sb.Append("</div>");

        string[] order = { "Scan failed", "Updates check failed", "Stale", "Updates pending", "Reboot pending", "No patch data", "Not scanned" };
        sb.Append("<h2>Needs attention</h2>");
        Table(sb, new[] { "Host", "State", "Days since patch", "Pending", "Missing KBs", "Reboot", "Last scan (UTC)" },
            grid.AsEnumerable().Where(r => F(r, "Compliance") != "Compliant")
                .OrderBy(r => Rank(order, F(r, "Compliance"))).ThenBy(r => F(r, "Host"), StringComparer.OrdinalIgnoreCase).Take(200)
                .Select(r => new[] { F(r, "Host"), F(r, "Compliance"), F(r, "DaysSincePatch"), F(r, "PendingUpdates"), Cut(F(r, "MissingKBs"), 120), F(r, "RebootPending"), F(r, "LastScanUtc") }),
            "Every scanned device is compliant.");

        sb.Append("<h2>Fix first: missing Windows updates ranked by exploit risk</h2>");
        try
        {
            var risk = RiskModel.Compute();
            Table(sb, new[] { "Priority", "KB", "Update", "Devices", "Why", "KEV CVEs", "Ransomware CVEs", "Max CVSS", "Max EPSS %", "KEV due", "Top CVEs" },
                risk.Where(x => x.Rank <= 3).Take(40).Select(x => new[] { RiskModel.Labels[x.Rank], x.Kb, Cut(x.Title, 100), x.Devices.ToString(), x.Basis, x.KevCves.ToString(), x.RansomCves.ToString(),
                    x.MaxCvss.ToString("0.#"), (x.MaxEpss * 100).ToString("0.#"), x.KevDue, x.TopCves }),
                "No missing update ranks High or above (or the threat feeds have not been refreshed yet: use Fix first > Refresh threat feeds, or --refresh-risk).");
            sb.Append("<p class=\"none\">").Append(E(RiskModel.FeedInfo())).Append("</p>");
        }
        catch (Exception rex) { sb.Append("<p class=\"none\">Risk ranking unavailable: ").Append(E(rex.Message)).Append("</p>"); }

        sb.Append("<h2>Device groups (automatic segments)</h2>");
        try
        {
            var grp = DeviceGroups.Assign(grid);
            foreach (var dim in grp.Dimensions.Where(d => d != "Compliance state"))
            {
                var rows = grp.Devices.GroupBy(d => grp.ByHost[d.Host][dim], StringComparer.OrdinalIgnoreCase).OrderByDescending(g => g.Count()).Take(40).ToList();
                if (rows.Count < 2 && dim is not ("Business criticality" or "Compliance scope")) continue;
                sb.Append("<h3 style=\"margin:14px 0 4px;font-size:14px\">").Append(E(dim)).Append("</h3>");
                Table(sb, new[] { "Group", "Devices", "Compliant", "Not compliant" },
                    rows.Select(g => new[] { g.Key, g.Count().ToString(), g.Count(d => d.Compliance == "Compliant").ToString(), g.Count(d => d.Compliance != "Compliant").ToString() }), "No devices.");
            }
        }
        catch (Exception gex) { sb.Append("<p class=\"none\">Device groups unavailable: ").Append(E(gex.Message)).Append("</p>"); }

        sb.Append("<h2>Operating system support</h2>");
        Table(sb, new[] { "Host", "Operating system", "Release", "Build", "Support", "Ends", "Note" },
            grid.AsEnumerable().Where(r => F(r, "OSSupport") is "Out of support" or "Ends soon" or "Unknown")
                .OrderBy(r => F(r, "OSSupport") == "Out of support" ? 0 : F(r, "OSSupport") == "Ends soon" ? 1 : 2).ThenBy(r => F(r, "Host"), StringComparer.OrdinalIgnoreCase).Take(300)
                .Select(r => new[] { F(r, "Host"), F(r, "OS"), F(r, "OSRelease"), F(r, "OSBuild"), F(r, "OSSupport"), F(r, "OSSupportEnds"), Cut(F(r, "OSSupportNote"), 120) }),
            "Every scanned operating system is within support.");

        sb.Append("<h2>Pending Microsoft updates (not installed yet)</h2>");
        var missing = Store.LoadMissing();
        Table(sb, new[] { "KB", "Update", "Classification", "Severity", "Devices", "Reboot" },
            missing.GroupBy(m => m.U.UpdateId).Select(g => (U: g.First().U, Hosts: g.Select(x => x.Host).Distinct(StringComparer.OrdinalIgnoreCase).Count()))
                .OrderByDescending(x => x.Hosts).ThenBy(x => x.U.Kb).Take(100)
                .Select(x => new[] { x.U.Kb.Length > 0 ? "KB" + x.U.Kb.TrimStart('K', 'B', 'k', 'b') : "", Cut(x.U.Title, 110), x.U.Classification, x.U.Severity, x.Hosts.ToString(), x.U.Reboot }),
            "No pending updates recorded (run Check updates to fill this).");

        sb.Append("<h2>Microsoft patches installed (per device)</h2>");
        var patches = Store.LoadPatches();
        Table(sb, new[] { "Host", "Installed patches", "Security updates", "Newest patch", "Newest KB" },
            patches.GroupBy(p => p.Host, StringComparer.OrdinalIgnoreCase).OrderBy(g => g.Key, StringComparer.OrdinalIgnoreCase).Take(300)
                .Select(g => { var newest = g.OrderByDescending(x => x.P.InstalledOn).First(); return new[] { g.Key, g.Count().ToString(), g.Count(x => x.P.Description.Contains("Security", StringComparison.OrdinalIgnoreCase)).ToString(), newest.P.InstalledOn, newest.P.Id }; }),
            "No installed-patch data yet (run a full scan).");

        sb.Append("<h2>Third-party software needing updates</h2>");
        var outdated = Outdated.Find(software.Where(x => SoftwareScanner.Classify(x.A.Name, x.A.Publisher) != "Security / AV").Select(x => (x.Host, x.A))).Where(o => !o.A.Microsoft).ToList();
        Table(sb, new[] { "Application", "Latest known", "Source", "Devices behind", "Installed versions", "Hosts" },
            outdated.GroupBy(o => SoftwareScanner.ProductKey(o.A.Name), StringComparer.OrdinalIgnoreCase)
                .OrderByDescending(g => g.Select(x => x.Host).Distinct(StringComparer.OrdinalIgnoreCase).Count()).Take(150)
                .Select(g => new[] { g.Key, g.First().Latest, g.First().Source, g.Select(x => x.Host).Distinct(StringComparer.OrdinalIgnoreCase).Count().ToString(),
                    string.Join(", ", g.Select(x => x.A.Version).Distinct().Take(6)), Cut(string.Join(", ", g.Select(x => x.Host).Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(x => x)), 140) }),
            "Nothing found outdated (or no software scan / Check latest versions has run yet).");

        sb.Append("<h2>Scan problems</h2>");
        Table(sb, new[] { "Host", "Status", "Failures in a row", "Detail" },
            grid.AsEnumerable().Where(r => (F(r, "Status").Length > 0 && F(r, "Status") != "OK")
                || (F(r, "SoftwareStatus").Length > 0 && F(r, "SoftwareStatus") != "OK")
                || (F(r, "UpdatesStatus").Length > 0 && F(r, "UpdatesStatus") != "OK"))
                .Take(200).Select(r => new[] { F(r, "Host"),
                    F(r, "Status").Length > 0 && F(r, "Status") != "OK" ? F(r, "Status")
                    : F(r, "UpdatesStatus").Length > 0 && F(r, "UpdatesStatus") != "OK" ? "Updates: " + F(r, "UpdatesStatus")
                    : "Software: " + F(r, "SoftwareStatus"),
                    F(r, "Failures"), Cut(F(r, "Status").Length > 0 && F(r, "Status") != "OK" ? F(r, "Result") : F(r, "UpdatesStatus").Length > 0 && F(r, "UpdatesStatus") != "OK" ? F(r, "UpdatesNote") : F(r, "SoftwareNote"), 160) }),
            "No scan problems.");

        sb.Append("<h2>Software changes in the ").Append(changeDays == 1 ? "24 hours" : "last " + changeDays + " days").Append("</h2>");
        Table(sb, new[] { "Time (UTC)", "Host", "Change", "Application", "Old", "New", "Vendor" },
            changes.Take(300).Select(c => new[] { c.Ts, c.Host, c.Kind, c.Name, c.OldV, c.NewV, c.Microsoft ? "Microsoft" : "Third-party" }),
            "No installs, removals or version changes recorded in this period (the first scan of a server is only a baseline).");

        sb.Append("<h2>Remote access tools found</h2>");
        Table(sb, new[] { "Application", "Servers", "Versions", "Hosts" },
            software.Where(x => x.A.Category == "Remote access").GroupBy(x => SoftwareScanner.ProductKey(x.A.Name), StringComparer.OrdinalIgnoreCase)
                .Select(g => new[] { g.Key, g.Select(x => x.Host).Distinct(StringComparer.OrdinalIgnoreCase).Count().ToString(), string.Join(", ", g.Select(x => x.A.Version).Distinct()),
                                     Cut(string.Join(", ", g.Select(x => x.Host).Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(x => x)), 160) }),
            "None found (or no software scan has run yet).");

        sb.Append("<h2>Products running in more than one version</h2>");
        var spread = software.GroupBy(x => SoftwareScanner.ProductKey(x.A.Name), StringComparer.OrdinalIgnoreCase)
            .Select(g =>
            {
                var vers = g.GroupBy(x => x.A.Version ?? "", StringComparer.OrdinalIgnoreCase).OrderByDescending(v => v.Key, Comparer<string>.Create(SoftwareScanner.CompareVersions)).ToList();
                int servers = g.Select(x => x.Host).Distinct(StringComparer.OrdinalIgnoreCase).Count();
                int onLatest = vers[0].Select(x => x.Host).Distinct(StringComparer.OrdinalIgnoreCase).Count();
                return (Name: g.Key, Servers: servers, Behind: servers - onLatest, Versions: vers.Count,
                        Spread: string.Join(", ", vers.Take(6).Select(v => (v.Key.Length == 0 ? "(none)" : v.Key) + " x" + v.Select(x => x.Host).Distinct(StringComparer.OrdinalIgnoreCase).Count())), Third: g.Any(x => !x.A.Microsoft));
            })
            .Where(x => x.Versions > 1 && x.Third).OrderByDescending(x => x.Behind).ThenByDescending(x => x.Servers).Take(40).ToList();
        Table(sb, new[] { "Application", "Servers", "Servers behind newest", "Version spread (newest first)" },
            spread.Select(x => new[] { x.Name, x.Servers.ToString(), x.Behind.ToString(), x.Spread }),
            "No third-party product is running in several versions (or no software scan has run yet). 'Newest' means the newest version found on your own servers.");

        sb.Append("</body></html>");
        return sb.ToString();
    }

    // Writes the dated report, a copy named latest, and CSVs for devices (with OS support), software, needs-update, Microsoft patches and pending patches; deletes dated files older than 60 days.
    internal static string WriteDaily(string folder, int staleDays)
    {
        Directory.CreateDirectory(folder);
        string day = DateTime.Now.ToString("yyyy-MM-dd");
        var utf8 = new UTF8Encoding(true);
        string html = Build(staleDays);
        string path = Path.Combine(folder, "WinPatch-Report-" + day + ".html");
        File.WriteAllText(path, html, utf8);
        File.WriteAllText(Path.Combine(folder, "WinPatch-Report-latest.html"), html, utf8);
        CsvExport.Write(Path.Combine(folder, "WinPatch-Devices-" + day + ".csv"), Store.LoadGrid(staleDays).DefaultView);

        var t = new DataTable();
        foreach (var n in new[] { "Host", "Application", "Version", "Publisher", "Category", "Vendor", "InstallDate", "SizeMB", "FirstSeenUtc", "ScannedUtc" }) t.Columns.Add(n, typeof(string));
        foreach (var r in Store.LoadApplications())
            t.Rows.Add(r.Host, r.A.Name, r.A.Version, r.A.Publisher, r.A.Category, r.A.Microsoft ? "Microsoft" : "Third-party", r.A.InstallDate, r.A.SizeMb > 0 ? r.A.SizeMb.ToString("0.#") : "", r.FirstSeen, r.FoundUtc);
        CsvExport.Write(Path.Combine(folder, "WinPatch-Software-" + day + ".csv"), t.DefaultView);

        var apps = Store.LoadApplications().Where(x => SoftwareScanner.Classify(x.A.Name, x.A.Publisher) != "Security / AV").Select(x => (x.Host, x.A));
        var tn = new DataTable();
        foreach (var n in new[] { "Host", "Application", "Publisher", "Vendor", "InstalledVersion", "LatestVersion", "Source" }) tn.Columns.Add(n, typeof(string));
        foreach (var o in Outdated.Find(apps)) tn.Rows.Add(o.Host, o.A.Name, o.A.Publisher, o.A.Microsoft ? "Microsoft" : "Third-party", o.A.Version, o.Latest, o.Source);
        CsvExport.Write(Path.Combine(folder, "WinPatch-NeedsUpdate-" + day + ".csv"), tn.DefaultView);

        var tp = new DataTable();
        foreach (var n in new[] { "Host", "KB", "Type", "InstalledOn", "InstalledBy", "ScannedUtc" }) tp.Columns.Add(n, typeof(string));
        foreach (var p in Store.LoadPatches()) tp.Rows.Add(p.Host, p.P.Id, p.P.Description, p.P.InstalledOn, p.P.InstalledBy, p.FoundUtc);
        CsvExport.Write(Path.Combine(folder, "WinPatch-MicrosoftPatches-" + day + ".csv"), tp.DefaultView);

        var tm = new DataTable();
        foreach (var n in new[] { "Host", "InstallOrder", "KB", "Title", "Classification", "Severity", "Released", "Size", "Reboot", "FoundUtc" }) tm.Columns.Add(n, typeof(string));
        foreach (var g in Store.LoadMissing().GroupBy(m => m.Host, StringComparer.OrdinalIgnoreCase).OrderBy(g => g.Key, StringComparer.OrdinalIgnoreCase))
        {
            string found = g.First().FoundUtc;
            foreach (var u in UpdatePlan.Order(g.Select(x => x.U)))
                tm.Rows.Add(g.Key, u.Order.ToString(), u.U.Kb.Length > 0 ? "KB" + u.U.Kb.TrimStart('K', 'B', 'k', 'b') : "", u.U.Title, u.U.Classification, u.U.Severity, u.U.Released?.ToString("yyyy-MM-dd") ?? "", UpdatePlan.FormatSize(u.U.SizeBytes), u.U.Reboot, found);
        }
        CsvExport.Write(Path.Combine(folder, "WinPatch-PendingPatches-" + day + ".csv"), tm.DefaultView);

        try
        {
            foreach (var f in new DirectoryInfo(folder).GetFiles("WinPatch-*-20*.*"))
                if (f.LastWriteTime < DateTime.Now.AddDays(-60)) f.Delete();
        }
        catch { }
        Store.HardenFile(path);
        Store.HardenFile(Path.Combine(folder, "WinPatch-Report-latest.html"));
        Store.HardenFile(Path.Combine(folder, "WinPatch-Devices-" + day + ".csv"));
        Store.HardenFile(Path.Combine(folder, "WinPatch-Software-" + day + ".csv"));
        foreach (var n in new[] { "NeedsUpdate", "MicrosoftPatches", "PendingPatches" }) Store.HardenFile(Path.Combine(folder, "WinPatch-" + n + "-" + day + ".csv"));
        return path;
    }
}

using System;
using System.Collections.Generic;
using System.Data;
using System.Drawing;
using System.Linq;
using System.Text.RegularExpressions;
using System.Windows.Forms;

namespace WinPatchMonitor;

// Read-only view of the installed applications found by the last software scan.
// Tabs are separated so content is not mixed:
//   By device                                 → pick a device, see its installed applications
//   By application / By version               → installed applications across the fleet (security products excluded)
//   Security products                         → AV / EDR / security agents only
//   Microsoft patches                         → Windows hotfixes / security updates per device (never mixed with applications)
//   Changes                                   → application install/remove/update history
// Nothing here talks to a server; it only reads the local database.
internal sealed class SoftwareForm : Form
{
    readonly IReadOnlyCollection<string>? hosts;
    readonly DataGridView needGrid = Grid(), deviceGrid = Grid(), patchGrid = Grid(), hostGrid = Grid(), appGrid = Grid(), verGrid = Grid(), secGrid = Grid(), chgGrid = Grid();
    readonly TextBox search = new() { Width = 200, PlaceholderText = "Filter application / publisher / host..." };
    readonly ComboBox category = new() { Width = 170, DropDownStyle = ComboBoxStyle.DropDownList };
    readonly CheckBox thirdOnly = new() { Text = "Third-party only", AutoSize = true, Margin = new Padding(8, 8, 3, 3) };
    readonly CheckBox multiOnly = new() { Text = "Only multi-version apps", AutoSize = true, Margin = new Padding(8, 8, 3, 3) };
    readonly Label daysLabel = new() { Text = "Changes window", AutoSize = true, Margin = new Padding(12, 10, 0, 0) };
    readonly ComboBox daysBox = new() { Width = 100, DropDownStyle = ComboBoxStyle.DropDownList };
    readonly Label summary = new() { Dock = DockStyle.Bottom, Height = 26, Padding = new Padding(8, 5, 8, 0), Font = new Font(SystemFonts.DefaultFont, FontStyle.Bold) };
    readonly TabControl tabs = new() { Dock = DockStyle.Fill };
    readonly Label filterHint = new() { AutoSize = true, ForeColor = Ui.Muted, Margin = new Padding(12, 10, 3, 0) };

    List<(string Host, InstalledApp A, string FoundUtc, string FirstSeen)> all = new();
    List<(string Host, PatchRow P, string FoundUtc)> patches = new();
    List<OutdatedApp> outdated = new();
    List<(string Ts, string Host, string Kind, string Name, string OldV, string NewV, string Publisher, string Category, bool Microsoft)> changes = new();
    static readonly int[] DayChoices = { 7, 30, 90, 365 };
    int Days => DayChoices[Math.Max(0, daysBox.SelectedIndex)];
    bool loading;
    readonly ToolTip categoryLabelTip = new();

    static Regex PatchNameRx => SoftwareScanner.PatchNameRx;

    static readonly Regex SecurityProductNameRx = new(
        @"SentinelOne|Sentinel Agent|\bDefender\b|Antivirus|Endpoint Security|McAfee|Symantec|Kaspersky|\bESET\b|CrowdStrike|Sophos|Trend Micro|Malwarebytes|Bitdefender|Carbon Black|Cylance|Windows Security",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);

    static readonly Regex SecurityPublisherRx = new(
        @"Symantec|McAfee|Kaspersky|\bESET\b|CrowdStrike|Sophos|Trend Micro|Malwarebytes|Bitdefender|SentinelOne|Carbon Black",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);

    static DataGridView Grid()
    {
        var g = new DataGridView
        {
            Dock = DockStyle.Fill, ReadOnly = true, AllowUserToAddRows = false, AllowUserToResizeRows = false, RowHeadersVisible = false,
            AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.DisplayedCells, SelectionMode = DataGridViewSelectionMode.FullRowSelect, MultiSelect = true
        };
        Ui.StyleGrid(g);
        return g;
    }

    internal SoftwareForm(IReadOnlyCollection<string>? hosts)
    {
        this.hosts = hosts;
        Text = hosts == null ? "Installed software | all devices" : $"Installed software | {hosts.Count} selected device(s)";
        Width = 1380; Height = 760; MinimumSize = new Size(920, 440);

        var top = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, Padding = new Padding(8, 4, 8, 4) };
        var reload = new Button { Text = "Reload", Width = 80, Height = 28 };
        var checkBtn = new Button { Text = "Check latest versions", Width = 150, Height = 28 };
        var exportBtn = new Button { Text = "Export this tab CSV", Width = 140, Height = 28 };
        foreach (int d in DayChoices) daysBox.Items.Add("Last " + d + " days");
        daysBox.SelectedIndex = 1;
        foreach (Control c in new Control[] { search, category, daysBox }) c.Margin = new Padding(3, 5, 3, 3);
        top.Controls.AddRange(new Control[] { reload, checkBtn, search, category, thirdOnly, multiOnly, daysLabel, daysBox, exportBtn, filterHint });

        var split = new SplitContainer { Dock = DockStyle.Fill, SplitterDistance = 330, FixedPanel = FixedPanel.Panel1 };
        split.Panel1.Controls.Add(deviceGrid); split.Panel2.Controls.Add(hostGrid);
        var t1 = new TabPage("By device"); t1.Controls.Add(split);
        var t2 = new TabPage("By application"); t2.Controls.Add(appGrid);
        var t3 = new TabPage("By version"); t3.Controls.Add(verGrid);
        var tNeed = new TabPage("Needs update"); tNeed.Controls.Add(needGrid);
        var tSec = new TabPage("Security products"); tSec.Controls.Add(secGrid);
        var tPatch = new TabPage("Microsoft patches"); tPatch.Controls.Add(patchGrid);
        var tChg = new TabPage("Changes"); tChg.Controls.Add(chgGrid);
        tabs.TabPages.AddRange(new[] { t1, t2, t3, tNeed, tSec, tPatch, tChg });
        Controls.Add(tabs); Controls.Add(top); Controls.Add(summary);

        category.Items.Add("All categories");
        category.SelectedIndex = 0;

        reload.Click += (_, _) => LoadData();
        checkBtn.Click += async (_, _) =>
        {
            checkBtn.Enabled = false; var old = checkBtn.Text; checkBtn.Text = "Checking...";
            try
            {
                var errors = await LatestVersions.RefreshAsync(System.Threading.CancellationToken.None);
                LoadData();
                string msg = errors.Count == 0 ? "All vendor sources answered." : errors.Count + " source(s) failed (their last good version is kept):\n\n" + string.Join("\n", errors.Take(10));
                Notify.Done("Latest versions checked", msg + "\n\nSources are listed in:\n" + LatestVersions.CatalogFile, this);
            }
            catch (Exception ex) { Notify.Error("Could not check latest versions", ex, "Downloading vendor version information", this); }
            finally { checkBtn.Text = old; checkBtn.Enabled = true; }
        };
        search.TextChanged += (_, _) => Rebuild();
        category.SelectedIndexChanged += (_, _) => { if (!loading) Rebuild(); };
        thirdOnly.CheckedChanged += (_, _) => Rebuild();
        multiOnly.CheckedChanged += (_, _) => Rebuild();
        daysBox.SelectedIndexChanged += (_, _) => { if (!loading) LoadData(); };
        deviceGrid.SelectionChanged += (_, _) => ApplyDeviceFilter();
        tabs.SelectedIndexChanged += (_, _) => { UpdateFilterUi(); Rebuild(); };
        exportBtn.Click += (_, _) => ExportActiveTab();

        UpdateFilterUi();
        LoadData();
    }

    // Tabs: 0 By device, 1 By application, 2 By version, 3 Needs update, 4 Security products, 5 Microsoft patches, 6 Changes
    void UpdateFilterUi()
    {
        int i = tabs.SelectedIndex;
        bool changesTab = i == 6;

        category.Enabled = i != 4;                          // security tab is one category by definition
        thirdOnly.Enabled = i != 5;                         // patches are all Microsoft
        multiOnly.Visible = multiOnly.Enabled = i is 1 or 2;
        daysLabel.Visible = daysBox.Visible = daysBox.Enabled = changesTab;
        categoryLabelTip.SetToolTip(category, i == 5 ? "Patch type" : "Category");

        filterHint.Text = i switch
        {
            0 => "Select one or more devices on the left to see their installed applications",
            1 => "Fleet view: one row per application",
            2 => "Each application version and which servers run it",
            3 => "Applications older than the newest known version. Use Check latest versions for vendor data.",
            4 => "AV / EDR / security agents only",
            5 => "Microsoft hotfixes and security updates (from the last full scan). Filter by patch type.",
            6 => "Application install / remove / version changes in the selected window",
            _ => ""
        };
        FillCategories();
    }

    // The category list only offers categories that exist in the data shown on the active tab.
    void FillCategories()
    {
        int i = tabs.SelectedIndex;
        IEnumerable<string> cats = i switch
        {
            0 or 1 or 2 => all.Where(r => !IsSecurityProduct(r.A)).Select(r => r.A.Category),
            3 => outdated.Select(o => o.A.Category),
            5 => patches.Select(p => PatchType(p.P)),
            6 => changes.Where(c => !PatchNameRx.IsMatch(c.Name)).Select(c => c.Category),
            _ => Enumerable.Empty<string>()
        };
        string keep = category.SelectedItem as string ?? "All categories";
        loading = true;
        category.Items.Clear(); category.Items.Add("All categories");
        foreach (var c in cats.Where(c => !string.IsNullOrEmpty(c)).Distinct().OrderBy(c => c)) category.Items.Add(c);
        int idx = category.Items.IndexOf(keep);
        category.SelectedIndex = idx >= 0 ? idx : 0;
        loading = false;
    }

    void LoadData()
    {
        try { all = Store.LoadSoftware(hosts); patches = Store.LoadPatches(hosts); changes = Store.LoadSoftwareChanges(hosts, Days); }
        catch (Exception ex) { Notify.Error("Could not read software inventory", ex, "Loading the software data"); return; }
        // Applications only, one row per host + application + version (older scans may still hold patches or x64/x86 duplicates).
        all = all.Where(r => !IsPatchUpdate(r.A) && r.A.Arch is not ("user" or "store"))
                 .GroupBy(r => (r.Host.ToLowerInvariant(), SoftwareScanner.AppKey(r.A.Name, r.A.Version)))
                 .Select(g => g.First()).ToList();
        try { outdated = Outdated.Find(all.Where(r => !IsSecurityProduct(r.A)).Select(r => (r.Host, r.A))); }
        catch { outdated = new(); }
        FillCategories();
        Rebuild();
    }

    static string PatchType(PatchRow p) => p.Description.Length > 0 ? p.Description : "Other";

    // Shows only the applications of the devices selected in the device list (all devices when none is selected).
    void ApplyDeviceFilter()
    {
        if (hostGrid.DataSource is not DataTable t) return;
        var sel = deviceGrid.SelectedRows.Cast<DataGridViewRow>().Select(r => Convert.ToString(r.Cells["Host"].Value) ?? "").Where(h => h.Length > 0).ToList();
        t.DefaultView.RowFilter = sel.Count == 0 ? "" : "Host IN (" + string.Join(",", sel.Select(h => "'" + h.Replace("'", "''") + "'")) + ")";
    }

    static int CompareVersions(string a, string b) => SoftwareScanner.CompareVersions(a, b);
    static string ProductKey(InstalledApp a) => SoftwareScanner.ProductKey(a.Name);

    static bool IsPatchUpdate(InstalledApp a) => PatchNameRx.IsMatch(a.Name ?? "");

    static bool IsSecurityProduct(InstalledApp a)
    {
        if (IsPatchUpdate(a)) return false; // patches are not "products"
        if (string.Equals(a.Category, "Security / AV", StringComparison.OrdinalIgnoreCase)) return true;
        string n = a.Name ?? "", p = a.Publisher ?? "";
        return SecurityProductNameRx.IsMatch(n) || SecurityPublisherRx.IsMatch(p);
    }

    static bool MatchesSearch(string q, string? host, string? name, string? publisher) =>
        q.Length == 0
        || (name?.Contains(q, StringComparison.OrdinalIgnoreCase) ?? false)
        || (publisher?.Contains(q, StringComparison.OrdinalIgnoreCase) ?? false)
        || (host?.Contains(q, StringComparison.OrdinalIgnoreCase) ?? false);

    IEnumerable<(string Host, InstalledApp A, string FoundUtc, string FirstSeen)> BaseFilter(
        IEnumerable<(string Host, InstalledApp A, string FoundUtc, string FirstSeen)> src, bool applyCategory)
    {
        string q = search.Text.Trim();
        string cat = category.SelectedIndex > 0 ? (string)category.SelectedItem! : "";
        return src.Where(r =>
            (!thirdOnly.Checked || !r.A.Microsoft)
            && (!applyCategory || cat.Length == 0 || r.A.Category == cat)
            && MatchesSearch(q, r.Host, r.A.Name, r.A.Publisher));
    }

    void Rebuild()
    {
        // Partition inventory so tabs never mix applications and security products.
        var normal = all.Where(r => !IsSecurityProduct(r.A)).ToList();
        var security = all.Where(r => IsSecurityProduct(r.A)).ToList();

        var appRows = BaseFilter(normal, applyCategory: true).ToList();
        var secRows = BaseFilter(security, applyCategory: false).ToList();

        // --- Per server (normal apps) ---
        var keepDevices = deviceGrid.SelectedRows.Cast<DataGridViewRow>().Select(r => Convert.ToString(r.Cells["Host"].Value) ?? "").ToHashSet(StringComparer.OrdinalIgnoreCase);
        var dev = new DataTable();
        foreach (var (n, ty) in new (string, Type)[] { ("Host", typeof(string)), ("Apps", typeof(long)), ("ThirdParty", typeof(long)), ("ScannedUtc", typeof(string)) }) dev.Columns.Add(n, ty);
        foreach (var g in appRows.GroupBy(r => r.Host, StringComparer.OrdinalIgnoreCase).OrderBy(g => g.Key, StringComparer.OrdinalIgnoreCase))
            dev.Rows.Add(g.Key, (long)g.Count(), (long)g.Count(x => !x.A.Microsoft), g.Max(x => x.FoundUtc));
        deviceGrid.DataSource = dev;
        deviceGrid.ClearSelection();
        if (keepDevices.Count > 0) foreach (DataGridViewRow row in deviceGrid.Rows) if (keepDevices.Contains(Convert.ToString(row.Cells["Host"].Value) ?? "")) row.Selected = true;
        hostGrid.DataSource = BuildHostTable(appRows);
        ApplyDeviceFilter();
        SizeCol(hostGrid, "Application", 280);
        SizeCol(hostGrid, "InstallLocation", fill: true);

        // --- Microsoft patches (own tab, never mixed with applications) ---
        string pq = search.Text.Trim();
        string ptype = category.SelectedIndex > 0 ? (string)category.SelectedItem! : "";
        var tp = new DataTable();
        foreach (var (n, ty) in new (string, Type)[] { ("Host", typeof(string)), ("KB", typeof(string)), ("Type", typeof(string)), ("InstalledOn", typeof(string)), ("InstalledBy", typeof(string)), ("ScannedUtc", typeof(string)) }) tp.Columns.Add(n, ty);
        tp.BeginLoadData();
        foreach (var p in patches)
        {
            if (ptype.Length > 0 && PatchType(p.P) != ptype) continue;
            if (!(MatchesSearch(pq, p.Host, p.P.Id, p.P.Description))) continue;
            tp.Rows.Add(p.Host, p.P.Id, PatchType(p.P), p.P.InstalledOn, p.P.InstalledBy, p.FoundUtc);
        }
        tp.EndLoadData();
        tp.DefaultView.Sort = "Host ASC, InstalledOn DESC, KB ASC";
        patchGrid.DataSource = tp;
        SizeCol(patchGrid, "InstalledBy", fill: true);

        // --- Needs update (own tab) ---
        string nq = search.Text.Trim();
        string ncat = category.SelectedIndex > 0 ? (string)category.SelectedItem! : "";
        var tn = new DataTable();
        foreach (var (n, ty) in new (string, Type)[] { ("Host", typeof(string)), ("Application", typeof(string)), ("Publisher", typeof(string)), ("Category", typeof(string)),
            ("Vendor", typeof(string)), ("InstalledVersion", typeof(string)), ("LatestVersion", typeof(string)), ("Source", typeof(string)) }) tn.Columns.Add(n, ty);
        tn.BeginLoadData();
        foreach (var o in outdated)
        {
            if (thirdOnly.Checked && o.A.Microsoft) continue;
            if (ncat.Length > 0 && o.A.Category != ncat) continue;
            if (!MatchesSearch(nq, o.Host, o.A.Name, o.A.Publisher)) continue;
            tn.Rows.Add(o.Host, o.A.Name, o.A.Publisher, o.A.Category, o.A.Microsoft ? "Microsoft" : "Third-party", o.A.Version, o.Latest, o.Source);
        }
        tn.EndLoadData();
        tn.DefaultView.Sort = "Application ASC, Host ASC";
        needGrid.DataSource = tn;
        SizeCol(needGrid, "Application", 300);
        SizeCol(needGrid, "Source", fill: true);

        // --- By application (fleet, normal apps) ---
        var t2 = BuildFleetTable(appRows, multiOnly.Checked);
        t2.DefaultView.Sort = "ServersBehind DESC, Servers DESC, Application ASC";
        appGrid.DataSource = t2;
        SizeCol(appGrid, "Application", 300);
        SizeCol(appGrid, "VersionSpread", fill: true);

        // --- By version (normal apps) ---
        var t3 = BuildVersionTable(appRows, multiOnly.Checked);
        t3.DefaultView.Sort = "Application ASC, Servers DESC";
        verGrid.DataSource = t3;
        SizeCol(verGrid, "Application", 300);
        SizeCol(verGrid, "ServerList", fill: true);

        // --- Security products only ---
        secGrid.DataSource = BuildHostTable(secRows, includeKind: false);
        SizeCol(secGrid, "Application", 300);
        SizeCol(secGrid, "InstallLocation", fill: true);

        // --- Changes ---
        string q = search.Text.Trim();
        string cat = category.SelectedIndex > 0 ? (string)category.SelectedItem! : "";
        var t4 = new DataTable();
        foreach (var (n, ty) in new (string, Type)[] {
            ("TimeUtc", typeof(string)), ("Host", typeof(string)), ("Change", typeof(string)), ("Application", typeof(string)),
            ("OldVersion", typeof(string)), ("NewVersion", typeof(string)), ("Publisher", typeof(string)),
            ("Category", typeof(string)), ("Vendor", typeof(string)), ("Bucket", typeof(string)) })
            t4.Columns.Add(n, ty);
        t4.BeginLoadData();
        foreach (var ch in changes)
        {
            if (PatchNameRx.IsMatch(ch.Name)) continue;
            if (thirdOnly.Checked && ch.Microsoft) continue;
            if (cat.Length > 0 && ch.Category != cat) continue;
            if (!MatchesSearch(q, ch.Host, ch.Name, ch.Publisher)) continue;
            string bucket = (string.Equals(ch.Category, "Security / AV", StringComparison.OrdinalIgnoreCase) || SecurityProductNameRx.IsMatch(ch.Name) || SecurityPublisherRx.IsMatch(ch.Publisher ?? ""))
                    ? "Security product" : "Application";
            t4.Rows.Add(ch.Ts, ch.Host, ch.Kind, ch.Name, ch.OldV, ch.NewV, ch.Publisher, ch.Category,
                ch.Microsoft ? "Microsoft" : "Third-party", bucket);
        }
        t4.EndLoadData();
        chgGrid.DataSource = t4;
        SizeCol(chgGrid, "Application", 280);

        // Summary depends on active tab so numbers match what you see
        int i = tabs.SelectedIndex;
        if (all.Count == 0 && patches.Count == 0)
        {
            summary.Text = "No software inventory stored. Run Scan software on the main window first.";
            return;
        }
        summary.Text = i switch
        {
            0 => $"{appRows.Count} applications on {CountHosts(appRows)} device(s)  ·  {hostGrid.Rows.Count} shown for the selected device(s)",
            1 => $"{t2.Rows.Count} products  ·  {CountBehind(t2)} with more than one version in use",
            2 => $"{t3.Rows.Count} application+version rows  ·  {CountHosts(appRows)} host(s)",
            3 => $"{tn.Rows.Count} outdated installs on {tn.AsEnumerable().Select(r => r.Field<string>("Host")).Distinct().Count()} device(s)  ·  {tn.AsEnumerable().Count(r => (r.Field<string>("Source") ?? "").StartsWith("Vendor"))} compared with vendor data",
            4 => $"{secRows.Count} security products on {CountHosts(secRows)} host(s)",
            5 => $"{tp.Rows.Count} patches on {tp.AsEnumerable().Select(r => r.Field<string>("Host")).Distinct().Count()} device(s)",
            6 => $"{t4.Rows.Count} changes in the last {Days} days",
            _ => ""
        };
    }

    static int CountHosts(List<(string Host, InstalledApp A, string FoundUtc, string FirstSeen)> rows) =>
        rows.Select(r => r.Host).Distinct(StringComparer.OrdinalIgnoreCase).Count();

    static int CountBehind(DataTable t)
    {
        int n = 0;
        foreach (DataRow dr in t.Rows) if (dr["ServersBehind"] is long lb && lb > 0) n++;
        return n;
    }

    static DataTable BuildHostTable(List<(string Host, InstalledApp A, string FoundUtc, string FirstSeen)> rows, bool includeKind = false)
    {
        var t = new DataTable();
        var cols = new List<(string, Type)>
        {
            ("Host", typeof(string)), ("Application", typeof(string)), ("Version", typeof(string)), ("Publisher", typeof(string)),
            ("Category", typeof(string)), ("Vendor", typeof(string)), ("InstallDate", typeof(string)),
            ("SizeMB", typeof(double)), ("InstallLocation", typeof(string)), ("FirstSeenUtc", typeof(string)), ("ScannedUtc", typeof(string))
        };
        if (includeKind) cols.Insert(1, ("Kind", typeof(string)));
        foreach (var (n, ty) in cols) t.Columns.Add(n, ty);
        t.BeginLoadData();
        foreach (var r in rows.OrderBy(x => x.Host, StringComparer.OrdinalIgnoreCase).ThenBy(x => x.A.Name, StringComparer.OrdinalIgnoreCase))
        {
            var values = new List<object?>
            {
                r.Host, r.A.Name, r.A.Version, r.A.Publisher, r.A.Category,
                r.A.Microsoft ? "Microsoft" : "Third-party", r.A.InstallDate,
                r.A.SizeMb > 0 ? r.A.SizeMb : DBNull.Value, r.A.InstallLocation, r.FirstSeen, r.FoundUtc
            };
            if (includeKind) values.Insert(1, r.A.Category);
            t.Rows.Add(values.ToArray());
        }
        t.EndLoadData();
        return t;
    }

    DataTable BuildFleetTable(List<(string Host, InstalledApp A, string FoundUtc, string FirstSeen)> rows, bool multiVersionOnly)
    {
        var t = new DataTable();
        foreach (var (n, ty) in new (string, Type)[] {
            ("Application", typeof(string)), ("Publisher", typeof(string)), ("Category", typeof(string)), ("Vendor", typeof(string)),
            ("Servers", typeof(long)), ("Versions", typeof(long)), ("LatestVersion", typeof(string)),
            ("ServersOnLatest", typeof(long)), ("ServersBehind", typeof(long)), ("VersionSpread", typeof(string)) })
            t.Columns.Add(n, ty);
        t.BeginLoadData();
        foreach (var g in rows.GroupBy(r => ProductKey(r.A), StringComparer.OrdinalIgnoreCase))
        {
            var versions = g.GroupBy(x => x.A.Version ?? "", StringComparer.OrdinalIgnoreCase).ToList();
            if (multiVersionOnly && versions.Count < 2) continue;
            string latest = versions.Select(v => v.Key).OrderByDescending(v => v, Comparer<string>.Create(CompareVersions)).First();
            int servers = g.Select(x => x.Host).Distinct(StringComparer.OrdinalIgnoreCase).Count();
            int onLatest = versions.First(v => v.Key.Equals(latest, StringComparison.OrdinalIgnoreCase))
                .Select(x => x.Host).Distinct(StringComparer.OrdinalIgnoreCase).Count();
            string spread = string.Join(", ", versions.OrderByDescending(v => v.Key, Comparer<string>.Create(CompareVersions))
                .Select(v => $"{(v.Key.Length == 0 ? "(no version)" : v.Key)} x{v.Select(x => x.Host).Distinct(StringComparer.OrdinalIgnoreCase).Count()}"));
            var first = g.First().A;
            t.Rows.Add(g.Key, first.Publisher, first.Category, first.Microsoft ? "Microsoft" : "Third-party",
                (long)servers, (long)versions.Count, latest, (long)onLatest, (long)(servers - onLatest), spread);
        }
        t.EndLoadData();
        return t;
    }

    static DataTable BuildVersionTable(List<(string Host, InstalledApp A, string FoundUtc, string FirstSeen)> rows, bool multiVersionOnly)
    {
        var t = new DataTable();
        foreach (var (n, ty) in new (string, Type)[] {
            ("Application", typeof(string)), ("Version", typeof(string)), ("Publisher", typeof(string)), ("Category", typeof(string)),
            ("Vendor", typeof(string)), ("Servers", typeof(long)), ("ServerList", typeof(string)) })
            t.Columns.Add(n, ty);
        t.BeginLoadData();
        var multi = multiVersionOnly
            ? rows.GroupBy(r => ProductKey(r.A), StringComparer.OrdinalIgnoreCase)
                  .Where(p => p.Select(x => (x.A.Version ?? "").ToLowerInvariant()).Distinct().Count() > 1)
                  .Select(p => p.Key).ToHashSet(StringComparer.OrdinalIgnoreCase)
            : null;
        foreach (var g in rows.GroupBy(r => (ProductKey(r.A).ToLowerInvariant(), (r.A.Version ?? "").ToLowerInvariant())))
        {
            if (multi != null && !multi.Contains(ProductKey(g.First().A))) continue;
            var first = g.First().A;
            var names = g.Select(x => x.Host).Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToList();
            t.Rows.Add(ProductKey(first), first.Version, first.Publisher, first.Category, first.Microsoft ? "Microsoft" : "Third-party",
                (long)names.Count, string.Join(", ", names.Take(25)) + (names.Count > 25 ? $", ... (+{names.Count - 25} more)" : ""));
        }
        t.EndLoadData();
        return t;
    }

    static void SizeCol(DataGridView g, string name, int width = 0, bool fill = false)
    {
        if (!g.Columns.Contains(name)) return;
        if (fill) g.Columns[name]!.AutoSizeMode = DataGridViewAutoSizeColumnMode.Fill;
        else if (width > 0) g.Columns[name]!.Width = width;
    }

    void ExportActiveTab()
    {
        var (grid, file) = tabs.SelectedIndex switch
        {
            0 => (hostGrid, "WinPatch-Software-ByDevice.csv"),
            1 => (appGrid, "WinPatch-Software-ByApplication.csv"),
            2 => (verGrid, "WinPatch-Software-ByVersion.csv"),
            3 => (needGrid, "WinPatch-Software-NeedsUpdate.csv"),
            4 => (secGrid, "WinPatch-Software-SecurityProducts.csv"),
            5 => (patchGrid, "WinPatch-MicrosoftPatches.csv"),
            6 => (chgGrid, "WinPatch-Software-Changes.csv"),
            _ => (hostGrid, "WinPatch-Software.csv")
        };
        if (grid.DataSource is not DataTable t) return;
        using var dialog = new SaveFileDialog { Filter = "CSV files (*.csv)|*.csv", FileName = file };
        if (dialog.ShowDialog(this) != DialogResult.OK) return;
        try { CsvExport.Write(dialog.FileName, t.DefaultView); }
        catch (Exception ex) { Notify.Error("Export failed", ex, "Saving the CSV", this); return; }
        Notify.Done("Export finished", "CSV saved:\n" + dialog.FileName, this);
    }
}

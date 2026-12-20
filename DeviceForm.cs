using System;
using System.Collections.Generic;
using System.Data;
using System.Drawing;
using System.Linq;
using System.Windows.Forms;

namespace WinPatchMonitor;

// Everything stored about one device, opened by double-clicking a row on the main grid. Read-only, local database only.
//   Hardware / OS  ·  Installed software  ·  Pending patches  ·  Software needing updates
internal sealed class DeviceForm : Form
{
    readonly string host;
    readonly int staleDays;
    readonly DataGridView hwGrid = Grid(), swGrid = Grid(), patchGrid = Grid(), outGrid = Grid();
    readonly TabControl tabs = new() { Dock = DockStyle.Fill };
    readonly Label header = new() { Dock = DockStyle.Top, Height = 46, Font = new Font("Segoe UI Semibold", 13f), ForeColor = Ui.Navy, Padding = new Padding(12, 10, 0, 0) };
    readonly Label note = new() { Dock = DockStyle.Bottom, Height = 26, ForeColor = Ui.Muted, Padding = new Padding(10, 5, 0, 0) };
    readonly TextBox search = new() { Width = 220, PlaceholderText = "Filter installed software..." };
    readonly CheckBox thirdOnly = new() { Text = "Third-party only", AutoSize = true, Margin = new Padding(8, 8, 3, 3) };
    DataTable swTable = new();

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

    internal DeviceForm(string host, int staleDays)
    {
        this.host = host; this.staleDays = staleDays;
        Text = "Device details | " + host;
        Width = 1180; Height = 720; MinimumSize = new Size(820, 440); StartPosition = FormStartPosition.CenterParent;

        var swPage = new TabPage("Installed software");
        var swTop = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, Padding = new Padding(6, 4, 6, 4) };
        swTop.Controls.AddRange(new Control[] { search, thirdOnly });
        search.Margin = new Padding(3, 5, 3, 3);
        swPage.Controls.Add(swGrid); swPage.Controls.Add(swTop);

        tabs.TabPages.Add(new TabPage("Hardware / OS") { Controls = { hwGrid } });
        tabs.TabPages.Add(swPage);
        tabs.TabPages.Add(new TabPage("Pending patches") { Controls = { patchGrid } });
        tabs.TabPages.Add(new TabPage("Software needing updates") { Controls = { outGrid } });

        var export = new Button { Text = "Export this tab CSV", Width = 140, Height = 28, Dock = DockStyle.Right };
        var bottom = new Panel { Dock = DockStyle.Bottom, Height = 34 };
        bottom.Controls.Add(note); bottom.Controls.Add(export);
        Controls.Add(tabs); Controls.Add(header); Controls.Add(bottom);

        search.TextChanged += (_, _) => FilterSoftware();
        thirdOnly.CheckedChanged += (_, _) => FilterSoftware();
        tabs.SelectedIndexChanged += (_, _) => UpdateNote();
        export.Click += (_, _) => ExportTab();
        LoadAll();
    }

    static DataTable Table(params (string, Type)[] cols)
    {
        var t = new DataTable();
        foreach (var (n, ty) in cols) t.Columns.Add(n, ty);
        return t;
    }

    static string S(object? o) => o is null or DBNull ? "" : Convert.ToString(o) ?? "";

    void LoadAll()
    {
        try
        {
            LoadHardware();
            LoadSoftwareTabs();
            LoadPatches();
        }
        catch (Exception ex) { Notify.Error("Could not read device details", ex, "Loading " + host, this); }
        UpdateNote();
    }

    void LoadHardware()
    {
        var grid = Store.LoadGrid(staleDays);
        DataRow? r = grid.Rows.Cast<DataRow>().FirstOrDefault(x => string.Equals(S(x["Host"]), host, StringComparison.OrdinalIgnoreCase));
        var t = Table(("Group", typeof(string)), ("Item", typeof(string)), ("Value", typeof(string)));
        if (r == null) { t.Rows.Add("", "Device", "Not found in the inventory"); hwGrid.DataSource = t; return; }

        string V(string col) => S(r[col]);
        string Num(string col, string unit) => r[col] is DBNull ? "" : Convert.ToDouble(r[col]).ToString("0.#") + " " + unit;
        void Add(string g, string item, string v) { if (v.Length > 0) t.Rows.Add(g, item, v); }

        header.Text = $"{host}   ·   {V("Compliance")}" + (V("OSSupport").Length > 0 && V("OSSupport") != "Supported" ? $"   ·   OS: {V("OSSupport")}" : "");
        Add("Identity", "Host", host); Add("Identity", "Domain", V("Domain")); Add("Identity", "Logged-on user", V("LoggedOnUser"));
        Add("Hardware", "Manufacturer", V("Manufacturer")); Add("Hardware", "Model", V("Model")); Add("Hardware", "Serial number", V("Serial"));
        Add("Hardware", "BIOS", V("BIOS")); Add("Hardware", "CPU", V("CPU")); Add("Hardware", "Memory", Num("RamGB", "GB"));
        Add("Hardware", "System drive size", Num("SizeCGB", "GB")); Add("Hardware", "System drive free", Num("FreeCGB", "GB"));
        try
        {
            var (disks, nics) = Store.LoadHardwareDetail(host);
            foreach (var d in disks)
            {
                string size = d.SizeGb is double sz ? sz.ToString("0.#") + " GB" : "";
                string free = d.FreeGb is double fr ? ", " + fr.ToString("0.#") + " GB free" : "";
                string extra = (d.Detail.Length > 0 ? ", " + d.Detail : "") + (d.Serial.Length > 0 ? ", S/N " + d.Serial : "");
                Add(d.Kind == "Physical" ? "Physical disks" : "Volumes", d.Name, size + free + extra);
            }
            foreach (var n in nics)
                Add("Network adapters", n.Name, $"MAC {n.Mac}" + (n.Ips.Length > 0 ? ", IP " + n.Ips : "") + (n.Gateway.Length > 0 ? ", gateway " + n.Gateway : "")
                    + (n.Dns.Length > 0 ? ", DNS " + n.Dns : "") + (n.Dhcp ? ", DHCP" : ", static"));
        }
        catch { }
        Add("Operating system", "OS", V("OS")); Add("Operating system", "Version", V("OSVersion")); Add("Operating system", "Build", V("OSBuild"));
        Add("Operating system", "Release", V("OSRelease")); Add("Operating system", "Support status", V("OSSupport")); Add("Operating system", "Support ends", V("OSSupportEnds")); Add("Operating system", "Support note", V("OSSupportNote"));
        Add("Operating system", "Architecture", V("OSArch")); Add("Operating system", "Installed", V("OSInstalled")); Add("Operating system", "Last boot (UTC)", V("LastBootUtc"));
        Add("Patch status", "Compliance", V("Compliance")); Add("Patch status", "Last patch installed", V("LastPatch"));
        Add("Patch status", "Days since last patch", V("DaysSincePatch")); Add("Patch status", "Installed hotfixes", V("Hotfixes"));
        Add("Patch status", "Pending updates", V("PendingUpdates")); Add("Patch status", "Missing KBs", V("MissingKBs"));
        Add("Patch status", "Oldest missing (days)", V("OldestMissingDays")); Add("Patch status", "Reboot pending", V("RebootPending"));
        Add("Patch status", "Reboot reason", V("RebootReason"));
        Add("Scan", "Last scan (UTC)", V("LastScanUtc")); Add("Scan", "Scan status", V("Status")); Add("Scan", "Update check (UTC)", V("UpdatesScanUtc"));
        Add("Scan", "Update check status", V("UpdatesStatus")); Add("Scan", "Software scan (UTC)", V("SoftwareScanUtc")); Add("Scan", "Software scan status", V("SoftwareStatus"));
        Add("Scan", "Login", V("Auth")); Add("Scan", "Result", V("Result"));
        hwGrid.DataSource = t;
        if (hwGrid.Columns.Contains("Value")) hwGrid.Columns["Value"]!.AutoSizeMode = DataGridViewAutoSizeColumnMode.Fill;
    }

    void LoadSoftwareTabs()
    {
        // Installed software of this device (applications only, one row per application + version).
        var fleet = Store.LoadSoftware(null)
            .Where(r => !SoftwareScanner.PatchNameRx.IsMatch(r.A.Name) && r.A.Arch is not ("user" or "store"))
            .GroupBy(r => (r.Host.ToLowerInvariant(), SoftwareScanner.AppKey(r.A.Name, r.A.Version)))
            .Select(g => g.First()).ToList();
        var mine = fleet.Where(r => string.Equals(r.Host, host, StringComparison.OrdinalIgnoreCase)).ToList();

        swTable = Table(("Application", typeof(string)), ("Version", typeof(string)), ("Publisher", typeof(string)), ("Category", typeof(string)),
            ("Vendor", typeof(string)), ("InstallDate", typeof(string)), ("SizeMB", typeof(double)), ("InstallLocation", typeof(string)), ("FirstSeenUtc", typeof(string)));
        swTable.BeginLoadData();
        foreach (var r in mine.OrderBy(x => x.A.Name, StringComparer.OrdinalIgnoreCase))
            swTable.Rows.Add(r.A.Name, r.A.Version, r.A.Publisher, r.A.Category, r.A.Microsoft ? "Microsoft" : "Third-party", r.A.InstallDate,
                r.A.SizeMb > 0 ? r.A.SizeMb : DBNull.Value, r.A.InstallLocation, r.FirstSeen);
        swTable.EndLoadData();
        swGrid.DataSource = swTable;
        if (swGrid.Columns.Contains("InstallLocation")) swGrid.Columns["InstallLocation"]!.AutoSizeMode = DataGridViewAutoSizeColumnMode.Fill;

        // Software needing updates: vendor feed when downloaded (Check latest versions in the Software window), otherwise newest on fleet.
        var t = Table(("Application", typeof(string)), ("Publisher", typeof(string)), ("Category", typeof(string)), ("InstalledVersion", typeof(string)),
            ("LatestVersion", typeof(string)), ("Source", typeof(string)), ("Vendor", typeof(string)));
        foreach (var o in Outdated.Find(fleet.Where(r => !(SoftwareScanner.Classify(r.A.Name, r.A.Publisher) == "Security / AV")).Select(r => (r.Host, r.A)))
                     .Where(o => string.Equals(o.Host, host, StringComparison.OrdinalIgnoreCase)).OrderBy(o => o.A.Name, StringComparer.OrdinalIgnoreCase))
            t.Rows.Add(o.A.Name, o.A.Publisher, o.A.Category, o.A.Version, o.Latest, o.Source, o.A.Microsoft ? "Microsoft" : "Third-party");
        outGrid.DataSource = t;
    }

    void LoadPatches()
    {
        var t = Table(("InstallOrder", typeof(long)), ("Group", typeof(string)), ("KB", typeof(string)), ("Title", typeof(string)), ("Classification", typeof(string)),
            ("Severity", typeof(string)), ("Released", typeof(string)), ("Size", typeof(string)), ("Reboot", typeof(string)), ("Downloaded", typeof(string)), ("FoundUtc", typeof(string)));
        var rows = Store.LoadMissing(new[] { host });
        var found = rows.Count > 0 ? rows[0].FoundUtc : "";
        foreach (var p in UpdatePlan.Order(rows.Select(x => x.U)))
            t.Rows.Add((long)p.Order, p.Group, p.U.Kb.Length > 0 ? "KB" + p.U.Kb.TrimStart('K', 'B', 'k', 'b') : "", p.U.Title, p.U.Classification, p.U.Severity,
                p.U.Released?.ToString("yyyy-MM-dd") ?? "", UpdatePlan.FormatSize(p.U.SizeBytes), p.U.Reboot, p.U.Downloaded ? "Yes" : "No", found);
        patchGrid.DataSource = t;
        if (patchGrid.Columns.Contains("Title")) patchGrid.Columns["Title"]!.Width = 520;
    }

    void FilterSoftware()
    {
        string q = search.Text.Trim().Replace("'", "''").Replace("[", "[[]").Replace("%", "[%]").Replace("*", "[*]");
        var parts = new List<string>();
        if (q.Length > 0) parts.Add($"(Application LIKE '%{q}%' OR Publisher LIKE '%{q}%')");
        if (thirdOnly.Checked) parts.Add("Vendor = 'Third-party'");
        swTable.DefaultView.RowFilter = string.Join(" AND ", parts);
        UpdateNote();
    }

    void UpdateNote()
    {
        note.Text = tabs.SelectedIndex switch
        {
            0 => "Hardware and OS facts from the last scan of this device.",
            1 => $"{swGrid.Rows.Count} of {swTable.Rows.Count} installed applications shown.",
            2 => $"{patchGrid.Rows.Count} pending updates from the last update check. Listed in recommended install order.",
            3 => $"{outGrid.Rows.Count} applications older than the newest known version (vendor feed if downloaded, otherwise newest on fleet).",
            _ => ""
        };
    }

    void ExportTab()
    {
        var (grid, name) = tabs.SelectedIndex switch
        {
            0 => (hwGrid, "Hardware"), 1 => (swGrid, "InstalledSoftware"), 2 => (patchGrid, "PendingPatches"), _ => (outGrid, "SoftwareNeedingUpdates")
        };
        if (grid.DataSource is not DataTable t) return;
        using var dialog = new SaveFileDialog { Filter = "CSV files (*.csv)|*.csv", FileName = $"WinPatch-{host}-{name}.csv" };
        if (dialog.ShowDialog(this) != DialogResult.OK) return;
        try { CsvExport.Write(dialog.FileName, t.DefaultView); }
        catch (Exception ex) { Notify.Error("Export failed", ex, "Saving the CSV", this); return; }
        Notify.Done("Export finished", "CSV saved:\n" + dialog.FileName, this);
    }
}

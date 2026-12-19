using System;
using System.Collections.Generic;
using System.Data;
using System.Drawing;
using System.Linq;
using System.Windows.Forms;

namespace WinPatchMonitor;

// Read-only view of the missing updates found by the last scan.
//   Tab 1: per server, in the order the updates should be installed (the "plan").
//   Tab 2: by KB across servers, so one update missing on 40 servers is one row.
// Nothing here talks to a server. It only reads the local database.
internal sealed class UpdatesForm : Form
{
    readonly IReadOnlyCollection<string>? hosts;
    readonly DataGridView planGrid = Grid(), fleetGrid = Grid();
    readonly CheckBox hidePreview = new() { Text = "Hide preview / optional updates", AutoSize = true, Padding = new Padding(8, 4, 0, 0), Checked = true };
    readonly Label summary = new() { Dock = DockStyle.Bottom, Height = 26, Padding = new Padding(8, 5, 8, 0), Font = new Font(SystemFonts.DefaultFont, FontStyle.Bold) };
    DataTable planTable = new(), fleetTable = new();

    static DataGridView Grid() { var g = MakeGrid(); Ui.StyleGrid(g); return g; }
    static DataGridView MakeGrid() => new()
    {
        Dock = DockStyle.Fill, ReadOnly = true, AllowUserToAddRows = false, AllowUserToResizeRows = false, RowHeadersVisible = false,
        AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.DisplayedCells, SelectionMode = DataGridViewSelectionMode.FullRowSelect, MultiSelect = true
    };

    internal UpdatesForm(IReadOnlyCollection<string>? hosts)
    {
        this.hosts = hosts;
        Text = hosts == null ? "Missing updates | all devices" : $"Missing updates | {hosts.Count} selected device(s)";
        Width = 1250; Height = 700; MinimumSize = new Size(800, 400);

        var top = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, Padding = new Padding(8, 4, 8, 4) };
        var reload = new Button { Text = "Reload", Width = 80, Height = 28 };
        var exportPlan = new Button { Text = "Export plan CSV", Width = 120, Height = 28 };
        var exportFleet = new Button { Text = "Export by-KB CSV", Width = 125, Height = 28 };
        var note = new Label
        {
            AutoSize = true, Padding = new Padding(10, 8, 0, 0),
            Text = "Read-only plan. Order: servicing stack, cumulative, .NET, other, definitions; oldest first. Nothing is installed."
        };
        top.Controls.AddRange(new Control[] { reload, exportPlan, exportFleet, hidePreview, note });

        var tabs = new TabControl { Dock = DockStyle.Fill };
        var t1 = new TabPage("Per server (install order)"); t1.Controls.Add(planGrid);
        var t2 = new TabPage("By KB (all servers)"); t2.Controls.Add(fleetGrid);
        tabs.TabPages.Add(t1); tabs.TabPages.Add(t2);

        Controls.Add(tabs); Controls.Add(top); Controls.Add(summary);

        reload.Click += (_, _) => Rebuild();
        hidePreview.CheckedChanged += (_, _) => Rebuild();
        exportPlan.Click += (_, _) => Export(planGrid, "WinPatch-Missing-Updates-Plan.csv");
        exportFleet.Click += (_, _) => Export(fleetGrid, "WinPatch-Missing-Updates-ByKB.csv");
        planGrid.CellFormatting += FormatCell;
        fleetGrid.CellFormatting += FormatCell;
        Rebuild();
    }

    static void FormatCell(object? sender, DataGridViewCellFormattingEventArgs e)
    {
        if (sender is not DataGridView g || e.RowIndex < 0 || e.CellStyle == null || e.Value is not string s) return;
        string col = g.Columns[e.ColumnIndex].Name;
        Color? back = null;
        if (col == "Severity") back = s switch { "Critical" => Color.FromArgb(250, 200, 200), "Important" => Color.FromArgb(255, 225, 190), _ => null };
        else if (col == "Reboot") back = s == "Always" ? Color.FromArgb(255, 235, 190) : null;
        else if (col == "Preview" && s.Length > 0) back = Color.FromArgb(225, 225, 245);
        if (back != null) { e.CellStyle.BackColor = back.Value; e.CellStyle.ForeColor = Color.Black; }
    }

    void Rebuild()
    {
        List<(string Host, MissingUpdate U, string FoundUtc)> rows;
        try { rows = Store.LoadMissing(hosts); }
        catch (Exception ex) { Notify.Error("Could not read updates", ex, "Loading the updates"); return; }
        bool hide = hidePreview.Checked;
        if (hide) rows = rows.Where(r => !UpdatePlan.IsPreview(r.U)).ToList();

        planTable = new DataTable();
        planTable.Columns.Add("Order", typeof(long)); planTable.Columns.Add("Host", typeof(string)); planTable.Columns.Add("KB", typeof(string));
        planTable.Columns.Add("Title", typeof(string)); planTable.Columns.Add("Group", typeof(string)); planTable.Columns.Add("Severity", typeof(string));
        planTable.Columns.Add("Released", typeof(string)); planTable.Columns.Add("AgeDays", typeof(long)); planTable.Columns.Add("SizeMB", typeof(double));
        planTable.Columns.Add("Reboot", typeof(string)); planTable.Columns.Add("Preview", typeof(string)); planTable.Columns.Add("Classification", typeof(string));
        planTable.Columns.Add("Product", typeof(string)); planTable.Columns.Add("FoundUtc", typeof(string));

        var found = rows.ToDictionary(r => (r.Host.ToLowerInvariant(), r.U.UpdateId), r => r.FoundUtc);
        DateTime today = DateTime.Today;
        planTable.BeginLoadData();
        foreach (var g in rows.GroupBy(r => r.Host, StringComparer.OrdinalIgnoreCase).OrderBy(g => g.Key, StringComparer.OrdinalIgnoreCase))
            foreach (var p in UpdatePlan.Order(g.Select(x => x.U)))
            {
                var u = p.U;
                planTable.Rows.Add((long)p.Order, g.Key, u.Kb, u.Title, p.Group, u.Severity,
                    u.Released?.ToString("yyyy-MM-dd") ?? "", u.Released == null ? (object)DBNull.Value : (long)(today - u.Released.Value).TotalDays,
                    u.SizeBytes > 0 ? (object)Math.Round(u.SizeBytes / 1048576.0, 1) : DBNull.Value,
                    u.Reboot, p.Preview ? "Preview" : "", u.Classification, u.Product,
                    found.TryGetValue((g.Key.ToLowerInvariant(), u.UpdateId), out var f) ? f : "");
            }
        planTable.EndLoadData();
        planGrid.DataSource = planTable;
        if (planGrid.Columns.Contains("Title")) planGrid.Columns["Title"]!.AutoSizeMode = DataGridViewAutoSizeColumnMode.Fill;

        fleetTable = new DataTable();
        fleetTable.Columns.Add("KB", typeof(string)); fleetTable.Columns.Add("Title", typeof(string)); fleetTable.Columns.Add("Group", typeof(string));
        fleetTable.Columns.Add("Severity", typeof(string)); fleetTable.Columns.Add("Released", typeof(string)); fleetTable.Columns.Add("SizeMB", typeof(double));
        fleetTable.Columns.Add("Reboot", typeof(string)); fleetTable.Columns.Add("Servers", typeof(long)); fleetTable.Columns.Add("ServerList", typeof(string));
        fleetTable.BeginLoadData();
        foreach (var g in rows.GroupBy(r => (r.U.Kb, r.U.Title)))
        {
            var first = g.First().U;
            var names = g.Select(x => x.Host).Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToList();
            fleetTable.Rows.Add(g.Key.Kb, g.Key.Title, UpdatePlan.GroupNames[UpdatePlan.RankOf(first)], first.Severity,
                first.Released?.ToString("yyyy-MM-dd") ?? "", first.SizeBytes > 0 ? (object)Math.Round(first.SizeBytes / 1048576.0, 1) : DBNull.Value,
                first.Reboot, (long)names.Count, string.Join(", ", names.Take(25)) + (names.Count > 25 ? $", ... (+{names.Count - 25} more)" : ""));
        }
        fleetTable.EndLoadData();
        fleetTable.DefaultView.Sort = "Group ASC, Servers DESC, Released ASC";
        fleetGrid.DataSource = fleetTable;
        if (fleetGrid.Columns.Contains("Title")) fleetGrid.Columns["Title"]!.Width = 480;
        if (fleetGrid.Columns.Contains("ServerList")) fleetGrid.Columns["ServerList"]!.AutoSizeMode = DataGridViewAutoSizeColumnMode.Fill;

        int serverCount = rows.Select(r => r.Host).Distinct(StringComparer.OrdinalIgnoreCase).Count();
        long bytes = rows.Sum(r => r.U.SizeBytes);
        int reboots = rows.GroupBy(r => r.Host, StringComparer.OrdinalIgnoreCase).Count(g => g.Any(x => x.U.Reboot is "Always" or "May request"));
        var dated = rows.Where(r => r.U.Released != null).ToList();
        string oldest = dated.Count == 0 ? "n/a" : $"{(int)(today - dated.Min(r => r.U.Released!.Value)).TotalDays} days";
        summary.Text = rows.Count == 0
            ? "No missing updates stored. Run \"Check missing updates\" on the main window first." + (hide ? " (Preview updates are hidden.)" : "")
            : $"{rows.Count} missing updates on {serverCount} server(s) | {fleetTable.Rows.Count} distinct updates | {UpdatePlan.FormatSize(bytes)} to download in total | servers needing a reboot: {reboots} | oldest missing: {oldest}";
    }

    void Export(DataGridView grid, string fileName)
    {
        if (grid.DataSource is not DataTable t) return;
        using var dialog = new SaveFileDialog { Filter = "CSV files (*.csv)|*.csv", FileName = fileName };
        if (dialog.ShowDialog(this) != DialogResult.OK) return;
        try { CsvExport.Write(dialog.FileName, t.DefaultView); }
        catch (Exception ex) { Notify.Error("Export failed", ex, "Saving the CSV", this); return; }
        Notify.Done("Export finished", "CSV saved:\n" + dialog.FileName, this);
    }
}

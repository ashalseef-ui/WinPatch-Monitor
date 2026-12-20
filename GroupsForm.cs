using System;
using System.Collections.Generic;
using System.Data;
using System.Diagnostics;
using System.Drawing;
using System.Linq;
using System.Windows.Forms;

namespace WinPatchMonitor;

// Automatic device groups: pick a dimension (OS, department, subnet, criticality, compliance scope...) and see every segment
// with its patch compliance. Groups are computed from stored data and the rules file; there is no list to maintain.
internal sealed class GroupsForm : Form
{
    readonly ComboBox dimension = new() { Width = 260, DropDownStyle = ComboBoxStyle.DropDownList };
    readonly DataGridView groupGrid = Grid(), deviceGrid = Grid();
    readonly Label summary = new() { Dock = DockStyle.Bottom, Height = 26, Padding = new Padding(8, 5, 8, 0), Font = new Font(SystemFonts.DefaultFont, FontStyle.Bold) };
    DeviceGroups.Result? data;
    DataTable? grid;
    Dictionary<string, int> worstRank = new(StringComparer.OrdinalIgnoreCase);

    static DataGridView Grid()
    {
        var g = new DataGridView
        {
            Dock = DockStyle.Fill, ReadOnly = true, AllowUserToAddRows = false, AllowUserToResizeRows = false, RowHeadersVisible = false,
            AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.DisplayedCells, SelectionMode = DataGridViewSelectionMode.FullRowSelect, MultiSelect = false
        };
        Ui.StyleGrid(g);
        return g;
    }

    internal GroupsForm()
    {
        Text = "Device groups | automatic segments";
        Width = 1300; Height = 720; MinimumSize = new Size(900, 420);
        var reload = Ui.Secondary(new Button { Text = "Reload", Width = 80, Height = 28 });
        var exportGroups = Ui.Secondary(new Button { Text = "Export groups CSV", Width = 130, Height = 28 });
        var exportDevices = Ui.Secondary(new Button { Text = "Export devices CSV", Width = 135, Height = 28 });
        var editRules = Ui.Secondary(new Button { Text = "Edit rules file...", Width = 120, Height = 28 });
        var note = new Label { AutoSize = true, ForeColor = Ui.Muted, Padding = new Padding(10, 8, 0, 0), Text = "Segments update by themselves from scans, AD discovery and the rules file." };
        var top = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, Padding = new Padding(8, 4, 8, 4) };
        top.Controls.Add(new Label { Text = "Group by", AutoSize = true, Padding = new Padding(0, 8, 4, 0) });
        top.Controls.AddRange(new Control[] { dimension, reload, exportGroups, exportDevices, editRules, note });

        var split = new SplitContainer { Dock = DockStyle.Fill, Orientation = Orientation.Horizontal, SplitterDistance = 300 };
        split.Panel1.Controls.Add(groupGrid); split.Panel2.Controls.Add(deviceGrid);
        Controls.Add(split); Controls.Add(top); Controls.Add(summary);

        reload.Click += (_, _) => LoadAll();
        dimension.SelectedIndexChanged += (_, _) => ShowGroups();
        groupGrid.SelectionChanged += (_, _) => ShowDevices();
        exportGroups.Click += (_, _) => Export(groupGrid, "WinPatch-Groups.csv");
        exportDevices.Click += (_, _) => Export(deviceGrid, "WinPatch-Group-Devices.csv");
        editRules.Click += (_, _) =>
        {
            try { DeviceGroups.LoadRules(); Process.Start(new ProcessStartInfo(DeviceGroups.RulesPath) { UseShellExecute = true }); }
            catch (Exception ex) { Notify.Error("Could not open the rules file", ex, DeviceGroups.RulesPath, this); }
        };
        groupGrid.CellFormatting += (_, e) =>
        {
            if (e.RowIndex < 0 || e.CellStyle == null || e.Value is not int n || n == 0) return;
            string col = groupGrid.Columns[e.ColumnIndex].Name;
            Color? back = col switch { "FixNow" => Color.FromArgb(245, 170, 170), "Urgent" => Color.FromArgb(252, 205, 170), "Stale" or "ScanFailed" => Color.FromArgb(253, 222, 222), "UpdatesPending" or "RebootPending" => Color.FromArgb(255, 235, 175), _ => null };
            if (back != null) { e.CellStyle.BackColor = back.Value; e.CellStyle.ForeColor = Color.Black; }
        };
        LoadAll();
    }

    void LoadAll()
    {
        try
        {
            int stale = Store.GetInt("stale_days", 45, 1, 365);
            grid = Store.LoadGrid(stale);
            data = DeviceGroups.Assign(grid);
            worstRank = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            try { foreach (var i in RiskModel.Compute()) foreach (var h in i.Hosts) if (!worstRank.TryGetValue(h, out var w) || i.Rank < w) worstRank[h] = i.Rank; } catch { }
            string? keep = dimension.SelectedItem as string;
            dimension.Items.Clear(); dimension.Items.AddRange(data.Dimensions.Cast<object>().ToArray());
            int idx = keep == null ? 0 : Math.Max(0, data.Dimensions.FindIndex(d => d == keep));
            dimension.SelectedIndex = dimension.Items.Count > 0 ? idx : -1;
        }
        catch (Exception ex) { Notify.Error("Could not build the device groups", ex, "Loading the groups", this); }
    }

    string Dim => dimension.SelectedItem as string ?? "";

    void ShowGroups()
    {
        if (data == null || Dim.Length == 0) return;
        var t = new DataTable();
        foreach (var (n, ty) in new (string, Type)[] { ("Group", typeof(string)), ("Devices", typeof(int)), ("Compliant", typeof(int)), ("Stale", typeof(int)), ("UpdatesPending", typeof(int)),
            ("RebootPending", typeof(int)), ("ScanFailed", typeof(int)), ("NotScanned", typeof(int)), ("FixNow", typeof(int)), ("Urgent", typeof(int)), ("CompliantPct", typeof(double)) })
            t.Columns.Add(n, ty);
        var groups = data.Devices.GroupBy(d => data.ByHost[d.Host][Dim], StringComparer.OrdinalIgnoreCase).OrderByDescending(g => g.Count()).ThenBy(g => g.Key, StringComparer.OrdinalIgnoreCase);
        t.BeginLoadData();
        foreach (var g in groups)
        {
            int Cnt(string s) => g.Count(d => d.Compliance == s);
            int total = g.Count(), ok = Cnt("Compliant");
            int rank(DeviceFacts d) => worstRank.TryGetValue(d.Host, out var w) ? w : 99;
            t.Rows.Add(g.Key, total, ok, Cnt("Stale"), Cnt("Updates pending"), Cnt("Reboot pending"), Cnt("Scan failed"), Cnt("Not scanned") + Cnt("No patch data"),
                g.Count(d => rank(d) == 1), g.Count(d => rank(d) == 2), total == 0 ? 0 : Math.Round(100.0 * ok / total, 1));
        }
        t.EndLoadData();
        groupGrid.DataSource = t;
        summary.Text = $"{t.Rows.Count} groups by \"{Dim}\" across {data.Devices.Count} devices.";
        ShowDevices();
    }

    void ShowDevices()
    {
        if (data == null || groupGrid.CurrentRow == null || groupGrid.CurrentRow.Index < 0) { deviceGrid.DataSource = null; return; }
        string group = Convert.ToString(groupGrid.CurrentRow.Cells["Group"].Value) ?? "";
        var t = new DataTable();
        foreach (var n in new[] { "Host", "OS", "Type", "Subnet", "IP", "ADLocation", "Compliance", "FixFirst" }) t.Columns.Add(n, typeof(string));
        t.BeginLoadData();
        foreach (var d in data.Devices.Where(d => string.Equals(data.ByHost[d.Host][Dim], group, StringComparison.OrdinalIgnoreCase)).OrderBy(d => d.Host, StringComparer.OrdinalIgnoreCase))
            t.Rows.Add(d.Host, d.Os, d.DeviceType, d.Subnet, d.Ip, d.OuPath, d.Compliance, worstRank.TryGetValue(d.Host, out var w) ? RiskModel.Labels[w] : "");
        t.EndLoadData();
        deviceGrid.DataSource = t;
    }

    void Export(DataGridView g, string name)
    {
        if (g.DataSource is not DataTable t) return;
        using var dialog = new SaveFileDialog { Filter = "CSV files (*.csv)|*.csv", FileName = name };
        if (dialog.ShowDialog(this) != DialogResult.OK) return;
        try { CsvExport.Write(dialog.FileName, t.DefaultView); }
        catch (Exception ex) { Notify.Error("Export failed", ex, "Saving the CSV", this); return; }
        Notify.Done("Export finished", "CSV saved:\n" + dialog.FileName, this);
    }
}

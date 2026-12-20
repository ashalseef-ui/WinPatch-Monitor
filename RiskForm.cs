using System;
using System.Collections.Generic;
using System.Data;
using System.Drawing;
using System.Linq;
using System.Threading;
using System.Windows.Forms;

namespace WinPatchMonitor;

// "Fix first": missing Windows updates ranked by real-world risk (CISA KEV, ransomware use, Microsoft exploitability, EPSS, CVSS).
// Reads only the local database. "Refresh threat feeds" downloads the feeds on this computer; no server is contacted.
internal sealed class RiskForm : Form
{
    readonly DataGridView fleetGrid = Grid(), hostGrid = Grid();
    readonly Label summary = new() { Dock = DockStyle.Bottom, Height = 26, Padding = new Padding(8, 5, 8, 0), Font = new Font(SystemFonts.DefaultFont, FontStyle.Bold) };
    readonly Label feeds = new() { AutoSize = true, ForeColor = Ui.Muted, Padding = new Padding(10, 8, 0, 0) };
    readonly Button refresh = new() { Text = "Refresh threat feeds", Width = 150, Height = 28 };
    readonly Button reload = new() { Text = "Reload", Width = 80, Height = 28 };
    readonly Button exportFleet = new() { Text = "Export by-KB CSV", Width = 125, Height = 28 };
    readonly Button exportHosts = new() { Text = "Export by-device CSV", Width = 140, Height = 28 };
    readonly TabControl tabs = new() { Dock = DockStyle.Fill };
    CancellationTokenSource? cts;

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

    internal RiskForm()
    {
        Text = "Fix first | missing Windows updates ranked by risk";
        Width = 1350; Height = 720; MinimumSize = new Size(900, 420);
        Ui.Primary(refresh); Ui.Secondary(reload); Ui.Secondary(exportFleet); Ui.Secondary(exportHosts);

        var top = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, Padding = new Padding(8, 4, 8, 4) };
        top.Controls.AddRange(new Control[] { refresh, reload, exportFleet, exportHosts, feeds });
        var t1 = new TabPage("By update (what to patch first)"); t1.Controls.Add(fleetGrid);
        var t2 = new TabPage("By device"); t2.Controls.Add(hostGrid);
        tabs.TabPages.Add(t1); tabs.TabPages.Add(t2);
        Controls.Add(tabs); Controls.Add(top); Controls.Add(summary);

        reload.Click += (_, _) => Rebuild();
        refresh.Click += async (_, _) => await RefreshFeedsAsync();
        exportFleet.Click += (_, _) => Export(fleetGrid, "WinPatch-FixFirst-ByKB.csv");
        exportHosts.Click += (_, _) => Export(hostGrid, "WinPatch-FixFirst-ByDevice.csv");
        fleetGrid.CellFormatting += FormatCell;
        hostGrid.CellFormatting += FormatCell;
        FormClosing += (_, _) => cts?.Cancel();
        Rebuild();
    }

    static void FormatCell(object? sender, DataGridViewCellFormattingEventArgs e)
    {
        if (sender is not DataGridView g || e.RowIndex < 0 || e.CellStyle == null || e.Value is not string s) return;
        if (g.Columns[e.ColumnIndex].Name != "Priority") return;
        Color? back = s.Length == 0 ? null : s[0] switch
        {
            '1' => Color.FromArgb(245, 170, 170), '2' => Color.FromArgb(252, 205, 170), '3' => Color.FromArgb(255, 235, 175), '4' => Color.FromArgb(235, 240, 200), _ => null
        };
        if (back != null) { e.CellStyle.BackColor = back.Value; e.CellStyle.ForeColor = Color.Black; }
    }

    async System.Threading.Tasks.Task RefreshFeedsAsync()
    {
        refresh.Enabled = false; cts = new CancellationTokenSource();
        try
        {
            var progress = new Progress<string>(m => summary.Text = m);
            var errors = await RiskFeeds.RefreshAsync(progress, cts.Token);
            Rebuild();
            if (errors.Count > 0) MessageBox.Show(this, "Some feeds could not be downloaded:\n\n" + string.Join("\n", errors) + "\n\nThe previously stored data is still used. This computer needs internet access for this step.", "Threat feeds", MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }
        catch (OperationCanceledException) { }
        catch (Exception ex) { Notify.Error("Could not refresh the threat feeds", ex, "Refreshing threat feeds", this); }
        finally { if (!IsDisposed) refresh.Enabled = true; }
    }

    void Rebuild()
    {
        try
        {
            var items = RiskModel.Compute();
            var fleet = RiskModel.FleetTable(items);
            var hosts = RiskModel.DeviceTable(items);
            fleetGrid.DataSource = fleet; hostGrid.DataSource = hosts;
            if (fleetGrid.Columns.Contains("Update")) { fleetGrid.Columns["Update"]!.AutoSizeMode = DataGridViewAutoSizeColumnMode.None; fleetGrid.Columns["Update"]!.Width = 420; }
            feeds.Text = RiskModel.FeedInfo();
            int N(int r) => items.Count(i => i.Rank == r);
            summary.Text = items.Count == 0
                ? "No missing updates recorded. Run \"Check missing updates\" first, then refresh the threat feeds."
                : $"{items.Count} missing updates on {hosts.Rows.Count} devices:  Fix now {N(1)}  |  Urgent {N(2)}  |  High {N(3)}  |  Medium {N(4)}  |  Low {N(5)}"
                  + (items.Any(i => !i.HasCveData) ? $"   ({items.Count(i => !i.HasCveData)} without CVE data: refresh the feeds)" : "");
        }
        catch (Exception ex) { Notify.Error("Could not build the risk ranking", ex, "Loading the risk data", this); }
    }

    void Export(DataGridView grid, string name)
    {
        if (grid.DataSource is not DataTable t) return;
        using var dialog = new SaveFileDialog { Filter = "CSV files (*.csv)|*.csv", FileName = name };
        if (dialog.ShowDialog(this) != DialogResult.OK) return;
        try { CsvExport.Write(dialog.FileName, t.DefaultView); }
        catch (Exception ex) { Notify.Error("Export failed", ex, "Saving the CSV", this); return; }
        Notify.Done("Export finished", "CSV saved:\n" + dialog.FileName, this);
    }
}

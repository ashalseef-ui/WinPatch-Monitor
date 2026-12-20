using System;
using System.Collections.Generic;
using System.Data;
using System.Diagnostics;
using System.DirectoryServices;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace WinPatchMonitor;

internal static class Program
{
    internal static string? ArgValue(string[] args, string name)
    {
        int i = Array.FindIndex(args, a => a.Equals(name, StringComparison.OrdinalIgnoreCase));
        return i >= 0 && i + 1 < args.Length ? args[i + 1] : null;
    }

    internal static bool HasFlag(string[] args, string name) => args.Any(a => a.Equals(name, StringComparison.OrdinalIgnoreCase));

    // Crash log next to inventory.db (startup-error.log). Never throws.
    internal static void LogCrash(string kind, Exception? ex)
    {
        try
        {
            var folder = Path.GetDirectoryName(Path.GetFullPath(Store.DbPath))!;
            Directory.CreateDirectory(folder);
            File.AppendAllText(Path.Combine(folder, "startup-error.log"), DateTime.UtcNow.ToString("u") + " " + kind + Environment.NewLine + (ex?.ToString() ?? "(no exception object)") + Environment.NewLine);
        }
        catch { }
        try { if (ex != null) DiagLog.Error("-", kind, ex); } catch { }
    }

    [STAThread]
    static int Main(string[] args)
    {
        AppDomain.CurrentDomain.UnhandledException += (_, e) => LogCrash("Unhandled exception" + (e.IsTerminating ? " (terminating)" : ""), e.ExceptionObject as Exception);
        TaskScheduler.UnobservedTaskException += (_, e) => { LogCrash("Unobserved task exception", e.Exception); e.SetObserved(); };
        var db = ArgValue(args, "--db");
        if (!string.IsNullOrWhiteSpace(db)) Store.DbPath = db;

        // Headless mode for Task Scheduler:  WinPatchMonitor.exe --scan-all [--concurrency 25] [--wua | --updates] [--updates-only] [--software | --software-only] [--report C:\\reports] [--update-source microsoft|default] [--stale-days 45] [--refresh-risk] [--export C:\reports\patch.csv] [--db path]
        if (HasFlag(args, "--report-only")) return Headless.ReportOnly(args);   // build the report from the stored data, no scan
        if (HasFlag(args, "--scan-all")) return Headless.Run(args);

        try
        {
            ApplicationConfiguration.Initialize();
            // Errors in event handlers (including async void) are logged and the app keeps running instead of closing.
            Application.SetUnhandledExceptionMode(UnhandledExceptionMode.CatchException);
            Application.ThreadException += (_, e) =>
            {
                LogCrash("UI thread exception", e.Exception);
                try { MessageBox.Show("An unexpected error occurred and was written to startup-error.log next to inventory.db.\n\n" + e.Exception.Message + "\n\nThe program keeps running. If this repeats, restart it and send the log to the maintainer.", "Unexpected error", MessageBoxButtons.OK, MessageBoxIcon.Warning); } catch { }
            };
            Application.Run(new MainForm());
            return 0;
        }
        catch (Exception ex)
        {
            try
            {
                var folder = Path.GetDirectoryName(Store.DbPath)!;
                Directory.CreateDirectory(folder);
                File.AppendAllText(Path.Combine(folder, "startup-error.log"), DateTime.UtcNow.ToString("u") + Environment.NewLine + ex + Environment.NewLine);
            }
            catch { /* Logging must not hide original failure. */ }
            MessageBox.Show("WinPatch Monitor failed to start.\n\n" + ex.Message + "\n\nSee startup-error.log next to inventory.db (by default in the same folder as WinPatchMonitor.exe).", "Startup error", MessageBoxButtons.OK, MessageBoxIcon.Error);
            return 1;
        }
    }
}

internal static class Headless
{
    internal static int Run(string[] args)
    {
        string logFile = Path.Combine(Path.GetDirectoryName(Store.DbPath)!, "scan.log");
        void Log(string m)
        {
            try { Directory.CreateDirectory(Path.GetDirectoryName(logFile)!); File.AppendAllText(logFile, DateTime.UtcNow.ToString("u") + " " + m + Environment.NewLine); }
            catch { }
        }
        try
        {
            Store.Init();
            int par = int.TryParse(Program.ArgValue(args, "--concurrency"), out var p) && p is >= 1 and <= 100 ? p : Store.GetInt("concurrency", 20, 1, 100);
            int stale = int.TryParse(Program.ArgValue(args, "--stale-days"), out var s) && s is >= 1 and <= 365 ? s : Store.GetInt("stale_days", 45, 1, 365);
            bool updatesOnly = Program.HasFlag(args, "--updates-only");
            bool softwareOnly = Program.HasFlag(args, "--software-only");
            bool software = softwareOnly || Program.HasFlag(args, "--software") || Store.GetSetting("software", "0") == "1";
            bool wua = !softwareOnly && (updatesOnly || Program.HasFlag(args, "--wua") || Program.HasFlag(args, "--updates") || Store.GetSetting("wua", "0") == "1");
            string? srcArg = Program.ArgValue(args, "--update-source");
            int source = srcArg != null ? (srcArg.Equals("default", StringComparison.OrdinalIgnoreCase) ? RemoteWua.SourceServerDefault : RemoteWua.SourceMicrosoft)
                                        : (Store.GetInt("update_source", 0, 0, 1) == 1 ? RemoteWua.SourceServerDefault : RemoteWua.SourceMicrosoft);

            var devices = Store.GetDevices();
            Log($"Headless scan started: {devices.Count} devices, concurrency {par}, missing-update search {(wua ? (source == RemoteWua.SourceMicrosoft ? "on (Microsoft online)" : "on (server default)") : "off")}{(updatesOnly ? ", updates only" : "")}, software inventory {(software ? (softwareOnly ? "on (software only)" : "on") : "off")}.");
            var sw = Stopwatch.StartNew();
            ScanTally tally;
            try { tally = ScanEngine.RunAsync(devices, new ScanOptions { Concurrency = par, IncludeWua = wua, UpdatesOnly = updatesOnly, UpdateSource = source, IncludeSoftware = software, SoftwareOnly = softwareOnly }, null, CancellationToken.None).GetAwaiter().GetResult(); }
            catch (ScanBusyException) { Log("SKIPPED: another scan is already running against this inventory."); return 4; }

            var table = Store.LoadGrid(stale);
            Log($"Headless scan finished in {sw.Elapsed.TotalMinutes:0.0} min. " + Store.Summarize(table));
            if (Program.HasFlag(args, "--refresh-risk"))
            {
                try
                {
                    var rerrs = RiskFeeds.RefreshAsync(null, CancellationToken.None).GetAwaiter().GetResult();
                    Log("Threat feeds refreshed" + (rerrs.Count > 0 ? " with problems: " + string.Join("; ", rerrs) : "."));
                }
                catch (Exception rex) { Log("Threat feed refresh failed: " + rex.Message); }
            }
            string? export = Program.ArgValue(args, "--export");
            if (!string.IsNullOrWhiteSpace(export)) { CsvExport.Write(export, table.DefaultView); Log("Exported " + export); }
            string? reportDir = Program.ArgValue(args, "--report");
            if (!string.IsNullOrWhiteSpace(reportDir) && !reportDir.StartsWith("--")) { try { Log("Report written: " + Report.WriteDaily(reportDir, stale)); } catch (Exception rex) { Log("Report failed: " + rex.Message); } }
            Log($"Result: {tally.Scanned} scanned, {tally.Failed} with problems.");
            return tally.Failed > 0 ? 1 : 0;   // exit codes: 0 all OK | 1 finished, some devices failed | 2 fatal error | 4 skipped, another scan running
        }
        catch (Exception ex) { Log("FATAL " + ex); return 2; }
    }

    // WinPatchMonitor.exe --report-only [--report C:\reports] [--stale-days 45]: rebuild the report from the stored data without scanning.
    internal static int ReportOnly(string[] args)
    {
        try
        {
            Store.Init();
            int stale = int.TryParse(Program.ArgValue(args, "--stale-days"), out var s) && s is >= 1 and <= 365 ? s : Store.GetInt("stale_days", 45, 1, 365);
            string? dir = Program.ArgValue(args, "--report");
            if (string.IsNullOrWhiteSpace(dir) || dir.StartsWith("--")) dir = Path.Combine(Path.GetDirectoryName(Path.GetFullPath(Store.DbPath))!, "reports");
            Console.WriteLine(Report.WriteDaily(dir, stale));
            return 0;
        }
        catch (Exception ex) { try { File.AppendAllText(Path.Combine(Path.GetDirectoryName(Path.GetFullPath(Store.DbPath))!, "scan.log"), DateTime.UtcNow.ToString("u") + " REPORT FATAL " + ex + Environment.NewLine); } catch { } return 2; }
    }
}

public sealed class MainForm : Form
{

    readonly DataGridView grid = new() { Dock = DockStyle.Fill, ReadOnly = true, AllowUserToAddRows = false, AllowUserToResizeRows = false, AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.DisplayedCells, SelectionMode = DataGridViewSelectionMode.FullRowSelect, MultiSelect = true, RowHeadersVisible = false };
    readonly TextBox host = new() { Width = 220, PlaceholderText = "SERVER01 or 10.0.0.5" };
    readonly ComboBox auth = new() { Width = 165, DropDownStyle = ComboBoxStyle.DropDownList };
    readonly TextBox credRef = new() { Width = 150, PlaceholderText = "Credential reference" };
    readonly ComboBox discoverKind = new() { Width = 120, DropDownStyle = ComboBoxStyle.DropDownList };
    readonly TextBox adDomain = new() { Width = 150, PlaceholderText = " hospital.local" };
    readonly TextBox filterBox = new() { Width = 150, PlaceholderText = "Filter host..." };
    readonly ComboBox stateFilter = new() { Width = 130, DropDownStyle = ComboBoxStyle.DropDownList };
    readonly NumericUpDown staleDays = new() { Minimum = 1, Maximum = 365, Value = 45, Width = 55 };
    readonly NumericUpDown concurrency = new() { Minimum = 1, Maximum = 100, Value = 20, Width = 55 };
    readonly CheckBox wua = new() { Text = "Also list missing updates during a full scan (slower)", AutoSize = true, Padding = new Padding(8, 4, 0, 0) };
    readonly ComboBox updateSource = new() { Width = 230, DropDownStyle = ComboBoxStyle.DropDownList };
    readonly Button checkSelected = new() { Text = "Check missing updates (selected)", Width = 210, Height = 28 };
    readonly Button checkAll = new() { Text = "Check missing updates (all shown)", Width = 215, Height = 28 };
    readonly Button viewUpdates = new() { Text = "View missing updates / plan", Width = 185, Height = 28 };
    readonly Button softwareSelected = new() { Text = "Scan software (selected)", Width = 180, Height = 28 };
    readonly Button softwareAll = new() { Text = "Scan software (all shown)", Width = 185, Height = 28 };
    readonly CheckBox forceAuth = new() { Text = "Use this login for ALL devices", AutoSize = true, Padding = new Padding(8, 4, 0, 0) };
    readonly Button repoBtn = new() { Text = "Patch repository...", Width = 150, Height = 28 };
    readonly Button reportBtn = new() { Text = "Report...", Width = 100, Height = 28 };
    readonly Button viewSoftware = new() { Text = "View installed software", Width = 170, Height = 28 };
    readonly CheckBox swCheck = new() { Text = "Also read installed software during a full scan (slower)", AutoSize = true, Padding = new Padding(8, 4, 0, 0) };
    readonly ActivityBar progress = new();
    readonly Label status = new() { Dock = DockStyle.Fill, Text = "Monitoring only. No updates will be installed.", Padding = new Padding(8, 4, 8, 4) };
    readonly Label summary = new() { Dock = DockStyle.Bottom, Height = 24, Padding = new Padding(8, 4, 8, 0), Font = new Font(SystemFonts.DefaultFont, FontStyle.Bold) };
    readonly Button scanSelected = new() { Text = "Scan selected", Width = 115, Height = 28 };
    readonly Button scanAll = new() { Text = "Scan all shown", Width = 120, Height = 28 };
    readonly Button cancel = new() { Text = "Cancel scan", Width = 105, Height = 28, Enabled = false };
    readonly Button testConnection = new() { Text = "Test connection", Width = 120, Height = 28 };
    readonly Button addDevice = new() { Text = "Add device", Width = 95, Height = 28 };
    readonly Button importList = new() { Text = "Import list...", Width = 100, Height = 28 };
    readonly Button discover = new() { Text = "Discover AD", Width = 100, Height = 28 };
    readonly Button removeSelected = new() { Text = "Remove selected", Width = 125, Height = 28 };
    readonly Button clearAll = new() { Text = "Clear all devices", Width = 125, Height = 28 };
    readonly Button credentials = new() { Text = "Manage credentials", Width = 140, Height = 28 };
    CancellationTokenSource? cts;
    const string Version = "v0.10.2";
    readonly Label emptyLabel = new() { Text = "" };
    readonly Dictionary<string, Button> segButtons = new();
    readonly List<ToolStripItem> busyItems = new();
    ToolStripMenuItem cancelItem = null!;
    Button scanMain = null!, settingsToggle = null!;
    TableLayoutPanel settingsPanel = null!;
    readonly Dictionary<string, StatCard> cards = new();

    static FlowLayoutPanel Row() => new() { Dock = DockStyle.Top, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, Padding = new Padding(10, 2, 8, 2), WrapContents = true };
    static Label L(string t) => new() { Text = t, AutoSize = true, ForeColor = Ui.Muted, Margin = new Padding(6, 10, 2, 0) };
    static Button B(string t, int w) => new() { Text = t, Width = w, Height = 28 };

    public MainForm()
    {
        Text = "WinPatch Monitor " + Version; Width = 1380; Height = 840; MinimumSize = new Size(1000, 600); StartPosition = FormStartPosition.CenterScreen;
        Store.Init();

        auth.Items.AddRange(new object[] { "Current Windows account", "Saved monitoring account" }); auth.SelectedIndex = 0;
        discoverKind.Items.AddRange(new object[] { "Servers", "Workstations", "All Windows" }); discoverKind.SelectedIndex = 0;
        updateSource.Items.AddRange(new object[] { "Microsoft Windows Update (online)", "Server default (WSUS if configured)" });
        updateSource.SelectedIndex = Store.GetInt("update_source", 0, 0, 1);
        stateFilter.Items.AddRange(new object[] { "All states", "Compliant", "Stale", "Updates pending", "Updates check failed", "Reboot pending", "Scan failed", "Not scanned", "No patch data" }); stateFilter.SelectedIndex = 0;
        adDomain.Text = Store.GetSetting("ad_domain", "");
        staleDays.Value = Store.GetInt("stale_days", 45, 1, 365);
        concurrency.Value = Store.GetInt("concurrency", 20, 1, 100);
        wua.Checked = Store.GetSetting("wua", "0") == "1";
        swCheck.Checked = Store.GetSetting("software", "0") == "1";
        string forcedRef = Store.GetSetting("force_auth_ref", "");
        if (forcedRef.Length > 0) { auth.SelectedIndex = 1; credRef.Text = forcedRef; forceAuth.Checked = true; }

        BackColor = Ui.Page; Font = Ui.Base; AutoScaleMode = AutoScaleMode.Dpi;
        Ui.StyleGrid(grid);
        foreach (Control c in new Control[] { host, auth, credRef, discoverKind, filterBox, stateFilter, staleDays, concurrency, updateSource }) Ui.Input(c);
        wua.Margin = new Padding(8, 6, 3, 3); wua.Padding = new Padding(0);
        swCheck.Margin = new Padding(8, 6, 3, 3); swCheck.Padding = new Padding(0);
        forceAuth.Margin = new Padding(8, 6, 3, 3); forceAuth.Padding = new Padding(0);
        Ui.Primary(softwareSelected); Ui.Secondary(softwareAll); Ui.Secondary(viewSoftware); Ui.Secondary(reportBtn); Ui.Secondary(repoBtn);
        Ui.Primary(scanSelected); Ui.Secondary(scanAll); Ui.Danger_(cancel);
        Ui.Primary(checkSelected); Ui.Secondary(checkAll); Ui.Secondary(viewUpdates); Ui.Secondary(testConnection);
        Ui.Primary(addDevice); Ui.Secondary(importList); Ui.Secondary(discover); Ui.Secondary(credentials);
        Ui.Danger_(removeSelected); Ui.Danger_(clearAll);
        var refresh = Ui.Secondary(B("Refresh", 80)); var export = Ui.Secondary(B("Export CSV", 95)); var exportHistory = Ui.Secondary(B("Export history", 110));

        // ===== Layout: header, cards, toolbar with drop-down menus, collapsible settings, filter row =====
        var header = new Panel { Dock = DockStyle.Top, Height = 72, BackColor = Ui.Navy };
        var dataFolder = Path.GetDirectoryName(Path.GetFullPath(Store.DbPath)) ?? "";
        var versionLabel = new Label { Dock = DockStyle.Right, Width = 360, TextAlign = ContentAlignment.MiddleRight, ForeColor = Color.FromArgb(200, 210, 228), Padding = new Padding(0, 0, 16, 0), Text = "WinPatch Monitor version " + Version + "." };
        var title = new Label { Text = "WinPatch Monitor", AutoSize = true, ForeColor = Color.White, Font = new Font("Segoe UI Semibold", 15f), Location = new Point(16, 10) };
        var subtitle = new Label { Text = "Read-only patch and software monitoring. Nothing is installed, downloaded or restarted.", AutoSize = true, ForeColor = Color.FromArgb(160, 176, 204), Location = new Point(18, 42) };
        header.Controls.Add(versionLabel); header.Controls.Add(title); header.Controls.Add(subtitle);

        // Summary cards (click to filter): six equal columns
        var cardsRow = new TableLayoutPanel { Dock = DockStyle.Top, Height = 104, ColumnCount = 6, RowCount = 1, Padding = new Padding(16, 16, 6, 8) };
        for (int i = 0; i < 6; i++) cardsRow.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f / 6));
        cardsRow.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        int cardCol = 0;
        void AddCard(string key, string caption, Color accent)
        {
            var card = new StatCard(caption, accent, () => { stateFilter.SelectedItem = (stateFilter.SelectedItem as string) == key ? "All states" : key; });
            cards[key] = card; cardsRow.Controls.Add(card, cardCol++, 0);
        }
        AddCard("All states", "Devices", Color.FromArgb(120, 130, 150));
        AddCard("Compliant", "Compliant", Color.FromArgb(22, 163, 74));
        AddCard("Stale", "Stale", Color.FromArgb(217, 119, 6));
        AddCard("Updates pending", "Updates pending", Color.FromArgb(124, 58, 237));
        AddCard("Reboot pending", "Reboot pending", Color.FromArgb(0, 103, 192));
        AddCard("Scan failed", "Scan failed", Color.FromArgb(185, 28, 28));

        // Toolbar: Scan (split) | Missing Updates | Software | Add Devices | Reports & Export ........ Scan & Auth Settings
        var toolbar = new Panel { Dock = DockStyle.Top, Height = 56, Padding = new Padding(16, 6, 16, 6) };
        var toolFlow = new FlowLayoutPanel { Dock = DockStyle.Fill, WrapContents = false, AutoSize = false };
        ContextMenuStrip NewMenu() => new() { Font = Ui.Base, ShowImageMargin = false, RenderMode = ToolStripRenderMode.System };
        ToolStripMenuItem Item(ContextMenuStrip m, string text, Action act, bool busyLocked = false)
        {
            var it = new ToolStripMenuItem(text); it.Click += (_, _) => act(); m.Items.Add(it);
            if (busyLocked) busyItems.Add(it);
            return it;
        }
        Button DropButton(string text, ContextMenuStrip menu)
        {
            var b = Ui.Secondary(new Button { Text = text + "  \u25BE" }); b.MinimumSize = new Size(0, 38); b.Margin = new Padding(3, 0, 10, 0);
            b.Click += (_, _) => menu.Show(b, new Point(0, b.Height));
            return b;
        }

        // Scan: main button scans the selection (or every shown device when nothing is selected); the arrow opens the menu
        var scanMenu = NewMenu();
        Item(scanMenu, "Scan selected", () => Fire(scanSelected), true);
        Item(scanMenu, "Scan all shown", () => Fire(scanAll), true);
        scanMenu.Items.Add(new ToolStripSeparator());
        cancelItem = Item(scanMenu, "Cancel scan", () => Fire(cancel)); cancelItem.Enabled = false;
        scanMain = Ui.Secondary(new Button { Text = "Scan" }); scanMain.MinimumSize = new Size(0, 38); scanMain.Margin = new Padding(3, 0, 0, 0);
        scanMain.Click += (_, _) => Fire(SelectedHosts().Count > 0 ? scanSelected : scanAll);
        var scanDrop = Ui.Secondary(new Button { Text = "\u25BE" }); scanDrop.MinimumSize = new Size(30, 38); scanDrop.Padding = new Padding(0); scanDrop.Margin = new Padding(0, 0, 10, 0);
        scanDrop.Click += (_, _) => scanMenu.Show(scanMain, new Point(0, scanMain.Height));

        var updMenu = NewMenu();
        Item(updMenu, "Check missing updates (selected)", () => Fire(checkSelected), true);
        Item(updMenu, "Check missing updates (all shown)", () => Fire(checkAll), true);
        updMenu.Items.Add(new ToolStripSeparator());
        Item(updMenu, "View missing updates / plan", () => Fire(viewUpdates));
        Item(updMenu, "Fix first: rank by exploit risk (CISA KEV, EPSS)...", () => new RiskForm().Show(this));
        var swMenu = NewMenu();
        Item(swMenu, "Scan software (selected)", () => Fire(softwareSelected), true);
        Item(swMenu, "Scan software (all shown)", () => Fire(softwareAll), true);
        swMenu.Items.Add(new ToolStripSeparator());
        Item(swMenu, "View installed software", () => Fire(viewSoftware));
        var addMenu = NewMenu();
        Item(addMenu, "Add a device (type host / IP in settings)", () => { ShowSettings(true); host.Focus(); }, true);
        Item(addMenu, "Import list from file...", () => Fire(importList), true);
        Item(addMenu, "Discover from Active Directory", () => { if (adDomain.Text.Trim().Length == 0) { ShowSettings(true); adDomain.Focus(); } else Fire(discover); }, true);
        addMenu.Items.Add(new ToolStripSeparator());
        Item(addMenu, "Manage credentials...", () => Fire(credentials));
        var repMenu = NewMenu();
        Item(repMenu, "Device groups (automatic segments)...", () => new GroupsForm().Show(this));
        Item(repMenu, "Report (HTML + CSV)...", () => Fire(reportBtn));
        Item(repMenu, "Export inventory CSV", () => ExportCsv(false));
        Item(repMenu, "Export history CSV", () => ExportCsv(true));
        repMenu.Items.Add(new ToolStripSeparator());
        Item(repMenu, "Patch repository...", () => Fire(repoBtn));

        toolFlow.Controls.AddRange(new Control[] { scanMain, scanDrop, DropButton("Missing Updates", updMenu), DropButton("Software", swMenu), DropButton("Add Devices", addMenu), DropButton("Reports & Export", repMenu) });
        settingsToggle = Ui.Secondary(new Button { Text = "" }); settingsToggle.AutoSize = false; settingsToggle.Width = 240; settingsToggle.Height = 38; settingsToggle.Dock = DockStyle.Right;
        toolbar.Controls.Add(toolFlow); toolbar.Controls.Add(settingsToggle);

        // Collapsible settings: three columns
        TableLayoutPanel Col(params Control[] rows)
        {
            var t = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, AutoSize = true, Padding = new Padding(0, 0, 18, 0) };
            t.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
            foreach (var c in rows) { t.RowStyles.Add(new RowStyle(SizeType.AutoSize)); c.Margin = new Padding(0, 0, 0, 6); t.Controls.Add(c); }
            return t;
        }
        Label Heading(string t) => new() { Text = t, AutoSize = true, Font = new Font("Segoe UI Semibold", 11f), ForeColor = Ui.Ink, Margin = new Padding(0, 0, 0, 10) };
        Label Field(string t) => new() { Text = t, AutoSize = true, Font = Ui.Bold, ForeColor = Ui.Ink, Margin = new Padding(0, 4, 0, 3) };
        TableLayoutPanel Pair(Control a, Control b)
        {
            var t = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 2, AutoSize = true };
            t.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 50)); t.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 50));
            a.Dock = DockStyle.Fill; b.Dock = DockStyle.Fill; a.Margin = new Padding(0, 0, 8, 0); b.Margin = new Padding(0);
            t.Controls.Add(a, 0, 0); t.Controls.Add(b, 1, 0); return t;
        }
        TableLayoutPanel WithButton(Control input, Button btn)
        {
            var t = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 2, AutoSize = true };
            t.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100)); t.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            input.Dock = DockStyle.Fill; input.Margin = new Padding(0, 3, 6, 3); btn.Margin = new Padding(0, 1, 0, 1);
            t.Controls.Add(input, 0, 0); t.Controls.Add(btn, 1, 0); return t;
        }
        foreach (Control c in new Control[] { host, auth, credRef, discoverKind, adDomain, staleDays, concurrency, updateSource }) { c.Dock = DockStyle.Fill; }
        addDevice.Text = "+  Add"; credentials.Text = "Manage..."; discover.Text = "Discover AD"; testConnection.Text = "Test Connection";
        foreach (var b in new[] { addDevice, credentials, discover, testConnection }) { Ui.Secondary(b); b.Anchor = AnchorStyles.Left; }
        var colDevice = Col(Heading("Device & Authentication"), Field("Host / IP"), WithButton(host, addDevice), Field("Auth Method"), auth, Field("Credential Reference"), WithButton(credRef, credentials), forceAuth, testConnection);
        var colAd = Col(Heading("Active Directory Discovery"), Field("AD Domain"), adDomain, Field("Scope"), discoverKind, discover);
        var colScan = Col(Heading("Scan Parameters"), Pair(Field("Stale after (days)"), Field("Parallel scans")), Pair(staleDays, concurrency), Field("Update source"), updateSource, wua, swCheck);
        settingsPanel = new TableLayoutPanel { Dock = DockStyle.Top, AutoSize = true, ColumnCount = 3, Padding = new Padding(16, 14, 16, 10), Visible = false, BackColor = Ui.Page };
        for (int i = 0; i < 3; i++) settingsPanel.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f / 3));
        settingsPanel.Controls.Add(colDevice, 0, 0); settingsPanel.Controls.Add(colAd, 1, 0); settingsPanel.Controls.Add(colScan, 2, 0);
        wua.Padding = new Padding(0); swCheck.Padding = new Padding(0); wua.Margin = new Padding(0, 6, 0, 2); swCheck.Margin = new Padding(0, 2, 0, 2); forceAuth.Margin = new Padding(0, 4, 0, 6);
        settingsToggle.Click += (_, _) => ShowSettings(!settingsPanel.Visible);
        ShowSettings(false);

        // Filter row: search + segmented state filter on the left; refresh / remove / clear on the right
        var filterRow = new Panel { Dock = DockStyle.Top, Height = 56, Padding = new Padding(16, 6, 16, 6) };
        filterBox.Width = 260; filterBox.Margin = new Padding(0, 6, 12, 0);
        var segFlow = new FlowLayoutPanel { AutoSize = true, WrapContents = false, BackColor = Color.White, Margin = new Padding(0, 3, 0, 0), Padding = new Padding(3) };
        foreach (var (label, state) in new[] { ("All", "All states"), ("Compliant", "Compliant"), ("Stale", "Stale"), ("Updates", "Updates pending"), ("Reboot", "Reboot pending"), ("Failed", "Scan failed") })
        {
            var sb = new Button { Text = label, AutoSize = true, MinimumSize = new Size(0, 30), FlatStyle = FlatStyle.Flat, Margin = new Padding(1), Padding = new Padding(8, 0, 8, 0), Cursor = Cursors.Hand, Font = Ui.Base, UseVisualStyleBackColor = false };
            sb.FlatAppearance.BorderSize = 0;
            sb.Click += (_, _) => stateFilter.SelectedItem = state;
            segButtons[state] = sb; segFlow.Controls.Add(sb);
        }
        var leftFlow = new FlowLayoutPanel { Dock = DockStyle.Left, AutoSize = true, WrapContents = false };
        leftFlow.Controls.Add(filterBox); leftFlow.Controls.Add(segFlow);
        refresh.Text = "\u21BB"; refresh.Font = new Font("Segoe UI", 12f); refresh.MinimumSize = new Size(40, 36);
        Ui.Secondary(removeSelected); Ui.Secondary(clearAll); removeSelected.Text = "Remove Selected"; removeSelected.Enabled = false;
        foreach (var b in new[] { refresh, removeSelected, clearAll }) { b.MinimumSize = new Size(b.MinimumSize.Width, 36); b.Margin = new Padding(3, 2, 3, 0); }
        var rightFlow = new FlowLayoutPanel { Dock = DockStyle.Right, AutoSize = true, WrapContents = false };
        rightFlow.Controls.AddRange(new Control[] { refresh, removeSelected, clearAll });
        filterRow.Controls.Add(leftFlow); filterRow.Controls.Add(rightFlow);

        // Empty-state hint shown inside the grid, just under the column headers
        emptyLabel.Location = new Point(0, grid.ColumnHeadersHeight + 2); emptyLabel.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
        emptyLabel.Width = 900; emptyLabel.Height = 32; emptyLabel.ForeColor = Ui.Muted; emptyLabel.BackColor = Color.White; emptyLabel.Padding = new Padding(8, 8, 0, 0);
        grid.Controls.Add(emptyLabel);

        // Status bar
                status.TextAlign = ContentAlignment.MiddleLeft; status.ForeColor = Ui.Ink; status.Padding = new Padding(14, 0, 8, 0);
        summary.Dock = DockStyle.Right; summary.Width = 520; summary.AutoEllipsis = true; summary.TextAlign = ContentAlignment.MiddleRight;
        summary.Font = Ui.Base; summary.ForeColor = Ui.Muted; summary.Padding = new Padding(0, 0, 14, 0);
        var dataLink = new Label { Dock = DockStyle.Right, Width = 420, AutoEllipsis = true, TextAlign = ContentAlignment.MiddleRight, ForeColor = Ui.Muted, Cursor = Cursors.Hand, Text = "Data folder: " + dataFolder };
        dataLink.Click += (_, _) => { try { Process.Start(new ProcessStartInfo("explorer.exe", "\"" + dataFolder + "\"") { UseShellExecute = true }); } catch { } };
        var bottom = new Panel { Dock = DockStyle.Bottom, Height = 40, BackColor = Color.White };
        progress.SizeChanged += (_, _) => bottom.Height = 36 + progress.Height;   // bar grows while a task runs
        bottom.Controls.Add(status); bottom.Controls.Add(dataLink); bottom.Controls.Add(summary); bottom.Controls.Add(progress);

        Controls.Add(grid); Controls.Add(bottom); Controls.Add(filterRow); Controls.Add(settingsPanel); Controls.Add(toolbar); Controls.Add(cardsRow); Controls.Add(header);
        grid.SelectionChanged += (_, _) => UpdateRemoveEnabled();
        grid.CellDoubleClick += (_, e) =>
        {
            if (e.RowIndex < 0 || !grid.Columns.Contains("Host")) return;
            string h = Convert.ToString(grid.Rows[e.RowIndex].Cells["Host"].Value) ?? "";
            if (h.Length > 0) new DeviceForm(h, (int)staleDays.Value).Show(this);
        };

        credentials.Click += (_, _) => { using var dialog = new CredentialDialog(credRef.Text.Trim()); dialog.ShowDialog(this); if (dialog.SavedReference != null) { credRef.Text = dialog.SavedReference; auth.SelectedIndex = 1; } };
        addDevice.Click += (_, _) => AddDevice();
        importList.Click += (_, _) => ImportList();
        discover.Click += async (_, _) => await DiscoverAsync();
        scanSelected.Click += async (_, _) => { var hs = SelectedHosts(); if (hs.Count == 0) { MessageBox.Show("Select one or more rows first (Ctrl/Shift-click for several)."); return; } await RunScanAsync(Store.GetDevices(hs)); };
        scanAll.Click += async (_, _) => await RunScanAsync(Store.GetDevices(VisibleHosts()));
        checkSelected.Click += async (_, _) => { var hs = SelectedHosts(); if (hs.Count == 0) { MessageBox.Show("Select one or more rows first (Ctrl+A selects all shown)."); return; } await RunScanAsync(Store.GetDevices(hs), updatesOnly: true); };
        checkAll.Click += async (_, _) => await RunScanAsync(Store.GetDevices(VisibleHosts()), updatesOnly: true);
        viewUpdates.Click += (_, _) => { var hs = SelectedHosts(); new UpdatesForm(hs.Count == 0 ? null : hs).Show(this); };
        softwareSelected.Click += async (_, _) => { var hs = SelectedHosts(); if (hs.Count == 0) { MessageBox.Show("Select one or more rows first (Ctrl+A selects all shown)."); return; } await RunScanAsync(Store.GetDevices(hs), softwareOnly: true); };
        softwareAll.Click += async (_, _) => await RunScanAsync(Store.GetDevices(VisibleHosts()), softwareOnly: true);
        viewSoftware.Click += (_, _) => { var hs = SelectedHosts(); new SoftwareForm(hs.Count == 0 ? null : hs).Show(this); };
        forceAuth.CheckedChanged += (_, _) =>
        {
            if (!forceAuth.Checked) { Store.SetSetting("force_auth_ref", ""); status.Text = "Each device uses the login it was added with."; return; }
            string r = credRef.Text.Trim();
            try
            {
                if (auth.SelectedIndex != 1 || r.Length == 0 || CredentialStore.GetUsername(r) == null)
                {
                    MessageBox.Show("First choose \"Saved monitoring account\", type its name and save the login with Manage credentials.", "Use this login for all devices");
                    forceAuth.Checked = false; return;
                }
            }
            catch (Exception ex) { Notify.Error("Credential lookup failed", ex, "Reading the saved credential"); forceAuth.Checked = false; return; }
            Store.SetSetting("force_auth_ref", r);
            status.Text = "All scans now use the saved login \"" + r + "\" (" + CredentialStore.GetUsername(r) + ") for every device except this PC.";
        };
        repoBtn.Click += (_, _) => new RepoForm().Show(this);
        reportBtn.Click += (_, _) =>
        {
            using var dlg = new FolderBrowserDialog { Description = "Choose where to save the report (HTML + CSV files)", UseDescriptionForTitle = true, SelectedPath = Path.Combine(dataFolder, "reports") };
            if (dlg.ShowDialog(this) != DialogResult.OK) return;
            try
            {
                string path = Report.WriteDaily(dlg.SelectedPath, (int)staleDays.Value);
                Notify.Done("Report written", "The report was saved:\n" + path);
                try { Process.Start(new ProcessStartInfo(path) { UseShellExecute = true }); } catch { }
            }
            catch (Exception ex) { Notify.Error("Could not write the report", ex, "Writing the report"); }
        };
        swCheck.CheckedChanged += (_, _) => Store.SetSetting("software", swCheck.Checked ? "1" : "0");
        updateSource.SelectedIndexChanged += (_, _) => Store.SetSetting("update_source", updateSource.SelectedIndex.ToString());
        cancel.Click += (_, _) => { cts?.Cancel(); status.Text = "Cancelling: hosts already in flight will finish..."; };
        testConnection.Click += async (_, _) => await TestConnectionAsync();
        removeSelected.Click += (_, _) => RemoveSelected();
        clearAll.Click += (_, _) => ClearAllDevices();
        refresh.Click += (_, _) => RefreshGrid();
        export.Click += (_, _) => ExportCsv(false);
        exportHistory.Click += (_, _) => ExportCsv(true);
        filterBox.TextChanged += (_, _) => ApplyFilter();
        adDomain.Leave += (_, _) => Store.SetSetting("ad_domain", adDomain.Text.Trim());
        stateFilter.SelectedIndexChanged += (_, _) => ApplyFilter();
        staleDays.ValueChanged += (_, _) => { Store.SetSetting("stale_days", ((int)staleDays.Value).ToString()); RefreshGrid(); };
        concurrency.ValueChanged += (_, _) => Store.SetSetting("concurrency", ((int)concurrency.Value).ToString());
        wua.CheckedChanged += (_, _) => Store.SetSetting("wua", wua.Checked ? "1" : "0");
        grid.CellFormatting += (_, e) =>
        {
            if (e.RowIndex < 0 || e.CellStyle == null) return;
            string col = grid.Columns[e.ColumnIndex].Name;
            if (col == "Compliance" && e.Value is string s)
            {
                (Color back, Color fore)? c = s switch
                {
                    "Compliant" => (Color.FromArgb(220, 242, 227), Color.FromArgb(21, 98, 52)),
                    "Stale" => (Color.FromArgb(253, 222, 222), Color.FromArgb(160, 25, 25)),
                    "Updates pending" or "Reboot pending" => (Color.FromArgb(255, 238, 205), Color.FromArgb(140, 80, 0)),
                    "Scan failed" or "Updates check failed" => (Color.FromArgb(226, 229, 235), Color.FromArgb(60, 68, 82)),
                    _ => null
                };
                if (c != null) { e.CellStyle.BackColor = c.Value.back; e.CellStyle.ForeColor = c.Value.fore; e.CellStyle.Font = Ui.Bold; e.CellStyle.SelectionBackColor = c.Value.back; e.CellStyle.SelectionForeColor = c.Value.fore; }
            }
            else if ((col == "Status" || col == "UpdatesStatus" || col == "SoftwareStatus") && e.Value is string st && st.Length > 0 && st != "OK")
                e.CellStyle.ForeColor = Ui.Danger;
        };
        FormClosing += (_, _) => cts?.Cancel();
        RefreshGrid();
    }

    static bool ValidHost(string s) => s.Length is > 0 and <= 253 && s.All(c => char.IsLetterOrDigit(c) || c == '.' || c == '-' || c == ':' || c == '_') && !s.Contains("..");

    static bool ValidDomain(string s) => s.Length is > 0 and <= 253 && s.Split('.').All(p => p.Length > 0 && p.All(c => char.IsLetterOrDigit(c) || c == '-')) && char.IsLetterOrDigit(s[0]) && char.IsLetterOrDigit(s[^1]);

    // DataView RowFilter: escape LIKE wildcards and bracket metacharacters.
    static string EscapeFilter(string s) => s.Replace("[", "[[]").Replace("]", "[]]").Replace("*", "[*]").Replace("%", "[%]").Replace("'", "''");

    (string Mode, string Ref)? ResolveAuth()
    {
        if (auth.SelectedIndex == 0) return ("current", "");
        string r = credRef.Text.Trim();
        try { if (CredentialStore.GetUsername(r) == null) { MessageBox.Show("Save this credential first using Manage credentials."); return null; } }
        catch (Exception ex) { Notify.Error("Credential lookup failed", ex, "Reading the saved credential"); return null; }
        return ("saved", r);
    }

    List<string> SelectedHosts() => grid.SelectedRows.Cast<DataGridViewRow>().Select(r => r.Cells["Host"].Value as string).Where(h => !string.IsNullOrEmpty(h)).Select(h => h!).ToList();

    List<string> VisibleHosts()
    {
        var list = new List<string>();
        if (grid.DataSource is DataTable t) foreach (DataRowView rv in t.DefaultView) list.Add((string)rv["Host"]);
        return list;
    }

    void AddDevice()
    {
        string name = host.Text.Trim();
        if (!ValidHost(name)) { MessageBox.Show("Enter a valid hostname or IP address."); return; }
        var a = ResolveAuth(); if (a == null) return;
        Store.UpsertMany(new[] { name }, a.Value.Mode, a.Value.Ref, "manual", overwrite: true);
        RefreshGrid(); status.Text = $"Added {name}."; Notify.Done("Device added", $"{name} was added to the inventory.");
    }

    void ImportList()
    {
        using var dialog = new OpenFileDialog { Filter = "Text/CSV (*.txt;*.csv)|*.txt;*.csv|All files (*.*)|*.*", Title = "One hostname or IP per line (first column used)" };
        if (dialog.ShowDialog() != DialogResult.OK) return;
        var a = ResolveAuth(); if (a == null) return;
        var headers = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "host", "hostname", "computer", "computername", "name", "pc", "device", "server" };
        var valid = new List<string>(); int invalid = 0; bool first = true;
        IEnumerable<string> lines;
        try { lines = File.ReadLines(dialog.FileName).ToList(); }
        catch (Exception ex) { Notify.Error("Import failed", ex, "Reading " + Path.GetFileName(dialog.FileName)); return; }
        foreach (var line in lines)
        {
            string cell = line.Split(',', ';', '\t')[0].Trim().Trim('"').Trim();
            if (cell.Length == 0) continue;
            if (first) { first = false; if (headers.Contains(cell)) continue; }
            if (ValidHost(cell)) valid.Add(cell); else invalid++;
        }
        int added = Store.UpsertMany(valid.Distinct(StringComparer.OrdinalIgnoreCase), a.Value.Mode, a.Value.Ref, "import", overwrite: false);
        RefreshGrid();
        status.Text = $"Import: {added} new, {valid.Distinct(StringComparer.OrdinalIgnoreCase).Count() - added} already present, {invalid} invalid lines skipped.";
        Notify.Done("Import finished", status.Text);
    }

    void RemoveSelected()
    {
        var hs = SelectedHosts();
        if (hs.Count == 0) { MessageBox.Show("Select one or more rows first."); return; }
        if (MessageBox.Show($"Remove {hs.Count} selected device(s) from the local inventory?\n\nScan history is kept. Credentials are not touched.", "Confirm remove", MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.Yes) return;
        int n = Store.Delete(hs); RefreshGrid(); status.Text = $"Removed {n} devices.";
    }

    void ClearAllDevices()
    {
        long total = Store.Count();
        if (total == 0) { status.Text = "No devices to clear."; return; }
        var answer = MessageBox.Show($"Remove all {total} devices and their saved scan results from this local SQLite inventory?\n\nWindows Credential Manager entries will NOT be deleted.\n\nThis cannot be undone.", "Confirm clear all devices", MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2);
        if (answer != DialogResult.Yes) return;
        int removed = Store.ClearAll(); RefreshGrid();
        status.Text = $"Removed {removed} devices from local inventory. Credentials remain in Windows Credential Manager.";
    }

    void RefreshGrid()
    {
        var selected = new HashSet<string>(SelectedHosts(), StringComparer.OrdinalIgnoreCase);
        int first = grid.RowCount > 0 ? grid.FirstDisplayedScrollingRowIndex : -1;
        var table = Store.LoadGrid((int)staleDays.Value);
        if (grid.DataSource is DataTable old) table.DefaultView.Sort = old.DefaultView.Sort;
        grid.DataSource = table;
        if (grid.Columns.Contains("Result")) grid.Columns["Result"]!.AutoSizeMode = DataGridViewAutoSizeColumnMode.Fill;
        if (grid.Columns.Contains("MissingKBs")) grid.Columns["MissingKBs"]!.Width = 220;
        if (grid.Columns.Contains("UpdatesNote")) grid.Columns["UpdatesNote"]!.Width = 260;
        ApplyFilter();
        grid.ClearSelection();
        if (selected.Count > 0)
            foreach (DataGridViewRow r in grid.Rows) if (r.Cells["Host"].Value is string h && selected.Contains(h)) r.Selected = true;
        if (first >= 0 && first < grid.RowCount) { try { grid.FirstDisplayedScrollingRowIndex = first; } catch { } }
        summary.Text = Store.Summarize(table);
        var counts = table.AsEnumerable().GroupBy(r => r.Field<string>("Compliance") ?? "?").ToDictionary(g => g.Key, g => g.Count());
        foreach (var kv in cards) kv.Value.SetValue(kv.Key == "All states" ? table.Rows.Count : (counts.TryGetValue(kv.Key, out int n) ? n : 0));
    }

    void ApplyFilter()
    {
        if (grid.DataSource is not DataTable t) return;
        var parts = new List<string>();
        string text = new string(filterBox.Text.Where(c => char.IsLetterOrDigit(c) || c == '.' || c == '-' || c == ':' || c == '_').ToArray());
        if (text.Length > 0) parts.Add($"Host LIKE '*{EscapeFilter(text)}*'");
        if (stateFilter.SelectedIndex > 0) parts.Add($"Compliance = '{EscapeFilter((string)stateFilter.SelectedItem!)}'");
        t.DefaultView.RowFilter = string.Join(" AND ", parts);
        string active = stateFilter.SelectedIndex > 0 ? (string)stateFilter.SelectedItem! : "All states";
        foreach (var kv in cards) kv.Value.SetActive(kv.Key == active && active != "All states");
        SyncSegments(); UpdateEmpty();
    }

    // Menu items run the same handlers as the command buttons (the buttons are not shown; they keep the handlers in one place).
    static void Fire(Button b) => typeof(Control).GetMethod("OnClick", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic)!.Invoke(b, new object[] { EventArgs.Empty });

    void ShowSettings(bool show)
    {
        settingsPanel.Visible = show;
        settingsToggle.Text = "\u2699  Scan & Auth Settings  " + (show ? "\u25B4" : "\u25BE");
    }

    void UpdateRemoveEnabled() => removeSelected.Enabled = cts == null && grid.SelectedRows.Count > 0;

    void UpdateEmpty()
    {
        bool none = grid.RowCount == 0;
        bool noDevices = grid.DataSource is not DataTable t || t.Rows.Count == 0;
        emptyLabel.Text = noDevices ? "No devices added yet. Click 'Add Devices' to begin monitoring." : "No devices match the current filter.";
        emptyLabel.Visible = none;
    }

    void SyncSegments()
    {
        string active = stateFilter.SelectedIndex > 0 ? (string)stateFilter.SelectedItem! : "All states";
        foreach (var kv in segButtons)
        {
            bool on = kv.Key == active;
            kv.Value.BackColor = on ? Ui.Page : Color.White; kv.Value.ForeColor = on ? Ui.Accent : Ui.Ink; kv.Value.Font = on ? Ui.Bold : Ui.Base;
        }
    }

    void SetBusy(bool busy)
    {
        foreach (var it in busyItems) it.Enabled = !busy;
        scanMain.Enabled = addDevice.Enabled = discover.Enabled = testConnection.Enabled = clearAll.Enabled = !busy;
        cancelItem.Enabled = busy;
        progress.Active = busy;
        UpdateRemoveEnabled();
    }

    int SelectedSource => updateSource.SelectedIndex == 1 ? RemoteWua.SourceServerDefault : RemoteWua.SourceMicrosoft;

    async Task RunScanAsync(List<Device> devices, bool updatesOnly = false, bool softwareOnly = false)
    {
        if (cts != null) return;
        if (devices.Count == 0) { MessageBox.Show("No devices to scan."); return; }
        int par = (int)concurrency.Value;
        if (softwareOnly)
        {
            if (MessageBox.Show($"Read installed software on {devices.Count} device(s), up to {par} in parallel?\n\nThis only reads the Uninstall registry keys and basic hardware facts over WMI. Nothing is installed, repaired or restarted.", "Confirm software scan", MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return;
        }
        else if (updatesOnly)
        {
            string where = SelectedSource == RemoteWua.SourceMicrosoft ? "Each server will contact Microsoft Windows Update itself, so it needs internet access." : "Each server will use its own update policy (WSUS if configured).";
            if (MessageBox.Show($"Check missing updates on {devices.Count} device(s), up to {par} in parallel?\n\n{where}\nThis only asks the server which updates apply. Nothing is installed or restarted. Windows Update Agent may refresh its own catalogue cache on the server.", "Confirm update check", MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return;
        }
        else if (devices.Count > 25 && MessageBox.Show($"Scan {devices.Count} devices with up to {par} in parallel?\n\nOnly read-only queries are made. Nothing is installed or restarted.", "Confirm bulk scan", MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return;

        cts = new CancellationTokenSource();
        var token = cts.Token;
        SetBusy(true);
        progress.Indeterminate = false; progress.Minimum = 0; progress.Maximum = devices.Count; progress.Value = 0;
        string what = softwareOnly ? "Reading software" : updatesOnly ? "Checking updates" : "Scanning";
        progress.Caption = $"{what}: 0/{devices.Count} devices";
        var started = DateTime.Now;
        var failed = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var reporter = new Progress<ScanProgress>(p =>
        {
            if (cts == null) return;
            progress.Value = Math.Min(p.Done, progress.Maximum);
            progress.Caption = $"{what}: {p.Done}/{p.Total} devices ({(p.Total == 0 ? 0 : p.Done * 100 / p.Total)}%)  ·  last: {p.Host}";
            status.Text = $"Scanned {p.Done}/{p.Total}. Last: {p.Host} - {p.Status}";
            if (!string.IsNullOrEmpty(p.Status) && p.Status != "OK") failed[p.Host] = p.Status;
            if (p.Done % 25 == 0 || p.Done == p.Total) RefreshGrid();
        });
        status.Text = softwareOnly ? $"Reading installed software on {devices.Count} devices..." : updatesOnly ? $"Checking missing updates on {devices.Count} devices (can take several minutes per server)..." : $"Scanning {devices.Count} devices...";
        try
        {
            await ScanEngine.RunAsync(devices, new ScanOptions { Concurrency = par, IncludeWua = !softwareOnly && (wua.Checked || updatesOnly), UpdatesOnly = updatesOnly, UpdateSource = SelectedSource, IncludeSoftware = swCheck.Checked || softwareOnly, SoftwareOnly = softwareOnly }, reporter, token);
            status.Text = (token.IsCancellationRequested ? "Scan cancelled. " : "Scan finished. ") + $"Elapsed {(DateTime.Now - started).TotalMinutes:0.0} min.";
            RefreshGrid();
            Notify.ScanSummary(softwareOnly ? "Software scan" : updatesOnly ? "Update check" : "Scan", devices.Count, token.IsCancellationRequested, DateTime.Now - started, failed, this);
        }
        catch (ScanBusyException ex) { status.Text = "Scan not started: another scan is running."; MessageBox.Show(this, ex.Message, "Scan already running", MessageBoxButtons.OK, MessageBoxIcon.Information); }
        catch (Exception ex) { status.Text = "Scan error: " + ex.Message; Notify.Error("Scan failed", ex, "The scan"); }
        finally { cts?.Dispose(); cts = null; SetBusy(false); RefreshGrid(); }
    }

    async Task TestConnectionAsync()
    {
        var hs = SelectedHosts();
        if (hs.Count != 1) { MessageBox.Show("Select exactly one server to test."); return; }
        var d = Store.GetDevices(hs).FirstOrDefault(); if (d == null) return;
        testConnection.Enabled = false; status.Text = "Testing WMI authentication and OS inventory...";
        progress.Indeterminate = true; progress.Caption = "Testing connection to " + d.Host; progress.Active = true;
        try
        {
            string result = await Task.Run(() => Scanner.Test(d));
            status.Text = result; MessageBox.Show(result, "WMI connection test");
        }
        catch (Exception ex) { status.Text = "Connection failed: " + ex.Message; Notify.Error("WMI connection failed", ex, "Connecting to " + d.Host); }
        finally { testConnection.Enabled = true; progress.Active = false; }
    }

    async Task DiscoverAsync()
    {
        int kind = discoverKind.SelectedIndex;
        string domain = adDomain.Text.Trim().Trim('.');
        if (domain.Length == 0 || !ValidDomain(domain)) { MessageBox.Show("Type your Active Directory domain first, for example hospital.local.", "AD domain needed"); return; }
        Store.SetSetting("ad_domain", domain);
        status.Text = "Discovering computers in " + domain + " (enabled, active in last 60 days)...";
        progress.Indeterminate = true; progress.Caption = "Discovering computers in " + domain; progress.Active = true;
        try
        {
            var ouMap = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);   // host -> AD distinguishedName (drives automatic department / OU groups)
            var names = await Task.Run(() =>
            {
                var found = new List<string>();
                string os = kind switch
                {
                    0 => "(operatingSystem=*Server*)",
                    1 => "(&(operatingSystem=Windows*)(!(operatingSystem=*Server*)))",
                    _ => "(operatingSystem=Windows*)"
                };
                long cutoff = DateTime.UtcNow.AddDays(-60).ToFileTimeUtc();
                string filter = $"(&(objectCategory=computer){os}(!(userAccountControl:1.2.840.113556.1.4.803:=2))(lastLogonTimestamp>={cutoff}))";
                using var root = new DirectoryEntry("LDAP://" + domain);
                using var searcher = new DirectorySearcher(root) { Filter = filter, PageSize = 500, SizeLimit = 0 };
                searcher.PropertiesToLoad.Add("dNSHostName"); searcher.PropertiesToLoad.Add("name"); searcher.PropertiesToLoad.Add("distinguishedName");
                using var results = searcher.FindAll();
                foreach (SearchResult r in results)
                {
                    var p = r.Properties.Contains("dNSHostName") ? r.Properties["dNSHostName"] : r.Properties["name"];
                    if (p.Count > 0) { var value = p[0]?.ToString(); if (value != null && ValidHost(value)) { found.Add(value); if (r.Properties.Contains("distinguishedName") && r.Properties["distinguishedName"].Count > 0) ouMap[value] = r.Properties["distinguishedName"][0]?.ToString() ?? ""; } }
                }
                return found.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            });
            int added = Store.UpsertMany(names, "current", "", "ad", overwrite: false);
            Store.SetOu(ouMap);   // also refreshes the OU of devices that already existed, so moves in AD flow into the groups
            RefreshGrid();
            status.Text = $"AD discovery: {names.Count} computers found, {added} new, {names.Count - added} already in inventory. No scans were started.";
            Notify.Done("AD discovery finished", status.Text);
        }
        catch (Exception ex) { status.Text = "AD discovery failed"; Notify.Error("Active Directory error", ex, "Discovering computers in " + domain); }
        finally { progress.Active = false; }
    }

    void ExportCsv(bool history)
    {
        using var dialog = new SaveFileDialog { Filter = "CSV files (*.csv)|*.csv", FileName = history ? "WinPatch-History.csv" : "WinPatch-Inventory.csv" };
        if (dialog.ShowDialog() != DialogResult.OK) return;
        try
        {
            if (history) CsvExport.Write(dialog.FileName, Store.LoadHistory().DefaultView);
            else if (grid.DataSource is DataTable t) CsvExport.Write(dialog.FileName, t.DefaultView);   // respects current filter and sort
            status.Text = "CSV exported: " + dialog.FileName;
            Notify.Done("Export finished", "CSV saved:\n" + dialog.FileName);
        }
        catch (Exception ex) { Notify.Error("Export failed", ex, "Saving the CSV"); }
    }
}

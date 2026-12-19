using System;
using System.Collections.Generic;
using System.Data;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace WinPatchMonitor;

// Central patch repository: index of the files on the share, import with signature check, and a view of which
// missing KBs already have a file (ready to deploy) and which still have to be downloaded.
// This window never changes a server. It only reads the local database and the repository folder.
internal sealed class RepoForm : Form
{
    readonly TextBox rootBox = new() { Width = 430 };
    readonly Label info = new() { AutoSize = true, ForeColor = Ui.Muted, Margin = new Padding(10, 8, 3, 3), Text = "" };
    readonly DataGridView filesGrid = Grid(), needGrid = Grid(), devGrid = Grid();
    readonly CheckBox notInRepoOnly = new() { Text = "Only KBs not in the repository", Checked = true, AutoSize = true, Margin = new Padding(10, 8, 3, 3) };
    readonly Label summary = new() { Dock = DockStyle.Bottom, Height = 26, Padding = new Padding(8, 5, 8, 0), Font = new Font(SystemFonts.DefaultFont, FontStyle.Bold) };
    readonly TabControl tabs = new() { Dock = DockStyle.Fill };
    readonly List<Button> actionButtons = new();
    readonly Button cancelBtn = new() { Text = "Cancel", Width = 80, Height = 28, Enabled = false };
    CancellationTokenSource? cts;
    List<RepoFile> files = new();
    List<MissingRow> missing = new();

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

    Button Btn(string text, int width, EventHandler click)
    {
        var b = new Button { Text = text, Width = width, Height = 28 };
        b.Click += click;
        actionButtons.Add(b);
        return b;
    }

    internal RepoForm()
    {
        Text = "Patch repository";
        Width = 1300; Height = 740; MinimumSize = new Size(900, 440);
        rootBox.Text = Repo.Root ?? "";
        rootBox.Margin = new Padding(3, 5, 3, 3);

        var top = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, Padding = new Padding(8, 4, 8, 4) };
        top.Controls.Add(new Label { Text = "Repository folder", AutoSize = true, Margin = new Padding(3, 9, 3, 3) });
        top.Controls.Add(rootBox);
        top.Controls.Add(Btn("Browse...", 80, (_, _) => Browse()));
        top.Controls.Add(Btn("Re-index", 80, async (_, _) => await ReindexAsync()));
        top.Controls.Add(Btn("Import files...", 110, async (_, _) => await ImportAsync()));
        top.Controls.Add(Btn("Verify hashes", 100, async (_, _) => await VerifyAsync()));
        top.Controls.Add(cancelBtn);
        top.Controls.Add(info);

        var bar2 = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, Padding = new Padding(8, 0, 8, 4) };
        bar2.Controls.Add(Btn("Open selected in Update Catalog", 210, (_, _) => OpenCatalog()));
        bar2.Controls.Add(Btn("Copy KB list", 100, (_, _) => CopyKbs()));
        bar2.Controls.Add(Btn("Export this tab to CSV", 160, (_, _) => Export()));
        bar2.Controls.Add(Btn("Reload", 80, (_, _) => LoadData()));
        bar2.Controls.Add(notInRepoOnly);

        var t1 = new TabPage("Needs download / in repo (by KB)"); t1.Controls.Add(needGrid);
        var t2 = new TabPage("Device readiness"); t2.Controls.Add(devGrid);
        var t3 = new TabPage("Files in repository"); t3.Controls.Add(filesGrid);
        tabs.TabPages.Add(t1); tabs.TabPages.Add(t2); tabs.TabPages.Add(t3);
        Controls.Add(tabs); Controls.Add(bar2); Controls.Add(top); Controls.Add(summary);

        cancelBtn.Click += (_, _) => cts?.Cancel();
        notInRepoOnly.CheckedChanged += (_, _) => Rebuild();
        LoadData();
    }

    void Browse()
    {
        using var dlg = new FolderBrowserDialog { Description = "Choose the central patch repository folder (local disk or share)", UseDescriptionForTitle = true, SelectedPath = rootBox.Text };
        if (dlg.ShowDialog(this) != DialogResult.OK) return;
        rootBox.Text = dlg.SelectedPath;
        Store.SetSetting(Repo.RootSetting, dlg.SelectedPath);
        LoadData();
    }

    string? RequireRoot()
    {
        string root = rootBox.Text.Trim();
        if (root.Length == 0 || !Directory.Exists(root)) { MessageBox.Show("Choose an existing repository folder first (Browse...).", "Patch repository"); return null; }
        Store.SetSetting(Repo.RootSetting, root);
        return root;
    }

    void SetBusy(bool busy)
    {
        foreach (var b in actionButtons) b.Enabled = !busy;
        cancelBtn.Enabled = busy;
    }

    async Task RunBusy(Func<IProgress<string>, CancellationToken, Task> work)
    {
        SetBusy(true);
        cts = new CancellationTokenSource();
        var progress = new Progress<string>(m => info.Text = m);
        try { await work(progress, cts.Token); }
        catch (OperationCanceledException) { info.Text = "Cancelled."; Notify.Warn("Task cancelled", "The repository task was cancelled before it finished.", this); }
        catch (Exception ex) { Notify.Error("Patch repository", ex, "The repository task", this); }
        finally { SetBusy(false); LoadData(); }
    }

    async Task ReindexAsync()
    {
        string? root = RequireRoot(); if (root == null) return;
        await RunBusy(async (p, ct) =>
        {
            var r = await Task.Run(() => Repo.Reindex(root, p, ct), ct);
            info.Text = $"Index updated: {r.Added} new, {r.Changed} changed, {r.Removed} removed.";
            Notify.Done("Reindex finished", info.Text, this);
        });
    }

    async Task VerifyAsync()
    {
        string? root = RequireRoot(); if (root == null) return;
        List<string> problems = new();
        await RunBusy(async (p, ct) => { problems = await Task.Run(() => Repo.VerifyAll(p, ct), ct); });
        if (problems.Count == 0) { info.Text = "All indexed files match their recorded hash."; Notify.Done("Verification finished", info.Text, this); return; }
        MessageBox.Show(problems.Count + " problem(s):\n\n" + string.Join("\n", problems.Take(25)) + (problems.Count > 25 ? "\n..." : ""), "Verification", MessageBoxButtons.OK, MessageBoxIcon.Warning);
    }

    async Task ImportAsync()
    {
        string? root = RequireRoot(); if (root == null) return;
        string[] names;
        using (var ofd = new OpenFileDialog { Multiselect = true, Filter = "Patch files|*.msu;*.cab;*.msi;*.msp;*.exe|All files|*.*", Title = "Choose downloaded patch files" })
        {
            if (ofd.ShowDialog(this) != DialogResult.OK) return;
            names = ofd.FileNames;
        }
        if (!PromptTarget(out string key, out string month)) return;

        List<ImportItem> items = new();
        await RunBusy(async (p, ct) => { items = await Task.Run(() => Repo.StageImport(root, names, p, ct), ct); });
        if (items.Count == 0) return;

        var bad = items.Where(i => i.Status != "Valid").ToList();
        bool accept = false;
        if (bad.Count > 0)
        {
            string list = string.Join("\n", bad.Take(12).Select(i => i.Name + "  [" + i.Status + "]"));
            var answer = MessageBox.Show(
                bad.Count + " of " + items.Count + " file(s) could not be confirmed as validly signed:\n\n" + list + (bad.Count > 12 ? "\n..." : "") +
                "\n\nYes = add them anyway (only if you trust where you downloaded them)\nNo = leave them in _Quarantine",
                "Signature check", MessageBoxButtons.YesNo, MessageBoxIcon.Warning);
            accept = answer == DialogResult.Yes;
        }
        try
        {
            var res = Repo.CompleteImport(root, items, key, month, accept);
            info.Text = $"{res.Accepted} file(s) added to {key}\\{month}, {res.Kept} left in _Quarantine.";
            Notify.Done("Import finished", info.Text, this);
        }
        catch (Exception ex) { Notify.Error("Import failed", ex, "Importing the patch files", this); }
        LoadData();
    }

    bool PromptTarget(out string key, out string month)
    {
        key = ""; month = "";
        using var f = new Form { Text = "Import target", Width = 540, Height = 210, StartPosition = FormStartPosition.CenterParent, FormBorderStyle = FormBorderStyle.FixedDialog, MaximizeBox = false, MinimizeBox = false };
        var keyBox = new ComboBox { Left = 150, Top = 18, Width = 350, DropDownStyle = ComboBoxStyle.DropDown };
        keyBox.Items.AddRange(OsMap.KnownKeys);
        keyBox.SelectedIndex = 6;
        var monthBox = new TextBox { Left = 150, Top = 54, Width = 120, Text = DateTime.Now.ToString("yyyy-MM") };
        var ok = new Button { Text = "Continue", Left = 330, Top = 120, Width = 80, DialogResult = DialogResult.OK };
        var cancel = new Button { Text = "Cancel", Left = 420, Top = 120, Width = 80, DialogResult = DialogResult.Cancel };
        f.Controls.AddRange(new Control[]
        {
            new Label { Text = "Operating system / folder", Left = 12, Top = 22, Width = 135 }, keyBox,
            new Label { Text = "Patch month (YYYY-MM)", Left = 12, Top = 58, Width = 135 }, monthBox,
            new Label { Text = "Files are copied to _Quarantine first, then moved to Windows\\<system>\\<month>.", Left = 12, Top = 90, Width = 500 },
            ok, cancel
        });
        f.AcceptButton = ok; f.CancelButton = cancel;
        if (f.ShowDialog(this) != DialogResult.OK) return false;
        key = keyBox.Text.Trim(); month = monthBox.Text.Trim();
        if (!Regex.IsMatch(key, @"^[A-Za-z0-9._-]+$") || !Regex.IsMatch(month, @"^[A-Za-z0-9._-]+$"))
        {
            MessageBox.Show("Use only letters, digits, dot, dash and underscore in the folder names.", "Import target");
            return false;
        }
        return true;
    }

    void LoadData()
    {
        try { Repo.EnsureTable(); files = Repo.LoadFiles(); missing = Repo.LoadMissing(); }
        catch (Exception ex) { Notify.Error("Could not read repository data", ex, "Loading the repository", this); return; }
        Rebuild();
    }

    static DataTable NewTable(params (string Name, Type Type)[] cols)
    {
        var t = new DataTable();
        foreach (var (n, ty) in cols) t.Columns.Add(n, ty);
        return t;
    }

    void Rebuild()
    {
        string root = rootBox.Text.Trim();
        var byKb = files.Where(f => f.Kb.Length > 0).ToLookup(f => f.Kb);
        RepoFile? Find(string kb, string arch) => byKb[kb].FirstOrDefault(f => f.Arch.Length == 0 || arch.Length == 0 || f.Arch == arch);

        // Definition updates (Defender signatures and similar) change daily and do not belong in a patch repository.
        var rows = missing.Where(m => m.Kb.Length > 0 && !m.Classification.Contains("Definition", StringComparison.OrdinalIgnoreCase)).ToList();

        // ---- by KB
        var tNeed = NewTable(("KB", typeof(string)), ("Arch", typeof(string)), ("Title", typeof(string)), ("Classification", typeof(string)), ("Severity", typeof(string)),
            ("Devices", typeof(long)), ("Systems", typeof(string)), ("Released", typeof(string)), ("SizeMB", typeof(double)), ("InRepository", typeof(string)), ("RepoFile", typeof(string)), ("CatalogLink", typeof(string)));
        tNeed.BeginLoadData();
        int kbTotal = 0, kbMissing = 0;
        foreach (var g in rows.GroupBy(m => (m.Kb, m.Arch)))
        {
            var f = Find(g.Key.Kb, g.Key.Arch);
            kbTotal++; if (f == null) kbMissing++;
            if (notInRepoOnly.Checked && f != null) continue;
            var first = g.First();
            string released = g.Select(x => x.Released).Where(x => x.Length > 0).OrderBy(x => x).FirstOrDefault() ?? "";
            tNeed.Rows.Add(g.Key.Kb, g.Key.Arch, first.Title, first.Classification, first.Severity, (long)g.Select(x => x.Host).Distinct(StringComparer.OrdinalIgnoreCase).Count(),
                string.Join(", ", g.Select(x => x.OsKey).Distinct().OrderBy(x => x)), released, Math.Round(g.Max(x => x.SizeBytes) / 1048576.0, 1),
                f == null ? "No" : "Yes", f == null ? "" : System.IO.Path.GetFileName(f.Path), "https://www.catalog.update.microsoft.com/Search.aspx?q=KB" + g.Key.Kb);
        }
        tNeed.EndLoadData();
        tNeed.DefaultView.Sort = "InRepository ASC, Devices DESC";
        needGrid.DataSource = tNeed;
        if (needGrid.Columns.Contains("Title")) needGrid.Columns["Title"]!.Width = 380;

        // ---- by device
        var tDev = NewTable(("Host", typeof(string)), ("System", typeof(string)), ("Arch", typeof(string)), ("MissingKBs", typeof(long)), ("InRepository", typeof(long)), ("NotInRepository", typeof(long)), ("Status", typeof(string)), ("KBsToDownload", typeof(string)));
        tDev.BeginLoadData();
        int ready = 0, blocked = 0;
        foreach (var g in rows.GroupBy(m => m.Host, StringComparer.OrdinalIgnoreCase))
        {
            var kbs = g.GroupBy(m => m.Kb).Select(k => (Kb: k.Key, Arch: k.First().Arch)).ToList();
            var notIn = kbs.Where(k => Find(k.Kb, k.Arch) == null).Select(k => "KB" + k.Kb).ToList();
            if (notIn.Count == 0) ready++; else blocked++;
            string sys = g.First().OsKey;
            tDev.Rows.Add(g.Key, sys, g.First().Arch, (long)kbs.Count, (long)(kbs.Count - notIn.Count), (long)notIn.Count,
                notIn.Count == 0 ? "Ready (all files in repository)" : "Blocked: " + notIn.Count + " file(s) missing" + (sys == "unknown" ? " (run a full scan to read the OS version)" : ""),
                string.Join(", ", notIn.Take(15)) + (notIn.Count > 15 ? ", ..." : ""));
        }
        tDev.EndLoadData();
        tDev.DefaultView.Sort = "NotInRepository DESC, Host ASC";
        devGrid.DataSource = tDev;
        if (devGrid.Columns.Contains("KBsToDownload")) devGrid.Columns["KBsToDownload"]!.AutoSizeMode = DataGridViewAutoSizeColumnMode.Fill;

        // ---- files
        var tFiles = NewTable(("Path", typeof(string)), ("KB", typeof(string)), ("Arch", typeof(string)), ("System", typeof(string)), ("SizeMB", typeof(double)), ("SHA256", typeof(string)), ("AddedUtc", typeof(string)), ("VerifiedUtc", typeof(string)), ("Signature", typeof(string)));
        tFiles.BeginLoadData();
        foreach (var f in files)
            tFiles.Rows.Add(root.Length > 0 && f.Path.StartsWith(root, StringComparison.OrdinalIgnoreCase) ? System.IO.Path.GetRelativePath(root, f.Path) : f.Path, f.Kb, f.Arch, f.OsKey, Math.Round(f.Size / 1048576.0, 1), f.Sha256, f.AddedUtc, f.VerifiedUtc, f.Signature);
        tFiles.EndLoadData();
        filesGrid.DataSource = tFiles;

        long totalBytes = files.Sum(f => f.Size);
        summary.Text = $"{files.Count} files ({Math.Round(totalBytes / 1073741824.0, 2)} GB) in the repository | {kbTotal} missing KB/architecture combinations on devices, {kbMissing} not in the repository | {ready} devices ready to patch, {blocked} blocked" +
                       (missing.Count == 0 ? " | no missing-update data yet: run Check missing updates first" : "");
    }

    DataGridView CurrentGrid() => tabs.SelectedIndex switch { 0 => needGrid, 1 => devGrid, _ => filesGrid };

    IEnumerable<string> SelectedKbs()
    {
        if (!needGrid.Columns.Contains("KB")) return Array.Empty<string>();
        return needGrid.SelectedRows.Cast<DataGridViewRow>().Select(r => Convert.ToString(r.Cells["KB"].Value) ?? "").Where(k => k.Length > 0).Distinct().ToList();
    }

    void OpenCatalog()
    {
        var kbs = SelectedKbs().Take(5).ToList();
        if (kbs.Count == 0) { MessageBox.Show("Select one or more rows in the first tab.", "Update Catalog"); return; }
        foreach (var kb in kbs)
            try { Process.Start(new ProcessStartInfo("https://www.catalog.update.microsoft.com/Search.aspx?q=KB" + kb) { UseShellExecute = true }); } catch { }
    }

    void CopyKbs()
    {
        var kbs = needGrid.Columns.Contains("KB") && needGrid.Columns.Contains("InRepository")
            ? needGrid.Rows.Cast<DataGridViewRow>().Where(r => Convert.ToString(r.Cells["InRepository"].Value) == "No").Select(r => "KB" + Convert.ToString(r.Cells["KB"].Value)).Distinct().ToList()
            : new List<string>();
        if (kbs.Count == 0) { MessageBox.Show("No missing KBs to copy.", "Copy KB list"); return; }
        Clipboard.SetText(string.Join(Environment.NewLine, kbs));
        info.Text = kbs.Count + " KB number(s) copied."; Notify.Done("Copy KB list", info.Text, this);
    }

    void Export()
    {
        var grid = CurrentGrid();
        if (grid.DataSource is not DataTable t) return;
        using var dlg = new SaveFileDialog { Filter = "CSV files (*.csv)|*.csv", FileName = "WinPatch-Repository-" + DateTime.Now.ToString("yyyy-MM-dd") + ".csv" };
        if (dlg.ShowDialog(this) != DialogResult.OK) return;
        try { CsvExport.Write(dlg.FileName, t.DefaultView); }
        catch (Exception ex) { Notify.Error("Export failed", ex, "Saving the CSV", this); return; }
        Notify.Done("Export finished", "CSV saved:\n" + dlg.FileName, this);
    }
}

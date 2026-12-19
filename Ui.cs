using System;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Windows.Forms;

namespace WinPatchMonitor;

// Shared look: colours, flat buttons, grid styling and the clickable summary cards.
internal static class Ui
{
    internal static readonly Color Navy = Color.FromArgb(22, 36, 61);
    internal static readonly Color Accent = Color.FromArgb(0, 103, 192);
    internal static readonly Color AccentHover = Color.FromArgb(0, 84, 160);
    internal static readonly Color Page = Color.FromArgb(244, 246, 250);
    internal static readonly Color Line = Color.FromArgb(214, 219, 228);
    internal static readonly Color Ink = Color.FromArgb(31, 41, 55);
    internal static readonly Color Muted = Color.FromArgb(107, 114, 128);
    internal static readonly Color Danger = Color.FromArgb(185, 28, 28);
    internal static readonly Font Base = new("Segoe UI", 9.5f);
    internal static readonly Font Bold = new("Segoe UI Semibold", 9.5f);

    static Button Flat(Button b, Color back, Color fore, Color border, Color hover)
    {
        b.AutoSize = true; b.AutoSizeMode = AutoSizeMode.GrowAndShrink;
        b.MinimumSize = new Size(0, 32); b.Padding = new Padding(10, 0, 10, 0); b.Margin = new Padding(3);
        b.FlatStyle = FlatStyle.Flat; b.UseVisualStyleBackColor = false; b.Cursor = Cursors.Hand;
        b.BackColor = back; b.ForeColor = fore; b.Font = Bold;
        b.FlatAppearance.BorderSize = 1; b.FlatAppearance.BorderColor = border;
        b.FlatAppearance.MouseOverBackColor = hover; b.FlatAppearance.MouseDownBackColor = hover;
        return b;
    }
    internal static Button Primary(Button b) => Flat(b, Accent, Color.White, Accent, AccentHover);
    internal static Button Secondary(Button b) => Flat(b, Color.White, Ink, Line, Color.FromArgb(238, 242, 248));
    internal static Button Danger_(Button b) => Flat(b, Color.White, Danger, Color.FromArgb(235, 190, 190), Color.FromArgb(253, 238, 238));

    internal static Label Cap(string text) => new()
    {
        Text = text, AutoSize = true, ForeColor = Muted, Font = new Font("Segoe UI Semibold", 8f), Margin = new Padding(8, 11, 4, 0)
    };
    internal static Label Sep() => new() { AutoSize = false, Width = 1, Height = 24, BackColor = Line, Margin = new Padding(10, 6, 10, 3) };

    internal static void Input(Control c) { c.Margin = new Padding(3, 5, 3, 3); }

    internal static void StyleGrid(DataGridView g)
    {
        g.BorderStyle = BorderStyle.None; g.BackgroundColor = Color.White; g.EnableHeadersVisualStyles = false;
        g.ColumnHeadersBorderStyle = DataGridViewHeaderBorderStyle.None;
        g.ColumnHeadersHeightSizeMode = DataGridViewColumnHeadersHeightSizeMode.DisableResizing;
        g.ColumnHeadersHeight = 36;
        var h = g.ColumnHeadersDefaultCellStyle;
        h.BackColor = Color.FromArgb(238, 241, 247); h.ForeColor = Ink; h.Font = Bold; h.Padding = new Padding(6, 0, 6, 0);
        h.SelectionBackColor = h.BackColor; h.SelectionForeColor = h.ForeColor; h.WrapMode = DataGridViewTriState.False;
        var d = g.DefaultCellStyle;
        d.BackColor = Color.White; d.ForeColor = Ink; d.Font = Base; d.Padding = new Padding(6, 0, 6, 0);
        d.SelectionBackColor = Color.FromArgb(214, 232, 250); d.SelectionForeColor = Ink;
        g.AlternatingRowsDefaultCellStyle.BackColor = Color.FromArgb(250, 251, 253);
        g.AlternatingRowsDefaultCellStyle.SelectionBackColor = d.SelectionBackColor;
        g.AlternatingRowsDefaultCellStyle.SelectionForeColor = d.SelectionForeColor;
        g.CellBorderStyle = DataGridViewCellBorderStyle.SingleHorizontal; g.GridColor = Color.FromArgb(232, 235, 241);
        g.RowTemplate.Height = 30;
    }
}

internal sealed class StatCard : Panel
{
    readonly Label value, caption;
    internal StatCard(string captionText, Color accent, Action onClick)
    {
        Dock = DockStyle.Fill; Margin = new Padding(0, 0, 12, 0); BackColor = Color.White;
        var stripe = new Panel { Dock = DockStyle.Top, Height = 5, BackColor = accent };
        caption = new Label { Text = captionText, ForeColor = Ui.Muted, Dock = DockStyle.Top, Height = 28, TextAlign = ContentAlignment.BottomLeft, Padding = new Padding(14, 0, 0, 0) };
        value = new Label { Text = "0", Font = new Font("Segoe UI Semibold", 18f), ForeColor = accent, Dock = DockStyle.Fill, TextAlign = ContentAlignment.MiddleLeft, Padding = new Padding(14, 0, 0, 0) };
        Controls.Add(value); Controls.Add(caption); Controls.Add(stripe);
        foreach (Control c in new Control[] { this, value, caption, stripe }) { c.Cursor = Cursors.Hand; c.Click += (_, _) => onClick(); }
        Paint += (_, e) => { using var pen = new Pen(Ui.Line); e.Graphics.DrawRectangle(pen, 0, 0, Width - 1, Height - 1); };
    }
    internal void SetValue(int n) => value.Text = n.ToString("N0");
    internal void SetActive(bool on) => BackColor = on ? Color.FromArgb(228, 240, 253) : Color.White;
}

// Animated activity bar: thin line when idle; while a task runs it grows, shows a spinner, a sweeping shimmer over the
// progress fill (or a sliding block when the total is unknown), a caption and the elapsed time.
internal sealed class ActivityBar : Control
{
    readonly System.Windows.Forms.Timer timer = new() { Interval = 33 };
    readonly Stopwatch clock = new();
    bool active, indeterminate;
    int phase;
    string caption = "";
    internal int Minimum { get; set; }
    int max = 100, val;
    internal int Maximum { get => max; set { max = Math.Max(1, value); Invalidate(); } }
    internal int Value { get => val; set { val = Math.Max(0, value); Invalidate(); } }
    internal string Caption { get => caption; set { caption = value ?? ""; Invalidate(); } }
    internal bool Indeterminate { get => indeterminate; set { indeterminate = value; Invalidate(); } }

    internal bool Active
    {
        get => active;
        set
        {
            if (active == value) return;
            active = value;
            if (value) { clock.Restart(); phase = 0; timer.Start(); Height = 22; }
            else { timer.Stop(); clock.Stop(); Height = 4; caption = ""; indeterminate = false; val = 0; }
            Invalidate();
        }
    }

    internal ActivityBar()
    {
        SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.UserPaint | ControlStyles.ResizeRedraw, true);
        Dock = DockStyle.Top; Height = 4; Font = Ui.Base;
        timer.Tick += (_, _) => { phase = (phase + 6) % 360; Invalidate(); };
    }

    protected override void OnPaint(PaintEventArgs e)
    {
        var g = e.Graphics;
        g.SmoothingMode = SmoothingMode.AntiAlias;
        g.Clear(Ui.Page);
        if (!active) return;

        int w = Width, h = Height;
        var track = new Rectangle(0, 0, w, h);
        float frac = indeterminate ? 0 : Math.Min(1f, (val - Minimum) / (float)Math.Max(1, max - Minimum));
        int fillW = indeterminate ? w : Math.Max(h, (int)(w * frac));
        if (!indeterminate && val <= Minimum) fillW = 0;
        var fill = new Rectangle(0, 0, fillW, h);

        if (fillW > 0 && !indeterminate)
        {
            using var br = new LinearGradientBrush(fill, Color.FromArgb(150, 196, 240), Color.FromArgb(104, 164, 226), LinearGradientMode.Horizontal);
            g.FillRectangle(br, fill);
        }

        // Shimmer: bright band sweeping across the fill (progress mode) or a sliding block across the track (unknown total).
        double t = (phase % 360) / 360.0;
        int band = Math.Max(60, w / 5);
        var clip = indeterminate ? track : fill;
        if (clip.Width > 0)
        {
            var old = g.Clip;
            g.SetClip(clip);
            int x = (int)(-band + t * (clip.Width + band * 2));
            var r = new Rectangle(x, 0, band, h);
            using var sh = new LinearGradientBrush(r, Color.FromArgb(0, Color.White), Color.FromArgb(0, Color.White), LinearGradientMode.Horizontal);
            sh.InterpolationColors = new ColorBlend
            {
                Positions = new[] { 0f, 0.5f, 1f },
                Colors = new[] { Color.FromArgb(0, Ui.Accent), Color.FromArgb(indeterminate ? 150 : 90, indeterminate ? Ui.Accent : Color.White), Color.FromArgb(0, Ui.Accent) }
            };
            g.FillRectangle(sh, r);
            g.Clip = old;
        }

        // Spinner
        int d = h - 10;
        var arcRect = new Rectangle(7, 5, d, d);
        using (var pen = new Pen(Color.FromArgb(70, Ui.Navy), 2f)) g.DrawEllipse(pen, arcRect);
        using (var pen = new Pen(Ui.Accent, 2.4f) { StartCap = LineCap.Round, EndCap = LineCap.Round }) g.DrawArc(pen, arcRect, phase * 2, 100);

        // Caption + elapsed
        var el = clock.Elapsed;
        string time = el.TotalHours >= 1 ? el.ToString(@"h\:mm\:ss") : el.ToString(@"mm\:ss");
        string text = (caption.Length > 0 ? caption + "   ·   " : "") + time;
        TextRenderer.DrawText(g, text, Font, new Rectangle(d + 16, 0, Math.Max(0, w - d - 20), h), Ui.Navy,
            TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPadding);
    }

    protected override void Dispose(bool disposing) { if (disposing) timer.Dispose(); base.Dispose(disposing); }
}

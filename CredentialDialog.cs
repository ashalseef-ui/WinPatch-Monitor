using System;
using System.Drawing;
using System.Windows.Forms;
namespace WinPatchMonitor;
internal sealed class CredentialDialog : Form
{
    readonly TextBox reference = new() { Width = 290, PlaceholderText = "Monitoring" };
    readonly TextBox username = new() { Width = 290, PlaceholderText = @"DOMAIN\svc_patchmonitor" };
    readonly TextBox password = new() { Width = 290, UseSystemPasswordChar = true };
    readonly Label feedback = new() { AutoSize = true, MaximumSize = new Size(430, 0), Text = "Saved under your current Windows profile. No passwords are stored in SQLite." };
    public string? SavedReference { get; private set; }
    public CredentialDialog(string initial = "")
    {
        Text = "Windows Credential Manager | WinPatch Monitor"; Width = 500; Height = 365; StartPosition = FormStartPosition.CenterParent;
        var panel = new FlowLayoutPanel { Dock = DockStyle.Fill, FlowDirection = FlowDirection.TopDown, WrapContents = false, AutoScroll = true, Padding = new Padding(15) };
        reference.Text = initial;
        panel.Controls.Add(new Label { Text = "Credential name", AutoSize = true }); panel.Controls.Add(reference);
        panel.Controls.Add(new Label { Text = "Domain\\Username or UPN", AutoSize = true }); panel.Controls.Add(username);
        panel.Controls.Add(new Label { Text = "Password", AutoSize = true }); panel.Controls.Add(password);
        var buttons = new FlowLayoutPanel { Width = 430, Height = 45 };
        var save = new Button { Text = "Save / Update", AutoSize = true };
        var check = new Button { Text = "Check saved", AutoSize = true };
        var delete = new Button { Text = "Delete", AutoSize = true };
        buttons.Controls.AddRange(new Control[] { save, check, delete }); panel.Controls.Add(buttons); panel.Controls.Add(feedback); Controls.Add(panel);
        save.Click += (_, _) =>
        {
            try { CredentialStore.Save(reference.Text.Trim(), username.Text.Trim(), password.Text); SavedReference = reference.Text.Trim(); password.Clear(); feedback.Text = "Saved to Windows Credential Manager for this Windows user."; Notify.Done("Credential saved", feedback.Text, this); }
            catch (Exception ex) { password.Clear(); Notify.Error("Credential save failed", ex, "Saving the credential", this); }
        };
        check.Click += (_, _) =>
        {
            try { var user = CredentialStore.GetUsername(reference.Text.Trim()); feedback.Text = user == null ? "Credential not found." : "Credential exists for: " + user + ". This does not verify the remote password."; if (user == null) Notify.Warn("Credential not found", feedback.Text, this); else Notify.Done("Credential found", feedback.Text, this); }
            catch (Exception ex) { Notify.Error("Credential lookup failed", ex, "Reading the credential", this); }
        };
        delete.Click += (_, _) =>
        {
            if (MessageBox.Show("Delete this saved credential?", "Confirm", MessageBoxButtons.YesNo) != DialogResult.Yes) return;
            try { CredentialStore.Delete(reference.Text.Trim()); feedback.Text = "Credential deleted. Existing device references may need updating."; Notify.Done("Credential deleted", feedback.Text, this); }
            catch (Exception ex) { Notify.Error("Credential deletion failed", ex, "Deleting the credential", this); }
        };
    }
}

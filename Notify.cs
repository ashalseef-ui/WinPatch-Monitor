using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.DirectoryServices;
using System.IO;
using System.Linq;
using System.Management;
using System.Runtime.InteropServices;
using System.Windows.Forms;

namespace WinPatchMonitor;

// One place for every message box: task finished, warning, or error with a plain-language explanation.
internal static class Notify
{
    internal static void Done(string title, string message, IWin32Window? owner = null) =>
        MessageBox.Show(owner, message, title, MessageBoxButtons.OK, MessageBoxIcon.Information);

    internal static void Warn(string title, string message, IWin32Window? owner = null) =>
        MessageBox.Show(owner, message, title, MessageBoxButtons.OK, MessageBoxIcon.Warning);

    // Error box: what failed, the system's reason, and what to check, chosen from the exception type.
    internal static void Error(string title, Exception ex, string? action = null, IWin32Window? owner = null)
    {
        try { DiagLog.Error("-", title, ex); } catch { }
        var inner = ex is AggregateException ae && ae.InnerException != null ? ae.InnerException : ex;
        string text = (action != null ? action + " failed.\n\n" : "") + inner.Message + "\n\nWhat to check: " + Hint(inner);
        MessageBox.Show(owner, text, title, MessageBoxButtons.OK, MessageBoxIcon.Error);
    }

    internal static string Hint(Exception e)
    {
        string msg = e.Message ?? "";
        if (e is UnauthorizedAccessException || msg.Contains("Access is denied", StringComparison.OrdinalIgnoreCase)
            || (e is ManagementException me && me.ErrorCode == ManagementStatus.AccessDenied)
            || (e is COMException c0 && (uint)c0.HResult == 0x80070005))
            return "Access denied. The account used is not allowed to do this. Use an account that is a local administrator on the target (or has the needed folder/file rights), and check DCOM/WMI permissions and remote UAC filtering for local accounts. For files and folders, check you have write permission and the item is not read-only or in use.";
        if (e is COMException ce && ((uint)ce.HResult is 0x800706BA or 0x800706BE or 0x800706BF))
            return "RPC server unavailable. The device is off, blocks RPC/WMI in its firewall, or the RPC service is stopped.";
        if (e is TimeoutException || msg.Contains("timed out", StringComparison.OrdinalIgnoreCase))
            return "The operation timed out. Try again, lower the parallel scans, or check the network path to the device.";
        if (e is DirectoryNotFoundException) return "The folder no longer exists. Choose another location.";
        if (e is FileNotFoundException) return "The file was not found. It may have been moved or deleted.";
        if (e is PathTooLongException) return "The path is too long. Use a shorter folder name.";
        if (e is IOException) return "The file is probably open in another program (for example Excel) or the disk is full or not reachable. Close it or pick another location and retry.";
        if (e is DirectoryServicesCOMException || e is System.Runtime.InteropServices.COMException && msg.Contains("server", StringComparison.OrdinalIgnoreCase))
            return "Active Directory could not be reached or queried. Check the domain name, that this PC is joined to or can reach the domain, and that your Windows login may read AD.";
        if (e is Win32Exception) return "Windows reported an error (code " + ((Win32Exception)e).NativeErrorCode + "). Check permissions and that the item is available.";
        if (msg.Contains("database", StringComparison.OrdinalIgnoreCase) || msg.Contains("SQLite", StringComparison.OrdinalIgnoreCase))
            return "The local inventory database could not be used. Make sure it is not read-only or locked by another copy of the program.";
        return "See the diagnostics log next to inventory.db for technical detail, then retry.";
    }

    // Summary box after a scan: counts by status, with the failing devices listed and a plain reason per kind.
    internal static void ScanSummary(string what, int total, bool cancelled, TimeSpan elapsed, IReadOnlyDictionary<string, string> failed, IWin32Window? owner = null)
    {
        string head = (cancelled ? what + " cancelled. " : what + " finished. ") + $"{total - failed.Count} of {total} device(s) completed without errors. Elapsed {elapsed.TotalMinutes:0.0} min.";
        if (failed.Count == 0) { Done("Task done", head, owner); return; }
        var groups = failed.GroupBy(k => k.Value).OrderByDescending(g => g.Count()).ToList();
        var lines = groups.Select(g => $"- {g.Key}: {g.Count()} ({string.Join(", ", g.Select(x => x.Key).Take(5))}{(g.Count() > 5 ? ", ..." : "")})");
        var tips = groups.Select(g => g.Key switch
        {
            "Access denied" => "Access denied: the login lacks rights on those devices. Use an administrator account (Manage credentials) and check DCOM/WMI permissions and remote UAC filtering.",
            "Unreachable" => "Unreachable: device is off, name does not resolve, or TCP 135 is blocked by a firewall.",
            "RPC error" => "RPC error: RPC/WMI service stopped or blocked on the device.",
            "Timeout" => "Timeout: the device took too long; retry or lower the parallel scan count.",
            _ => g.Key + ": open the device row or the diagnostics log for the reason."
        }).Distinct();
        Warn("Task done with errors", head + "\n\nProblems:\n" + string.Join("\n", lines) + "\n\nWhat to check:\n" + string.Join("\n", tips), owner);
    }
}

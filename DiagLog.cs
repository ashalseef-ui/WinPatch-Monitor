using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;

namespace WinPatchMonitor;

// Detailed diagnostic log: %LOCALAPPDATA%\WinPatchMonitor\diagnostic.log (next to inventory.db).
// Append-only, thread-safe, rotated at 5 MB (previous file kept as diagnostic.log.1). Never throws.
// Passwords are never written. Usernames are (they are needed to diagnose access problems).
internal static class DiagLog
{
    static readonly object Gate = new();
    static bool headerDone;
    const long MaxBytes = 5 * 1024 * 1024;

    internal static string FilePath => Path.Combine(Path.GetDirectoryName(Store.DbPath)!, "diagnostic.log");

    internal static void Write(string host, string stage, string message)
    {
        try
        {
            lock (Gate)
            {
                string path = FilePath;
                Directory.CreateDirectory(Path.GetDirectoryName(path)!);
                try
                {
                    var fi = new FileInfo(path);
                    if (fi.Exists && fi.Length > MaxBytes) { File.Copy(path, path + ".1", true); File.Delete(path); headerDone = false; }
                }
                catch { }
                var sb = new StringBuilder();
                if (!headerDone) { sb.Append(Header()); headerDone = true; }
                sb.Append(DateTime.UtcNow.ToString("yyyy-MM-dd HH:mm:ss.fff")).Append("Z T").Append(Environment.CurrentManagedThreadId.ToString("00"))
                  .Append(" [").Append(string.IsNullOrEmpty(host) ? "-" : host).Append("] ").Append(stage).Append(": ").AppendLine(message);
                File.AppendAllText(path, sb.ToString());
            }
        }
        catch { /* logging must never break a scan */ }
    }

    internal static void Error(string host, string stage, Exception ex) => Write(host, stage + " ERROR", Describe(ex));

    // Type, HRESULT (hex), message, every inner exception, then the stack of the outermost one.
    internal static string Describe(Exception ex)
    {
        var sb = new StringBuilder();
        int depth = 0;
        for (Exception? e = ex is AggregateException ae ? ae.GetBaseException() : ex; e != null && depth < 6; e = e.InnerException, depth++)
        {
            if (depth > 0) sb.Append("  <- inner: ");
            sb.Append(e.GetType().FullName).Append(" HRESULT=0x").Append(((uint)e.HResult).ToString("X8"))
              .Append(" msg=").Append((e.Message ?? "").Replace("\r", " ").Replace("\n", " ").Trim());
            if (e is COMException) sb.Append(" (COM)");
            if (e is System.Management.ManagementException me) sb.Append(" WMI ErrorCode=").Append(me.ErrorCode);
            sb.AppendLine();
        }
        sb.Append("    stack: ").Append((ex.StackTrace ?? "(none)").Replace("\r", "").Replace("\n", " | "));
        return sb.ToString();
    }

    static string Header()
    {
        var sb = new StringBuilder();
        sb.AppendLine("==================== WinPatch Monitor diagnostic session ====================");
        sb.AppendLine("Started (UTC)  : " + DateTime.UtcNow.ToString("u"));
        sb.AppendLine("App version    : " + (typeof(DiagLog).Assembly.GetName().Version?.ToString() ?? "?"));
        sb.AppendLine("Command line   : " + Environment.CommandLine);
        sb.AppendLine("OS             : " + RuntimeInformation.OSDescription + " / " + RuntimeInformation.OSArchitecture + " / .NET " + Environment.Version);
        sb.AppendLine("This machine   : " + Environment.MachineName + " (domain/workgroup: " + Environment.UserDomainName + ")");
        try
        {
            using var id = WindowsIdentity.GetCurrent();
            var pr = new WindowsPrincipal(id);
            sb.AppendLine("Running as     : " + id.Name + "  elevated/admin=" + pr.IsInRole(WindowsBuiltInRole.Administrator) + "  authType=" + id.AuthenticationType + "  impersonation=" + id.ImpersonationLevel);
        }
        catch (Exception e) { sb.AppendLine("Running as     : (unreadable) " + e.Message); }
        sb.AppendLine("Database       : " + Store.DbPath);
        sb.AppendLine("=============================================================================");
        return sb.ToString();
    }
}

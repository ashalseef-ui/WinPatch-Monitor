using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Data;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Management;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace WinPatchMonitor;

internal sealed class ScanResult
{
    public string Status { get; set; } = "OK";   // OK, Unreachable, Access denied, RPC error, Timeout, Error
    public string Message { get; set; } = "";
    public string? Os { get; set; }
    public DateTime? LastBootUtc { get; set; }
    public int? Hotfixes { get; set; }
    public List<PatchRow>? Patches { get; set; }   // Microsoft hotfixes / security updates installed on the device (Win32_QuickFixEngineering)
    public DateTime? LastPatch { get; set; }
    public bool? RebootPending { get; set; }
    public string RebootReasons { get; set; } = "";
    public int? Pending { get; set; }
    public long Ms { get; set; }
    // Missing-update search (Windows Update Agent). UpdatesStatus: "" = not attempted, "OK", or the failure class.
    public List<MissingUpdate>? Updates { get; set; }
    public string UpdatesStatus { get; set; } = "";
    public string UpdatesMessage { get; set; } = "";
    // Installed-software inventory. SoftwareStatus: "" = not attempted, "OK", or the failure class.
    public List<InstalledApp>? Software { get; set; }
    public string SoftwareStatus { get; set; } = "";
    public string SoftwareMessage { get; set; } = "";
    public HostFacts? Facts { get; set; }
}

internal sealed class ScanOptions
{
    public int Concurrency { get; set; } = 20;
    public bool IncludeWua { get; set; }
    public TimeSpan HostTimeout { get; set; } = TimeSpan.FromMinutes(3);
    public TimeSpan WuaTimeout { get; set; } = TimeSpan.FromMinutes(5);   // a first online search can take minutes on a server that has never scanned
    public bool UpdatesOnly { get; set; }                                   // skip the WMI inventory, only search for missing updates
    public int UpdateSource { get; set; } = RemoteWua.SourceMicrosoft;      // 2 = Microsoft Windows Update online, 0 = target's own policy (WSUS)
    public bool IncludeSoftware { get; set; }                               // also read installed applications during a full scan
    public bool SoftwareOnly { get; set; }                                  // skip hotfix/update work, only read installed applications + host facts
}

internal sealed record ScanProgress(string Host, string Status, int Done, int Total);

internal static class Scanner
{
    const uint HKLM = 0x80000002;
    static readonly TimeSpan QueryTimeout = TimeSpan.FromSeconds(60);

    static System.Management.EnumerationOptions EnumOpts() => new() { Timeout = QueryTimeout, ReturnImmediately = false, Rewindable = false };

    // Read-only scan: OS, last boot, installed hotfix count + newest install date, pending-reboot flags,
    // and (optional, current-account mode only) a WUA pending-update search. Never installs or restarts anything.
    internal static ScanResult Scan(Device d, ScanOptions opt)
    {
        var sw = Stopwatch.StartNew();
        var r = new ScanResult();
        DiagLog.Write(d.Host, "scan", $"full scan start. login={AuthText(d)} includeUpdates={opt.IncludeWua}");
        try
        {
            string? pre = Preflight(d.Host);
            if (pre != null) { r.Status = "Unreachable"; r.Message = pre; return r; }

            var options = BuildOptions(d);
            var scope = new ManagementScope($@"\\{d.Host}\root\cimv2", options);
            scope.Connect();
            ReadOs(scope, r);
            ReadHotfixes(scope, r);
            var reboot = ReadReboot(d.Host, options);
            r.RebootPending = reboot.Pending;
            r.RebootReasons = reboot.Reasons;
            r.Facts = SoftwareScanner.ReadFacts(scope);
            string swNote = opt.IncludeSoftware ? ReadSoftware(d, options, r) : "";

            string wuaNote = "";
            if (opt.IncludeWua)
            {
                SearchUpdates(d, opt, r);
                wuaNote = r.UpdatesStatus == "OK"
                    ? $" Missing updates: {r.Updates!.Count} ({RebootCount(r.Updates)} need a reboot)."
                    : $" Updates search {r.UpdatesStatus}: {r.UpdatesMessage}";
            }

            string patch = r.LastPatch == null ? "unknown" : r.LastPatch.Value.ToString("yyyy-MM-dd");
            string rb = r.RebootPending == null ? "unknown" : (r.RebootPending.Value ? "YES (" + r.RebootReasons + ")" : "no");
            DiagLog.Write(d.Host, "scan", $"WMI OK: os={r.Os} hotfixes={r.Hotfixes} rebootPending={r.RebootPending}");
            r.Message = $"{r.Os}; {r.Hotfixes} hotfix records; newest install {patch}; reboot pending: {rb}.{wuaNote}{swNote}";
        }
        catch (Exception ex) { DiagLog.Error(d.Host, "scan", ex); Classify(ex, r); }
        finally { r.Ms = sw.ElapsedMilliseconds; DiagLog.Write(d.Host, "scan", $"full scan end: status={r.Status} updatesStatus={r.UpdatesStatus} {r.Ms} ms"); }
        return r;
    }

    // Fills r.Software on success or r.SoftwareStatus/Message on failure. Never throws. Returns a short note for the scan message.
    static string ReadSoftware(Device d, ConnectionOptions options, ScanResult r)
    {
        try
        {
            bool is64 = (r.Facts?.OsArch ?? "").Contains("64");
            var swWatch = Stopwatch.StartNew();
            r.Software = SoftwareScanner.Read(d.Host, options, is64);
            r.SoftwareStatus = "OK";
            int third = r.Software.Count(a => !a.Microsoft);
            r.SoftwareMessage = $"{r.Software.Count} applications ({third} third-party)";
            DiagLog.Write(d.Host, "software", $"OK: {r.SoftwareMessage}; {SoftwareScanner.LastCalls} WMI calls in {swWatch.ElapsedMilliseconds} ms");
            return " Software: " + r.SoftwareMessage + ".";
        }
        catch (Exception ex)
        {
            var tmp = new ScanResult();
            Classify(ex, tmp);
            r.SoftwareStatus = tmp.Status; r.SoftwareMessage = tmp.Message;
            DiagLog.Error(d.Host, "software", ex);
            return $" Software inventory {tmp.Status}: {tmp.Message}";
        }
    }

    // Installed-software inventory only (no hotfix / update work). Used by "Scan software" and --software-only.
    internal static ScanResult ScanSoftwareOnly(Device d, ScanOptions opt)
    {
        var sw = Stopwatch.StartNew();
        var r = new ScanResult();
        DiagLog.Write(d.Host, "software-scan", $"software-only scan start. login={AuthText(d)}");
        try
        {
            string? pre = Preflight(d.Host);
            if (pre != null) { r.Status = "Unreachable"; r.Message = pre; r.SoftwareStatus = "Unreachable"; r.SoftwareMessage = pre; return r; }
            var options = BuildOptions(d);
            var scope = new ManagementScope($@"\\{d.Host}\root\cimv2", options);
            scope.Connect();
            r.Facts = SoftwareScanner.ReadFacts(scope);
            ReadSoftware(d, options, r);
            r.Status = r.SoftwareStatus;
            r.Message = r.SoftwareStatus == "OK" ? r.SoftwareMessage + "." : r.SoftwareMessage;
        }
        catch (Exception ex) { DiagLog.Error(d.Host, "software-scan", ex); Classify(ex, r); r.SoftwareStatus = r.Status; r.SoftwareMessage = r.Message; }
        finally { r.Ms = sw.ElapsedMilliseconds; DiagLog.Write(d.Host, "software-scan", $"end: status={r.Status} {r.Ms} ms"); }
        return r;
    }

    static int RebootCount(List<MissingUpdate> l) => l.Count(u => u.Reboot is "Always" or "May request");

    // Missing-update search only (no WMI inventory). Used by "Check missing updates" and --updates-only.
    internal static ScanResult ScanUpdates(Device d, ScanOptions opt)
    {
        var sw = Stopwatch.StartNew();
        var r = new ScanResult();
        DiagLog.Write(d.Host, "updates-scan", $"updates-only scan start. login={AuthText(d)}");
        try
        {
            string? pre = Preflight(d.Host);
            if (pre != null) { r.Status = "Unreachable"; r.Message = pre; r.UpdatesStatus = "Unreachable"; r.UpdatesMessage = pre; return r; }
            SearchUpdates(d, opt, r);
            r.Status = r.UpdatesStatus;
            r.Message = r.UpdatesStatus == "OK"
                ? $"Missing updates: {r.Updates!.Count} ({RebootCount(r.Updates)} need a reboot, {UpdatePlan.FormatSize(r.Updates.Sum(u => u.SizeBytes))} to download)."
                : r.UpdatesMessage;
        }
        catch (Exception ex) { DiagLog.Error(d.Host, "updates-scan", ex); Classify(ex, r); r.UpdatesStatus = r.Status; r.UpdatesMessage = r.Message; }
        finally { r.Ms = sw.ElapsedMilliseconds; DiagLog.Write(d.Host, "updates-scan", $"end: status={r.Status} updatesStatus={r.UpdatesStatus} {r.Ms} ms"); }
        return r;
    }

    // Never throws: fills r.Updates / r.Pending on success, or r.UpdatesStatus + r.UpdatesMessage on failure.
    static void SearchUpdates(Device d, ScanOptions opt, ScanResult r)
    {
        try
        {
            (string Username, string Password)? creds = null;
            d = Effective(d);
            if (d.Mode == "saved" && !IsLocal(d.Host)) creds = CredentialStore.ReadForConnection(d.Reference);
            string host = d.Host;
            int source = opt.UpdateSource;
            var t = Task.Run(() => RemoteWua.Search(host, creds, source));
            if (!t.Wait(opt.WuaTimeout))
            {
                DiagLog.Write(host, "updates", $"TIMEOUT after {opt.WuaTimeout.TotalSeconds:0} s (the remote COM call may still be finishing)");
                r.UpdatesStatus = "Timeout";
                r.UpdatesMessage = $"Update search exceeded {opt.WuaTimeout.TotalSeconds:0} s. The remote COM operation may still be finishing.";
                return;
            }
            r.Updates = t.Result;
            r.Pending = r.Updates.Count;
            r.UpdatesStatus = "OK";
            r.UpdatesMessage = $"{r.Updates.Count} missing, {RebootCount(r.Updates)} need a reboot";
        }
        catch (Exception ex)
        {
            var tmp = new ScanResult();
            Classify(ex, tmp);
            r.UpdatesStatus = tmp.Status;
            r.UpdatesMessage = tmp.Message;
            DiagLog.Write(d.Host, "updates", $"search failed: classified as '{tmp.Status}': {tmp.Message}");
            DiagnoseTarget(d);
        }
    }

    // Read-only WMI facts about the target that decide whether remote Windows Update Agent calls can work.
    // Called only after an update search failed. Every step is independent and logged; none can fail the scan.
    static void DiagnoseTarget(Device d)
    {
        string h = d.Host;
        DiagLog.Write(h, "target-diag", "collecting facts about the target over WMI (read-only)");
        ManagementScope scope;
        try { scope = new ManagementScope($@"\\{h}\root\cimv2", BuildOptions(d)); scope.Connect(); }
        catch (Exception ex) { DiagLog.Error(h, "target-diag connect", ex); return; }

        string compName = "";
        void Q(string label, string wql, params string[] props)
        {
            try
            {
                using var s = new ManagementObjectSearcher(scope, new ObjectQuery(wql), EnumOpts());
                using var col = s.Get();
                int n = 0;
                foreach (ManagementObject mo in col)
                {
                    using (mo)
                    {
                        n++;
                        DiagLog.Write(h, "target-diag", label + ": " + string.Join("; ", props.Select(p => p + "=" + Convert.ToString(mo[p]))));
                        if (label == "computer" && compName.Length == 0) compName = Convert.ToString(mo["Name"]) ?? "";
                    }
                }
                if (n == 0) DiagLog.Write(h, "target-diag", label + ": (no rows)");
            }
            catch (Exception ex) { DiagLog.Error(h, "target-diag " + label, ex); }
        }
        Q("computer", "SELECT Name,Domain,PartOfDomain,UserName FROM Win32_ComputerSystem", "Name", "Domain", "PartOfDomain", "UserName");
        Q("os", "SELECT Caption,Version,BuildNumber,OSArchitecture FROM Win32_OperatingSystem", "Caption", "Version", "BuildNumber", "OSArchitecture");
        Q("service", "SELECT Name,State,StartMode,StartName FROM Win32_Service WHERE Name='wuauserv' OR Name='DcomLaunch' OR Name='RpcSs' OR Name='TrustedInstaller' OR Name='UsoSvc' OR Name='BITS'", "Name", "State", "StartMode", "StartName");

        // Who is in the target's local Administrators group (found by well-known SID, so it works on non-English Windows).
        try
        {
            string? gName = null, gDomain = null;
            using (var s = new ManagementObjectSearcher(scope, new ObjectQuery("SELECT Name,Domain FROM Win32_Group WHERE SID='S-1-5-32-544'"), EnumOpts()))
            using (var col = s.Get())
                foreach (ManagementObject mo in col) using (mo) { gName = Convert.ToString(mo["Name"]); gDomain = Convert.ToString(mo["Domain"]); }
            if (gName == null) DiagLog.Write(h, "target-diag", "local Administrators group not found");
            else
            {
                var members = new List<string>();
                string q = $"ASSOCIATORS OF {{Win32_Group.Domain='{gDomain}',Name='{gName}'}} WHERE AssocClass=Win32_GroupUser Role=GroupComponent";
                using var s2 = new ManagementObjectSearcher(scope, new ObjectQuery(q), EnumOpts());
                using var col2 = s2.Get();
                foreach (ManagementBaseObject mo in col2) { members.Add(Convert.ToString(mo["Domain"]) + "\\" + Convert.ToString(mo["Name"])); mo.Dispose(); }
                DiagLog.Write(h, "target-diag", $"members of local '{gName}' group: " + (members.Count == 0 ? "(none listed)" : string.Join(", ", members)) + "   <- compare with 'Running as' in the log header");
            }
        }
        catch (Exception ex) { DiagLog.Error(h, "target-diag admin-group", ex); }

        // Registry settings that commonly cause DCOM "Access denied" (read-only, via StdRegProv).
        try
        {
            var rscope = new ManagementScope($@"\\{h}\root\default", BuildOptions(d));
            rscope.Connect();
            using var reg = new ManagementClass(rscope, new ManagementPath("StdRegProv"), null);
            void Dw(string key, string name, string meaning)
            {
                try
                {
                    using var p = reg.GetMethodParameters("GetDWORDValue");
                    p["hDefKey"] = HKLM; p["sSubKeyName"] = key; p["sValueName"] = name;
                    using var o = reg.InvokeMethod("GetDWORDValue", p, null);
                    uint rv = Convert.ToUInt32(o["ReturnValue"]);
                    DiagLog.Write(h, "target-diag", $"registry HKLM\\{key}\\{name} = " + (rv == 0 ? Convert.ToString(o["uValue"]) : "(not set)") + "   [" + meaning + "]");
                }
                catch (Exception ex) { DiagLog.Error(h, "target-diag reg " + name, ex); }
            }
            void Str(string key, string name, string meaning)
            {
                try
                {
                    using var p = reg.GetMethodParameters("GetStringValue");
                    p["hDefKey"] = HKLM; p["sSubKeyName"] = key; p["sValueName"] = name;
                    using var o = reg.InvokeMethod("GetStringValue", p, null);
                    uint rv = Convert.ToUInt32(o["ReturnValue"]);
                    DiagLog.Write(h, "target-diag", $"registry HKLM\\{key}\\{name} = " + (rv == 0 ? Convert.ToString(o["sValue"]) : "(not set)") + "   [" + meaning + "]");
                }
                catch (Exception ex) { DiagLog.Error(h, "target-diag reg " + name, ex); }
            }
            Dw(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "LocalAccountTokenFilterPolicy", "1 = local-account admins keep full rights remotely; unset/0 = remote UAC filtering applies");
            Dw(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "FilterAdministratorAccount", "1 = built-in Administrator is also filtered");
            Str(@"SOFTWARE\Microsoft\Ole", "EnableDCOM", "'Y' required for DCOM");
            Dw(@"SOFTWARE\Microsoft\Ole", "LegacyImpersonationLevel", "machine default DCOM impersonation level (2 = Identify, 3 = Impersonate)");
            Dw(@"SOFTWARE\Microsoft\Ole", "LegacyAuthenticationLevel", "machine default DCOM authentication level");
            Dw(@"SOFTWARE\Microsoft\Ole\AppCompat", "RequireIntegrityActivationAuthenticationLevel", "DCOM hardening (KB5004442): 1 = activation needs at least packet integrity");
            Dw(@"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate", "DoNotConnectToWindowsUpdateInternetLocations", "1 = online search to Microsoft is blocked by policy");
            Str(@"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate", "WUServer", "WSUS server if configured by policy");
            Dw(@"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU", "UseWUServer", "1 = the target is told to use WSUS");
            Str(@"SOFTWARE\Classes\CLSID\{4CB43D7F-7EEE-4906-8698-60DA1C38F2FE}", "AppID", "Windows Update Agent COM class registration (should exist)");
        }
        catch (Exception ex) { DiagLog.Error(h, "target-diag registry", ex); }
        DiagLog.Write(h, "target-diag", "done");
    }

    internal static string Test(Device d)
    {
        string? pre = Preflight(d.Host);
        if (pre != null) throw new InvalidOperationException(pre);
        var scope = new ManagementScope($@"\\{d.Host}\root\cimv2", BuildOptions(d));
        scope.Connect();
        var r = new ScanResult();
        ReadOs(scope, r);
        return $"WMI authenticated to {d.Host}. OS: {r.Os}. This does not test Windows Update Agent.";
    }

    // If the operator chose "Use this login for ALL devices", that saved login replaces whatever each device was imported with.
    // (WMI never accepts explicit credentials for the local machine, so the local PC always uses the current Windows account.)
    internal static Device Effective(Device d)
    {
        string forced = Store.GetSetting("force_auth_ref", "");
        return forced.Length > 0 && !IsLocal(d.Host) ? d with { Mode = "saved", Reference = forced } : d;
    }

    // For the diagnostic log: which account a scan will use (user name only, never the password).
    static string AuthText(Device d)
    {
        var e = Effective(d);
        if (e.Mode == "saved" && !IsLocal(e.Host))
        {
            try { return "saved account " + CredentialStore.GetUsername(e.Reference); } catch { return "saved account (could not read)"; }
        }
        return "current Windows account " + Environment.UserDomainName + "\\" + Environment.UserName;
    }

    static ConnectionOptions BuildOptions(Device d)
    {
        d = Effective(d);
        var o = new ConnectionOptions
        {
            Impersonation = ImpersonationLevel.Impersonate,
            Authentication = AuthenticationLevel.PacketPrivacy,
            Timeout = TimeSpan.FromSeconds(20),
            EnablePrivileges = false
        };
        // WMI refuses explicit credentials for the local machine.
        if (d.Mode == "saved" && !IsLocal(d.Host))
        {
            var a = CredentialStore.ReadForConnection(d.Reference);
            o.Username = a.Username;
            o.Password = a.Password;
        }
        return o;
    }

    internal static bool IsLocal(string host)
    {
        if (host.Equals("localhost", StringComparison.OrdinalIgnoreCase) || host == "127.0.0.1" || host == "::1") return true;
        if (host.Equals(Environment.MachineName, StringComparison.OrdinalIgnoreCase)) return true;
        try
        {
            if (host.Equals(Dns.GetHostEntry(Dns.GetHostName()).HostName, StringComparison.OrdinalIgnoreCase)) return true;
            IPAddress[] local = Dns.GetHostAddresses(Dns.GetHostName());
            IPAddress[] target = Dns.GetHostAddresses(host);
            return target.Any(a => local.Any(b => b.Equals(a)));
        }
        catch { return false; }
    }

    // Fast DNS + TCP 135 check so dead hosts fail in seconds instead of tying up a worker for the full WMI timeout.
    static string? Preflight(string host)
    {
        IPAddress[] addrs;
        try { addrs = Dns.GetHostAddresses(host); DiagLog.Write(host, "preflight", "DNS -> " + string.Join(", ", addrs.Select(a => a.ToString()))); }
        catch (SocketException) { DiagLog.Write(host, "preflight", "DNS FAILED"); return "Name could not be resolved (DNS)."; }
        catch (Exception e) { DiagLog.Write(host, "preflight", "DNS FAILED: " + e.Message); return "Name resolution failed: " + Short(e.Message); }
        try
        {
            using var client = new TcpClient();
            var t = client.ConnectAsync(addrs, 135);
            if (!t.Wait(4000)) { DiagLog.Write(host, "preflight", "TCP 135 TIMED OUT"); return "TCP 135 timed out (host down, or firewall dropping packets)."; }
            DiagLog.Write(host, "preflight", "TCP 135 open");
            return null;
        }
        catch (Exception e) { DiagLog.Write(host, "preflight", "TCP 135 FAILED: " + e.Message); return "TCP 135 refused or unreachable (host down, firewall, or RPC service stopped)."; }
    }

    static void ReadOs(ManagementScope scope, ScanResult r)
    {
        using var s = new ManagementObjectSearcher(scope, new ObjectQuery("SELECT Caption,LastBootUpTime FROM Win32_OperatingSystem"), EnumOpts());
        using var col = s.Get();
        foreach (ManagementObject mo in col)
        {
            using (mo)
            {
                r.Os = Convert.ToString(mo["Caption"])?.Trim();
                if (mo["LastBootUpTime"] is string lb && lb.Length > 0)
                {
                    try { r.LastBootUtc = ManagementDateTimeConverter.ToDateTime(lb).ToUniversalTime(); } catch { }
                }
            }
            break;
        }
        if (r.Os == null) throw new InvalidOperationException("Connected, but operating system inventory was unavailable.");
    }

    static void ReadHotfixes(ManagementScope scope, ScanResult r)
    {
        var rows = new Dictionary<string, PatchRow>(StringComparer.OrdinalIgnoreCase);
        DateTime? newest = null;
        using var s = new ManagementObjectSearcher(scope, new ObjectQuery("SELECT HotFixID,Description,InstalledOn,InstalledBy FROM Win32_QuickFixEngineering"), EnumOpts());
        using var col = s.Get();
        foreach (ManagementObject mo in col)
        {
            using (mo)
            {
                string id = (Convert.ToString(mo["HotFixID"]) ?? "").Trim();
                DateTime? when = ParseInstalledOn(Convert.ToString(mo["InstalledOn"]));
                if (when != null && (newest == null || when > newest)) newest = when;
                if (id.Length == 0 || rows.ContainsKey(id)) continue;
                rows[id] = new PatchRow(id, (Convert.ToString(mo["Description"]) ?? "").Trim(), when?.ToString("yyyy-MM-dd") ?? "", (Convert.ToString(mo["InstalledBy"]) ?? "").Trim());
            }
        }
        r.Patches = rows.Values.ToList();
        r.Hotfixes = rows.Count;
        r.LastPatch = newest?.Date;
    }

    static DateTime? ParseInstalledOn(string? s)
    {
        if (string.IsNullOrWhiteSpace(s)) return null;
        s = s.Trim();
        DateTime d;
        bool ok = DateTime.TryParse(s, CultureInfo.InvariantCulture, DateTimeStyles.None, out d)
               || DateTime.TryParse(s, CultureInfo.CurrentCulture, DateTimeStyles.None, out d);
        if (!ok && s.StartsWith("0x", StringComparison.OrdinalIgnoreCase)
            && long.TryParse(s.Substring(2), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out long ft))
        {
            try { d = DateTime.FromFileTimeUtc(ft); ok = true; } catch { }
        }
        if (!ok || d.Year < 2000 || d > DateTime.Now.AddDays(2)) return null;
        return d;
    }

    // Pending reboot via the StdRegProv WMI class (works with explicit credentials, unlike remote registry).
    static (bool? Pending, string Reasons) ReadReboot(string host, ConnectionOptions options)
    {
        try
        {
            var scope = new ManagementScope($@"\\{host}\root\default", options);
            scope.Connect();
            using var reg = new ManagementClass(scope, new ManagementPath("StdRegProv"), null);
            var reasons = new List<string>();
            if (KeyExists(reg, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending")) reasons.Add("CBS");
            if (KeyExists(reg, @"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired")) reasons.Add("WindowsUpdate");
            bool pending = reasons.Count > 0;
            if (HasFileRenames(reg)) reasons.Add("PendingFileRename (info only)");
            return (pending, string.Join(", ", reasons));
        }
        catch (Exception) { return (null, "reboot state not readable"); }
    }

    static bool KeyExists(ManagementClass reg, string subKey)
    {
        using var p = reg.GetMethodParameters("EnumKey");
        p["hDefKey"] = HKLM;
        p["sSubKeyName"] = subKey;
        using var o = reg.InvokeMethod("EnumKey", p, null);
        return o["ReturnValue"] is { } rv && Convert.ToUInt32(rv) == 0;
    }

    static bool HasFileRenames(ManagementClass reg)
    {
        using var p = reg.GetMethodParameters("GetMultiStringValue");
        p["hDefKey"] = HKLM;
        p["sSubKeyName"] = @"SYSTEM\CurrentControlSet\Control\Session Manager";
        p["sValueName"] = "PendingFileRenameOperations";
        using var o = reg.InvokeMethod("GetMultiStringValue", p, null);
        return o["ReturnValue"] is { } rv && Convert.ToUInt32(rv) == 0 && o["sValue"] is string[] a && a.Length > 0;
    }

    static void Classify(Exception ex, ScanResult r)
    {
        var e = ex is AggregateException ae ? ae.GetBaseException() : ex;
        string msg = Short(e.Message);
        if (e is UnauthorizedAccessException
            || msg.Contains("Access is denied", StringComparison.OrdinalIgnoreCase)
            || (e is ManagementException me && me.ErrorCode == ManagementStatus.AccessDenied))
            r.Status = "Access denied";
        else if (e is COMException ce && ((uint)ce.HResult is 0x800706BA or 0x800706BE or 0x800706BF))
            r.Status = "RPC error";
        else
            r.Status = "Error";
        if (e is COMException c)
        {
            string? hint = RemoteWua.Hint((uint)c.HResult);
            if (hint != null) msg += " [" + hint + "]";
            else if ((uint)c.HResult != 0) msg += $" (0x{(uint)c.HResult:X8})";
        }
        r.Message = msg;
    }

    internal static string Short(string? s)
    {
        s = (s ?? "").Replace("\r", " ").Replace("\n", " ").Trim();
        return s.Length > 300 ? s.Substring(0, 300) : s;
    }
}

internal sealed class ScanBusyException : Exception
{
    internal ScanBusyException() : base("Another scan is already running against this inventory (for example a scheduled scan or a second WinPatch Monitor window). Wait for it to finish and try again.") { }
}

internal sealed record ScanTally(int Scanned, int Failed);

// Only one scan may write to an inventory at a time. A lock file next to inventory.db works across processes (GUI + Task Scheduler)
// and is released by Windows if a process dies. If the lock file cannot be created (permissions), scanning continues without it.
internal static class ScanLock
{
    internal static IDisposable? Acquire()
    {
        try
        {
            string path = System.IO.Path.Combine(System.IO.Path.GetDirectoryName(System.IO.Path.GetFullPath(Store.DbPath))!, "scan.lock");
            return new FileStream(path, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None, 1);
        }
        catch (IOException) { throw new ScanBusyException(); }
        catch (Exception ex) { DiagLog.Write("-", "scanlock", "Scan lock unavailable, continuing without it: " + ex.Message); return null; }
    }
}

internal static class ScanEngine
{
    // Scans devices with bounded parallelism. Each result is written to SQLite as soon as it completes.
    // Cancelling stops new hosts from starting; hosts already in flight finish (WMI calls cannot be aborted).
    internal static async Task<ScanTally> RunAsync(IReadOnlyList<Device> devices, ScanOptions opt, IProgress<ScanProgress>? progress, CancellationToken ct)
    {
        using var scanLock = ScanLock.Acquire();   // throws ScanBusyException when another scan is running
        int done = 0, failed = 0, total = devices.Count;
        using var gate = new SemaphoreSlim(Math.Clamp(opt.Concurrency, 1, 100));
        TimeSpan limit = opt.SoftwareOnly
            ? opt.HostTimeout
            : opt.UpdatesOnly
                ? opt.WuaTimeout + TimeSpan.FromSeconds(30)
                : opt.HostTimeout + (opt.IncludeWua ? opt.WuaTimeout : TimeSpan.Zero) + (opt.IncludeSoftware ? TimeSpan.FromMinutes(2) : TimeSpan.Zero);

        var tasks = devices.Select(async d =>
        {
            try { await gate.WaitAsync(ct).ConfigureAwait(false); }
            catch (OperationCanceledException) { return; }
            try
            {
                if (ct.IsCancellationRequested) return;
                ScanResult r;
                var work = Task.Run(() => opt.SoftwareOnly ? Scanner.ScanSoftwareOnly(d, opt) : opt.UpdatesOnly ? Scanner.ScanUpdates(d, opt) : Scanner.Scan(d, opt));
                try { r = await work.WaitAsync(limit, ct).ConfigureAwait(false); }
                catch (OperationCanceledException) { return; }
                catch (TimeoutException)
                {
                    r = new ScanResult { Status = "Timeout", Message = $"Scan exceeded {limit.TotalSeconds:0} s.", UpdatesStatus = opt.UpdatesOnly ? "Timeout" : "", UpdatesMessage = "Scan exceeded the time limit.", SoftwareStatus = opt.SoftwareOnly ? "Timeout" : "", SoftwareMessage = "Scan exceeded the time limit." };
                }
                try { if (opt.SoftwareOnly) Store.SaveSoftware(d.Host, r); else if (opt.UpdatesOnly) Store.SaveUpdates(d.Host, r); else Store.SaveResult(d.Host, r); }
                catch (Exception ex) { r = new ScanResult { Status = "Error", Message = "Could not save result: " + Scanner.Short(ex.Message) }; }
                int n = Interlocked.Increment(ref done);
                if (r.Status != "OK" || (r.UpdatesStatus.Length > 0 && r.UpdatesStatus != "OK") || (r.SoftwareStatus.Length > 0 && r.SoftwareStatus != "OK")) Interlocked.Increment(ref failed);
                progress?.Report(new ScanProgress(d.Host, r.Status, n, total));
            }
            finally { gate.Release(); }
        }).ToList();

        await Task.WhenAll(tasks).ConfigureAwait(false);
        return new ScanTally(done, failed);
    }
}

internal static class CsvExport
{
    static string Q(object? v)
    {
        string s = v is null or DBNull ? "" : Convert.ToString(v, CultureInfo.InvariantCulture) ?? "";
        if (s.Length > 0 && (s[0] is '=' or '+' or '-' or '@' or '\t' or '\r')) s = "'" + s;   // spreadsheet formula-injection guard
        return "\"" + s.Replace("\"", "\"\"") + "\"";
    }

    internal static void Write(string path, DataView view)
    {
        var t = view.Table!;
        var cols = t.Columns.Cast<DataColumn>().ToList();
        using var w = new StreamWriter(path, false, new UTF8Encoding(true));
        w.WriteLine(string.Join(",", cols.Select(c => Q(c.ColumnName))));
        foreach (DataRowView rv in view)
            w.WriteLine(string.Join(",", cols.Select(c => Q(rv[c.ColumnName]))));
    }
}

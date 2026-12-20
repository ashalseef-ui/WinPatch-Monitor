using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Management;
using System.Text.RegularExpressions;

namespace WinPatchMonitor;

// One installed application as shown in Programs and Features. Arch is no longer filled (kept only for database compatibility).
internal sealed record InstalledApp(
    string Name, string Version, string Publisher, string InstallDate, string InstallLocation,
    double SizeMb, string Arch, string Source, string Category, bool Microsoft);

// One Microsoft hotfix / security update installed on a device.
internal sealed record PatchRow(string Id, string Description, string InstalledOn, string InstalledBy);

// Extra host facts read in the same WMI session (cheap, helps patch planning and asset records).
internal sealed class HostFacts
{
    public string OsVersion = "", OsBuild = "", OsArch = "", Manufacturer = "", Model = "", Serial = "", BiosVersion = "";
    public string Cpu = "", LastUser = "", Domain = "", OsInstallDate = "";
    public double? RamGb, SystemDriveFreeGb, SystemDriveSizeGb;
    // Wider hardware inventory. The "Read" flags stay false when the WMI query failed, so a failed read never wipes the stored list.
    public List<DiskInfo> Disks = new(); public bool DisksRead;
    public List<NicInfo> Nics = new(); public bool NicsRead;
}

// Kind = "Physical" (Win32_DiskDrive) or "Volume" (fixed local drive letter, Win32_LogicalDisk).
internal sealed record DiskInfo(string Kind, string Name, string Detail, double? SizeGb, double? FreeGb, string Serial);
// One IP-enabled network adapter.
internal sealed record NicInfo(string Name, string Mac, string Ips, string Gateway, string Dns, bool Dhcp);

internal static class SoftwareScanner
{
    const uint HKLM = 0x80000002;
    [ThreadStatic] static int calls;
    internal static int LastCalls => calls;   // WMI calls made by the last Read on this thread, logged to help tune scan time
    const string UninstallPath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
    const string UninstallPath32 = @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall";

    // StdRegProv with an explicit provider architecture, so one call path reads both registry views on a 64-bit target.
    static ManagementClass Reg(string host, ConnectionOptions opt, int arch)
    {
        var ctx = new ManagementNamedValueCollection();
        ctx.Add("__ProviderArchitecture", arch);
        ctx.Add("__RequiredArchitecture", true);
        var scope = new ManagementScope($@"\\{host}\root\default", opt);
        scope.Connect();
        return new ManagementClass(scope, new ManagementPath("StdRegProv"), new ObjectGetOptions(ctx, TimeSpan.FromSeconds(30), false));
    }

    static string[] EnumKeys(ManagementClass reg, uint hive, string sub)
    {
        calls++;
        using var p = reg.GetMethodParameters("EnumKey");
        p["hDefKey"] = hive; p["sSubKeyName"] = sub;
        using var o = reg.InvokeMethod("EnumKey", p, null);
        return o["ReturnValue"] is { } rv && Convert.ToUInt32(rv) == 0 && o["sNames"] is string[] n ? n : Array.Empty<string>();
    }

    // REG_SZ first; many installers write REG_EXPAND_SZ for DisplayName / InstallLocation.
    static string Str(ManagementClass reg, uint hive, string sub, string name)
    {
        calls++;
        using (var p = reg.GetMethodParameters("GetStringValue"))
        {
            p["hDefKey"] = hive; p["sSubKeyName"] = sub; p["sValueName"] = name;
            using var o = reg.InvokeMethod("GetStringValue", p, null);
            if (o["ReturnValue"] is { } rv && Convert.ToUInt32(rv) == 0)
            {
                string s = (Convert.ToString(o["sValue"]) ?? "").Trim();
                if (s.Length > 0) return s;
            }
        }
        try
        {
            calls++;
            using var p = reg.GetMethodParameters("GetExpandedStringValue");
            p["hDefKey"] = hive; p["sSubKeyName"] = sub; p["sValueName"] = name;
            using var o = reg.InvokeMethod("GetExpandedStringValue", p, null);
            if (o["ReturnValue"] is { } rv && Convert.ToUInt32(rv) == 0)
                return (Convert.ToString(o["sValue"]) ?? "").Trim();
        }
        catch { /* older targets may lack GetExpandedStringValue */ }
        return "";
    }

    static long? Dw(ManagementClass reg, uint hive, string sub, string name)
    {
        calls++;
        using var p = reg.GetMethodParameters("GetDWORDValue");
        p["hDefKey"] = hive; p["sSubKeyName"] = sub; p["sValueName"] = name;
        using var o = reg.InvokeMethod("GetDWORDValue", p, null);
        return o["ReturnValue"] is { } rv && Convert.ToUInt32(rv) == 0 ? Convert.ToInt64(o["uValue"]) : null;
    }

    // Patches / hotfixes / updates are not applications. Shared by the scanner and the viewer.
    internal static readonly Regex PatchNameRx = new(
        @"Security Update|Cumulative Update|Quality Update|Servicing Stack|Malicious Software Removal|Definition Update|Security Intelligence|\bKB\d{6,}\b|Update for Microsoft|Update for Windows|Hotfix|Update Rollup",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);

    // Identity used to remove duplicates: product name without architecture tag, plus version.
    internal static string AppKey(string? name, string? version) => ProductKey(name).ToLowerInvariant() + "|" + (version ?? "").Trim().ToLowerInvariant();

    // Reads the applications listed in Programs and Features (machine-wide installs, 64-bit and 32-bit registry views).
    // Patches, hotfixes, system components and sub-components are skipped. The same product listed twice
    // (x64 + x86 entry, repeated keys) becomes one row. Nothing is installed or changed on the target.
    // Never uses Win32_Product (it triggers MSI repair checks).
    internal static List<InstalledApp> Read(string host, ConnectionOptions opt, bool is64BitOs)
    {
        calls = 0;
        var apps = new List<InstalledApp>();
        using var reg = Reg(host, opt, is64BitOs ? 64 : 32);

        void Collect(string path)
        {
            foreach (string key in EnumKeys(reg, HKLM, path))
            {
                string sub = path + "\\" + key;
                try
                {
                    string name = Str(reg, HKLM, sub, "DisplayName");
                    if (name.Length == 0) continue;
                    if (Regex.IsMatch(key, @"^KB\d+", RegexOptions.IgnoreCase) || PatchNameRx.IsMatch(name)) continue;
                    if (Dw(reg, HKLM, sub, "SystemComponent") == 1) continue;             // hidden from Programs and Features
                    if (Str(reg, HKLM, sub, "ParentKeyName").Length > 0) continue;        // update / add-on of another product
                    string release = Str(reg, HKLM, sub, "ReleaseType");
                    if (release is "Update" or "Hotfix" or "Security Update" or "Update Rollup" or "ServicePack") continue;

                    string ver = Str(reg, HKLM, sub, "DisplayVersion");
                    string pub = Str(reg, HKLM, sub, "Publisher");
                    string date = NormalizeDate(Str(reg, HKLM, sub, "InstallDate"));
                    string loc = Str(reg, HKLM, sub, "InstallLocation").Trim().Trim('"');
                    long? kb = Dw(reg, HKLM, sub, "EstimatedSize");
                    double mb = kb == null ? 0 : Math.Round(kb.Value / 1024.0, 1);
                    apps.Add(new InstalledApp(name, ver, pub, date, loc, mb, "", "HKLM", Classify(name, pub), IsMicrosoft(name, pub)));
                }
                catch { /* one broken key must not hide the rest */ }
            }
        }

        Collect(UninstallPath);
        if (is64BitOs) Collect(UninstallPath32);   // the 64-bit provider reaches both views, so one connection is enough

        return apps
            .GroupBy(a => AppKey(a.Name, a.Version))
            .Select(g => g.OrderByDescending(a => a.InstallLocation.Length > 0).ThenBy(a => a.Name, StringComparer.OrdinalIgnoreCase).First())
            .OrderBy(a => a.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    static string NormalizeDate(string s)
    {
        s = (s ?? "").Trim();
        if (Regex.IsMatch(s, @"^\d{8}$") && DateTime.TryParseExact(s, "yyyyMMdd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var d) && d.Year >= 1995 && d <= DateTime.Today.AddDays(2))
            return d.ToString("yyyy-MM-dd");
        return "";
    }

    static bool Has(string s, string needle) => s.Contains(needle, StringComparison.OrdinalIgnoreCase);

    internal static bool IsMicrosoft(string name, string pub)
        => Has(pub, "Microsoft") || (pub.Length == 0 && (name.StartsWith("Microsoft", StringComparison.OrdinalIgnoreCase) || name.StartsWith("Windows ", StringComparison.OrdinalIgnoreCase) || Has(name, ".NET")));

    static Regex R(string pattern) => new Regex(pattern, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);

    // Category rules, first match wins. Name patterns use word boundaries so "Git" does not match "Digital" and "Java" does not match "JavaScript".
    // A rule matches when its name pattern matches the application name, or its publisher pattern matches the publisher.
    static readonly (string Cat, Regex? Name, Regex? Pub)[] Rules =
    {
        ("Runtime / redistributable", R(@"Visual C\+\+|Redistributable|\.NET\s*(Runtime|Desktop|Core|SDK|Framework|Host)|Windows Desktop Runtime|WebView2"), null),
        ("Java", R(@"\bJava\b|\bJRE\b|\bJDK\b|OpenJDK|Temurin|\bZulu\b"), null),
        ("Browser", R(@"\bChrome\b|\bFirefox\b|\bMicrosoft Edge\b|\bOpera\b|\bBrave\b|\bVivaldi\b"), null),
        ("PDF / Adobe", R(@"\bAdobe\b|\bAcrobat\b|\bFoxit\b|\bPDF\b"), null),
        ("Office", R(@"Microsoft (Office|365)|\bOffice (Professional|Standard|Home|365)|\bOutlook\b|LibreOffice|OpenOffice|Microsoft (Word|Excel|PowerPoint)\b"), null),
        ("Security / AV", R(@"SentinelOne|Sentinel Agent|Defender|Antivirus|Endpoint Security|McAfee|Symantec|Kaspersky|\bESET\b|CrowdStrike|Sophos|Trend Micro|Malwarebytes|Bitdefender"), null),
        ("Remote access", R(@"AnyDesk|TeamViewer|\bVNC\b|Splashtop|RustDesk|ScreenConnect|Ammyy|UltraViewer|LogMeIn|Remote Desktop"), null),
        ("Archiver", R(@"7-Zip|WinRAR|WinZip|PeaZip"), null),
        ("Virtualization", R(@"VMware|VirtualBox|Hyper-V"), null),
        ("Database", R(@"SQL Server|MySQL|PostgreSQL|Oracle Database|MariaDB"), null),
        ("Communication", R(@"\bZoom\b|\bTeams\b|\bSkype\b|WhatsApp|\bSlack\b"), null),
        ("Tools / dev", R(@"Notepad\+\+|Visual Studio|\bGit\b|\bPython\b|Node\.js|PuTTY|WinSCP|FileZilla"), null),
        ("Driver / hardware", R(@"\bDrivers?\b"), R(@"\bIntel\b|NVIDIA|Realtek|\bAMD\b|Advanced Micro|\bDell\b|HP Inc|Hewlett|Lenovo|Broadcom|Qualcomm|Synaptics|Logitech|\bCanon\b|\bEpson\b|\bBrother\b|Zebra")),
    };

    internal static string Classify(string name, string pub)
    {
        string n = name ?? "", p = pub ?? "";
        foreach (var (cat, nameRx, pubRx) in Rules)
            if ((nameRx != null && nameRx.IsMatch(n)) || (pubRx != null && pubRx.IsMatch(p))) return cat;
        return IsMicrosoft(n, p) ? "Microsoft" : "Other";
    }

    // Compares by the numbers inside the version text, so 10.2 > 9.9 and "8 Update 391" > "8 Update 99".
    // If every number is equal the plain text decides, so two different strings never compare as equal.
    internal static int CompareVersions(string? a, string? b)
    {
        var na = Nums(a); var nb = Nums(b);
        for (int i = 0; i < Math.Max(na.Count, nb.Count); i++)
        {
            long x = i < na.Count ? na[i] : 0, y = i < nb.Count ? nb[i] : 0;
            int c = x.CompareTo(y);
            if (c != 0) return c;
        }
        return string.Compare(a ?? "", b ?? "", StringComparison.OrdinalIgnoreCase);
    }
    static List<long> Nums(string? v)
        => Regex.Matches(v ?? "", @"\d+").Select(m => m.Value.Length > 18 ? long.MaxValue : long.Parse(m.Value, CultureInfo.InvariantCulture)).Take(8).ToList();

    // Product identity used to group versions of one product: the name without architecture tags and trailing version numbers.
    internal static string ProductKey(string? name)
    {
        string n = name ?? "";
        n = Regex.Replace(n, @"\s*\((x64|x86|64-bit|32-bit)[^)]*\)", "", RegexOptions.IgnoreCase);
        n = Regex.Replace(n, @"[\s\-]+v?\d+(\.\d+)+(\s.*)?$", "");
        n = Regex.Replace(n, @"\s+Update\s+\d+$", "", RegexOptions.IgnoreCase);
        n = Regex.Replace(n, @"\s+(x64|x86|64-bit|32-bit)$", "", RegexOptions.IgnoreCase);
        return n.Trim();
    }

    // Host facts. Each query is independent; a failure in one leaves its fields empty.
    internal static HostFacts ReadFacts(ManagementScope scope)
    {
        var f = new HostFacts();
        var factsWatch = System.Diagnostics.Stopwatch.StartNew();
        System.Management.EnumerationOptions Eo() => new() { Timeout = TimeSpan.FromSeconds(60), ReturnImmediately = false, Rewindable = false };
        void Q(string wql, Action<ManagementObject> read)
        {
            try
            {
                using var s = new ManagementObjectSearcher(scope, new ObjectQuery(wql), Eo());
                using var col = s.Get();
                foreach (ManagementObject mo in col) { using (mo) { read(mo); } break; }
            }
            catch { }
        }
        static string S(object? o) => (Convert.ToString(o) ?? "").Trim();
        Q("SELECT Version,BuildNumber,OSArchitecture,InstallDate FROM Win32_OperatingSystem", mo =>
        {
            f.OsVersion = S(mo["Version"]); f.OsBuild = S(mo["BuildNumber"]); f.OsArch = S(mo["OSArchitecture"]);
            try { if (mo["InstallDate"] is string d && d.Length > 0) f.OsInstallDate = ManagementDateTimeConverter.ToDateTime(d).ToString("yyyy-MM-dd"); } catch { }
        });
        Q("SELECT Manufacturer,Model,TotalPhysicalMemory,UserName,Domain FROM Win32_ComputerSystem", mo =>
        {
            f.Manufacturer = S(mo["Manufacturer"]); f.Model = S(mo["Model"]); f.LastUser = S(mo["UserName"]); f.Domain = S(mo["Domain"]);
            if (mo["TotalPhysicalMemory"] != null && double.TryParse(S(mo["TotalPhysicalMemory"]), NumberStyles.Any, CultureInfo.InvariantCulture, out var b)) f.RamGb = Math.Round(b / 1073741824.0, 1);
        });
        Q("SELECT SerialNumber,SMBIOSBIOSVersion FROM Win32_BIOS", mo => { f.Serial = S(mo["SerialNumber"]); f.BiosVersion = S(mo["SMBIOSBIOSVersion"]); });
        Q("SELECT Name FROM Win32_Processor", mo => f.Cpu = Regex.Replace(S(mo["Name"]), @"\s+", " "));
        Q("SELECT Size,FreeSpace FROM Win32_LogicalDisk WHERE DeviceID='C:'", mo =>
        {
            if (double.TryParse(S(mo["Size"]), NumberStyles.Any, CultureInfo.InvariantCulture, out var sz)) f.SystemDriveSizeGb = Math.Round(sz / 1073741824.0, 0);
            if (double.TryParse(S(mo["FreeSpace"]), NumberStyles.Any, CultureInfo.InvariantCulture, out var fr)) f.SystemDriveFreeGb = Math.Round(fr / 1073741824.0, 1);
        });
        // All fixed volumes and all physical disks (the single-row Q above only keeps the first row).
        // The extra inventory queries are optional: short timeout each, and skipped entirely when the host is already slow,
        // so they can never push a scan past its time limit.
        void QAll(string wql, Action<ManagementObject> read, Action ok)
        {
            if (factsWatch.Elapsed > TimeSpan.FromSeconds(45)) return;
            try
            {
                using var s = new ManagementObjectSearcher(scope, new ObjectQuery(wql), new System.Management.EnumerationOptions { Timeout = TimeSpan.FromSeconds(15), ReturnImmediately = false, Rewindable = false });
                using var col = s.Get();
                foreach (ManagementObject mo in col) { using (mo) { read(mo); } }
                ok();
            }
            catch { }
        }
        static double? Gb(object? o, int digits) => double.TryParse(Convert.ToString(o), NumberStyles.Any, CultureInfo.InvariantCulture, out var v) ? Math.Round(v / 1073741824.0, digits) : null;
        static string Join(object? o) => o is string[] a ? string.Join(", ", a.Where(x => !string.IsNullOrWhiteSpace(x))) : "";
        var volumes = new List<DiskInfo>(); var physical = new List<DiskInfo>();
        QAll("SELECT DeviceID,VolumeName,FileSystem,Size,FreeSpace FROM Win32_LogicalDisk WHERE DriveType=3",
            mo => volumes.Add(new DiskInfo("Volume", S(mo["DeviceID"]), (S(mo["VolumeName"]) + " " + S(mo["FileSystem"])).Trim(), Gb(mo["Size"], 0), Gb(mo["FreeSpace"], 1), "")),
            () => { });
        bool physOk = false;
        QAll("SELECT Model,SerialNumber,Size,MediaType,InterfaceType FROM Win32_DiskDrive",
            mo => physical.Add(new DiskInfo("Physical", S(mo["Model"]), (S(mo["MediaType"]) + " " + S(mo["InterfaceType"])).Trim(), Gb(mo["Size"], 0), null, S(mo["SerialNumber"]))),
            () => physOk = true);
        if (volumes.Count > 0 || physOk) { f.Disks.AddRange(physical); f.Disks.AddRange(volumes); f.DisksRead = true; }
        QAll("SELECT Description,MACAddress,IPAddress,DefaultIPGateway,DNSServerSearchOrder,DHCPEnabled FROM Win32_NetworkAdapterConfiguration WHERE IPEnabled=TRUE",
            mo => f.Nics.Add(new NicInfo(S(mo["Description"]), S(mo["MACAddress"]), Join(mo["IPAddress"]), Join(mo["DefaultIPGateway"]), Join(mo["DNSServerSearchOrder"]), mo["DHCPEnabled"] is true)),
            () => f.NicsRead = true);
        return f;
    }
}

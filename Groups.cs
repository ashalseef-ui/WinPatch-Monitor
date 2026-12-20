using System;
using System.Collections.Generic;
using System.Data;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace WinPatchMonitor;

// One user rule in device-groups.json. A rule assigns Value to Dimension for every device where ALL given conditions match.
// Per dimension the first matching rule wins; a rule with no conditions is the default for that dimension.
//   Host    regex on the host name            Ou      regex on the AD path, e.g. "Radiology/Servers"
//   Os      regex on the OS name              Type    "Server" or "Workstation"
//   Subnet  comma separated CIDR list        Enabled false = ignored (the shipped examples are disabled)
internal sealed class GroupRule
{
    public string Dimension { get; set; } = "";
    public string Value { get; set; } = "";
    public string? Host { get; set; }
    public string? Ou { get; set; }
    public string? Os { get; set; }
    public string? Type { get; set; }
    public string? Subnet { get; set; }
    public bool Enabled { get; set; } = true;
}

internal sealed record DeviceFacts(string Host, string Os, string DeviceType, string Subnet, string Ip, string OuPath, string Department, string Compliance);

// Automatic device groups. Everything is derived at read time from data that is already collected (OS, adapters, AD location)
// plus the rules file, so nothing needs a hand-maintained device list: a new or moved device lands in the right group by itself.
internal static class DeviceGroups
{
    internal static string RulesPath => Path.Combine(Path.GetDirectoryName(Path.GetFullPath(Store.DbPath))!, "device-groups.json");
    internal static readonly string[] BuiltIn = { "Operating system", "Device type", "Network subnet", "Department (top-level OU)", "AD location (OU path)", "Compliance state" };

    const string DefaultJson = """
[
  // Rules are optional. Examples below are DISABLED (Enabled:false); copy one, set Enabled to true and adjust.
  // All conditions in a rule must match. First matching rule per dimension wins. Dimension names are free text.
  { "Dimension": "Business criticality", "Value": "Tier 1 - Critical", "Host": "^(dc|sql|pacs|his)", "Enabled": false },
  { "Dimension": "Business criticality", "Value": "Tier 1 - Critical", "Ou": "Radiology", "Type": "Server", "Enabled": false },
  { "Dimension": "Business criticality", "Value": "Tier 3 - Standard", "Enabled": false },
  { "Dimension": "Compliance scope", "Value": "In scope", "Subnet": "10.10.0.0/16, 10.20.5.0/24", "Enabled": false },
  { "Dimension": "Compliance scope", "Value": "Out of scope", "Enabled": false }
]
""";

    internal static List<GroupRule> LoadRules()
    {
        var opt = new JsonSerializerOptions { PropertyNameCaseInsensitive = true, ReadCommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true };
        try
        {
            if (!File.Exists(RulesPath)) { try { File.WriteAllText(RulesPath, DefaultJson); } catch { } }
            Store.HardenFile(RulesPath);
            string text = File.Exists(RulesPath) ? File.ReadAllText(RulesPath) : DefaultJson;
            return (JsonSerializer.Deserialize<List<GroupRule>>(text, opt) ?? new()).Where(r => r.Enabled && r.Dimension.Trim().Length > 0 && r.Value.Trim().Length > 0).ToList();
        }
        catch { return new List<GroupRule>(); }
    }

    // ---- helpers ----
    static uint? ToUInt(string ip)
    {
        var p = ip.Split('.');
        if (p.Length != 4) return null;
        uint v = 0;
        foreach (var part in p) { if (!byte.TryParse(part, out var b)) return null; v = (v << 8) | b; }
        return v;
    }

    internal static bool InCidr(string ip, string cidr)
    {
        var parts = cidr.Trim().Split('/');
        var net = ToUInt(parts[0].Trim()); var host = ToUInt(ip);
        if (net == null || host == null) return false;
        int bits = parts.Length > 1 && int.TryParse(parts[1], out var b) && b is >= 0 and <= 32 ? b : 32;
        uint mask = bits == 0 ? 0 : uint.MaxValue << (32 - bits);
        return (net.Value & mask) == (host.Value & mask);
    }

    // The address used for subnet grouping: first private-looking IPv4 that is not link-local.
    static string PickIpv4(IEnumerable<string>? ips)
    {
        var v4 = (ips ?? Array.Empty<string>()).Where(i => ToUInt(i) != null && !i.StartsWith("169.254.") && !i.StartsWith("127.")).ToList();
        return v4.FirstOrDefault() ?? "";
    }

    static string Unesc(string s) => Regex.Replace(s, @"\\(.)", "$1");

    internal static (string Path, string Dept) ParseOu(string? dn)
    {
        if (string.IsNullOrWhiteSpace(dn)) return ("(unknown - run AD discovery)", "(unknown - run AD discovery)");
        var ous = Regex.Split(dn, @"(?<!\\),").Select(x => x.Trim()).Where(x => x.StartsWith("OU=", StringComparison.OrdinalIgnoreCase)).Select(x => Unesc(x.Substring(3))).ToList();
        if (ous.Count == 0) return ("(no OU: default container)", "(no OU: default container)");
        ous.Reverse();   // root-most first
        return (string.Join("/", ous), ous[0]);
    }

    static bool Rx(string? pattern, string input)
    {
        if (string.IsNullOrWhiteSpace(pattern)) return true;
        try { return Regex.IsMatch(input, pattern, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(200)); } catch { return false; }
    }

    static bool Matches(GroupRule r, DeviceFacts f)
    {
        if (!Rx(r.Host, f.Host) || !Rx(r.Ou, f.OuPath) || !Rx(r.Os, f.Os)) return false;
        if (!string.IsNullOrWhiteSpace(r.Type) && !string.Equals(r.Type.Trim(), f.DeviceType, StringComparison.OrdinalIgnoreCase)) return false;
        if (!string.IsNullOrWhiteSpace(r.Subnet))
            if (f.Ip.Length == 0 || !r.Subnet.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries).Any(c => InCidr(f.Ip, c))) return false;
        return true;
    }

    internal sealed record Result(List<string> Dimensions, Dictionary<string, Dictionary<string, string>> ByHost, List<DeviceFacts> Devices);

    // grid = Store.LoadGrid(...). Returns, per host, its group in every dimension.
    internal static Result Assign(DataTable grid)
    {
        var ouMap = Store.LoadOu(); var ipMap = Store.LoadHostIps(); var rules = LoadRules();
        string F(DataRow r, string c) => r[c] is DBNull ? "" : Convert.ToString(r[c]) ?? "";
        var devices = new List<DeviceFacts>();
        foreach (DataRow r in grid.Rows)
        {
            string host = F(r, "Host");
            string os = Regex.Replace(F(r, "OS"), @"^\s*Microsoft\s+", "", RegexOptions.IgnoreCase).Trim();
            string type = os.Length == 0 ? "Unknown" : os.Contains("Server", StringComparison.OrdinalIgnoreCase) ? "Server" : "Workstation";
            ipMap.TryGetValue(host, out var ips);
            string ip = PickIpv4(ips);
            string subnet = ip.Length == 0 ? "(unknown - needs a hardware scan)" : string.Join(".", ip.Split('.').Take(3)) + ".0/24";
            ouMap.TryGetValue(host, out var dn);
            var (path, dept) = ParseOu(dn);
            devices.Add(new DeviceFacts(host, os.Length == 0 ? "(not scanned yet)" : os, type, subnet, ip, path, dept, F(r, "Compliance")));
        }

        var dims = new List<string>(BuiltIn);
        foreach (var r in rules) if (!dims.Contains(r.Dimension.Trim(), StringComparer.OrdinalIgnoreCase)) dims.Add(r.Dimension.Trim());
        var byHost = new Dictionary<string, Dictionary<string, string>>(StringComparer.OrdinalIgnoreCase);
        foreach (var f in devices)
        {
            var m = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                ["Operating system"] = f.Os, ["Device type"] = f.DeviceType, ["Network subnet"] = f.Subnet,
                ["Department (top-level OU)"] = f.Department, ["AD location (OU path)"] = f.OuPath, ["Compliance state"] = f.Compliance
            };
            foreach (var dim in dims.Skip(BuiltIn.Length))
            {
                var hit = rules.FirstOrDefault(r => string.Equals(r.Dimension.Trim(), dim, StringComparison.OrdinalIgnoreCase) && Matches(r, f));
                m[dim] = hit?.Value.Trim() ?? "Unassigned";
            }
            byHost[f.Host] = m;
        }
        return new Result(dims, byHost, devices);
    }
}

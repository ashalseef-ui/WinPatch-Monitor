using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

namespace WinPatchMonitor;

// One vendor source for the newest version of an application.
//   Name    regex matched against the installed application name
//   Type    github (Url = owner/repo) | json (Url + Path) | regex (Url + Pattern, group 1) | text (Url, first version number in the body)
//   Path    for json: dotted path such as "versions[0].version" or "LATEST_FIREFOX_VERSION"
internal sealed class Feed
{
    public string Name { get; set; } = "";
    public string Type { get; set; } = "";
    public string Url { get; set; } = "";
    public string? Path { get; set; }
    public string? Pattern { get; set; }
}

internal sealed record OutdatedApp(string Host, InstalledApp A, string Latest, string Source);

// Newest-version catalog. The list lives in latest-versions.json next to inventory.db and can be edited freely
// (add a feed for any application). "Check latest versions" downloads from the vendor sites on THIS computer;
// the scanned servers never need internet access. Results are cached in the database.
internal static class LatestVersions
{
    static string CatalogPath => System.IO.Path.Combine(System.IO.Path.GetDirectoryName(System.IO.Path.GetFullPath(Store.DbPath))!, "latest-versions.json");

    const string DefaultJson = """
[
  { "Name": "^Google Chrome$", "Type": "json", "Url": "https://versionhistory.googleapis.com/v1/chrome/platforms/win64/channels/stable/versions?pageSize=1", "Path": "versions[0].version" },
  { "Name": "Firefox ESR", "Type": "json", "Url": "https://product-details.mozilla.org/1.0/firefox_versions.json", "Path": "FIREFOX_ESR" },
  { "Name": "^Mozilla Firefox(?!.*ESR)", "Type": "json", "Url": "https://product-details.mozilla.org/1.0/firefox_versions.json", "Path": "LATEST_FIREFOX_VERSION" },
  { "Name": "^Mozilla Thunderbird", "Type": "json", "Url": "https://product-details.mozilla.org/1.0/thunderbird_versions.json", "Path": "LATEST_THUNDERBIRD_VERSION" },
  { "Name": "^7-Zip", "Type": "github", "Url": "ip7z/7zip" },
  { "Name": "^Notepad\\+\\+", "Type": "github", "Url": "notepad-plus-plus/notepad-plus-plus" },
  { "Name": "^Git$|^Git version", "Type": "github", "Url": "git-for-windows/git" },
  { "Name": "^WinMerge", "Type": "github", "Url": "WinMerge/winmerge" },
  { "Name": "^ShareX", "Type": "github", "Url": "ShareX/ShareX" },
  { "Name": "^Microsoft Visual Studio Code", "Type": "json", "Url": "https://update.code.visualstudio.com/api/releases/stable", "Path": "[0]" },
  { "Name": "^PuTTY", "Type": "regex", "Url": "https://www.chiark.greenend.org.uk/~sgtatham/putty/latest.html", "Pattern": "latest release \\(([\\d.]+)\\)" },
  { "Name": "^VLC media player", "Type": "regex", "Url": "https://get.videolan.org/vlc/last/win64/", "Pattern": "vlc-([\\d.]+)-win64\\.exe" },
  { "Name": "VirtualBox", "Type": "text", "Url": "https://download.virtualbox.org/virtualbox/LATEST.TXT" },
  { "Name": "^Microsoft Edge( WebView2 Runtime)?$", "Type": "json", "Url": "https://edgeupdates.microsoft.com/api/products", "Path": "[Product=Stable].Releases[Platform=Windows][Architecture=x64].ProductVersion" },
  { "Name": "^OBS Studio", "Type": "github", "Url": "obsproject/obs-studio" },
  { "Name": "^Audacity", "Type": "github", "Url": "audacity/audacity" },
  { "Name": "^Greenshot", "Type": "github", "Url": "greenshot/greenshot" },
  { "Name": "^KeePassXC", "Type": "github", "Url": "keepassxreboot/keepassxc" },
  { "Name": "^qBittorrent", "Type": "github", "Url": "qbittorrent/qBittorrent" },
  { "Name": "^Rufus", "Type": "github", "Url": "pbatard/rufus" },
  { "Name": "^PowerToys", "Type": "github", "Url": "microsoft/PowerToys" },
  { "Name": "^VeraCrypt", "Type": "github", "Url": "veracrypt/VeraCrypt" }
]
""";

    internal static List<Feed> LoadCatalog()
    {
        var opt = new JsonSerializerOptions { PropertyNameCaseInsensitive = true, ReadCommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true };
        try
        {
            var defaults = JsonSerializer.Deserialize<List<Feed>>(DefaultJson, opt) ?? new();
            if (!File.Exists(CatalogPath)) File.WriteAllText(CatalogPath, DefaultJson);
            Store.HardenFile(CatalogPath);   // the feed list decides which URLs the program downloads from, so it must not be editable by everyone
            var user = JsonSerializer.Deserialize<List<Feed>>(File.ReadAllText(CatalogPath), opt) ?? new();
            // Feeds added by a newer version of the program are appended to the user's file; the user's own lines are never changed.
            var missing = defaults.Where(d => !user.Any(u => string.Equals(u.Name, d.Name, StringComparison.Ordinal))).ToList();
            if (missing.Count > 0)
            {
                user.AddRange(missing);
                try { File.WriteAllText(CatalogPath, JsonSerializer.Serialize(user, new JsonSerializerOptions { WriteIndented = true })); } catch { }
            }
            return user;
        }
        catch { return JsonSerializer.Deserialize<List<Feed>>(DefaultJson, opt) ?? new(); }
    }

    internal static string CatalogFile => CatalogPath;

    static Regex? Rx(string p) { try { return new Regex(p, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant); } catch { return null; } }

    internal static Feed? Find(IEnumerable<Feed> feeds, string appName)
        => feeds.FirstOrDefault(f => f.Name.Length > 0 && Rx(f.Name)?.IsMatch(appName ?? "") == true);

    static string Extract(string s)
    {
        var m = Regex.Match(s ?? "", @"\d+(\.\d+)+");
        if (m.Success) return m.Value;
        m = Regex.Match(s ?? "", @"\d+");
        return m.Success ? m.Value : "";
    }

    // Path: dotted names, each optionally followed by [n] (array index) or [key=value] (first array item whose property equals value).
    static string FromJson(string json, string? path)
    {
        using var doc = JsonDocument.Parse(json);
        JsonElement cur = doc.RootElement;
        foreach (string part in (path ?? "").Split('.', StringSplitOptions.RemoveEmptyEntries))
        {
            string name = part;
            int b = part.IndexOf('[');
            if (b >= 0) name = part[..b];
            if (name.Length > 0) cur = cur.GetProperty(name);
            if (b < 0) continue;
            foreach (Match m in Regex.Matches(part[b..], @"\[([^\]=]+)(?:=([^\]]*))?\]"))
            {
                if (!m.Groups[2].Success) { cur = cur[int.Parse(m.Groups[1].Value)]; continue; }
                string key = m.Groups[1].Value, want = m.Groups[2].Value;
                bool found = false;
                foreach (var item in cur.EnumerateArray())
                    if (item.TryGetProperty(key, out var pv) && string.Equals(pv.ToString(), want, StringComparison.OrdinalIgnoreCase)) { cur = item; found = true; break; }
                if (!found) throw new InvalidOperationException($"No item with {key}={want}.");
            }
        }
        return cur.ValueKind == JsonValueKind.String ? cur.GetString() ?? "" : cur.ToString();
    }

    static async Task<string> FetchOne(HttpClient http, Feed f, CancellationToken ct)
    {
        string raw = f.Type.ToLowerInvariant() switch
        {
            "github" => FromJson(await http.GetStringAsync($"https://api.github.com/repos/{f.Url}/releases/latest", ct), "tag_name"),
            "json" => FromJson(await http.GetStringAsync(f.Url, ct), f.Path),
            "regex" => Regex.Match(await http.GetStringAsync(f.Url, ct), f.Pattern ?? "(\\d+(?:\\.\\d+)+)") is { Success: true } m ? m.Groups[Math.Min(1, m.Groups.Count - 1)].Value : "",
            "text" => await http.GetStringAsync(f.Url, ct),
            _ => throw new InvalidOperationException("Unknown feed type: " + f.Type)
        };
        string v = Extract(raw);
        if (v.Length == 0) throw new InvalidOperationException("No version number found in the response.");
        return v;
    }

    // Downloads the newest version for every feed (in parallel) and stores the results. Never throws.
    internal static async Task<List<string>> RefreshAsync(CancellationToken ct)
    {
        var feeds = LoadCatalog();
        var errors = new List<string>();
        using var http = new HttpClient(NetDefaults.Handler()) { Timeout = TimeSpan.FromSeconds(25) };
        http.DefaultRequestHeaders.UserAgent.ParseAdd("WinPatchMonitor/1.0");
        http.DefaultRequestHeaders.Accept.ParseAdd("application/json, text/plain, text/html, */*");
        var results = new List<(string Name, string Ver, string Err)>();
        using var gate = new SemaphoreSlim(6);
        await Task.WhenAll(feeds.Select(async f =>
        {
            await gate.WaitAsync(ct);
            try
            {
                string v = await FetchOne(http, f, ct);
                lock (results) results.Add((f.Name, v, ""));
            }
            catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
            {
                lock (results) results.Add((f.Name, "", ex.Message));
            }
            finally { gate.Release(); }
        }));
        Store.SaveLatest(results);
        foreach (var r in results.Where(r => r.Err.Length > 0)) errors.Add(r.Name + ": " + r.Err);
        return errors;
    }
}

// Which installed applications are older than the newest known version.
//   Vendor feed  : the application matches a catalog feed that has been downloaded
//   Newest on fleet : no feed, so the newest version found on any scanned device is used
internal static class Outdated
{
    internal static List<OutdatedApp> Find(IEnumerable<(string Host, InstalledApp A)> rows)
    {
        var list = rows.ToList();
        var feeds = LatestVersions.LoadCatalog();
        var cached = Store.LoadLatest();
        var fleetNewest = list.GroupBy(r => SoftwareScanner.ProductKey(r.A.Name), StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.Select(x => x.A.Version ?? "").OrderByDescending(v => v, Comparer<string>.Create(SoftwareScanner.CompareVersions)).First(), StringComparer.OrdinalIgnoreCase);
        var result = new List<OutdatedApp>();
        foreach (var (host, a) in list)
        {
            if (string.IsNullOrWhiteSpace(a.Version)) continue;
            string latest, source;
            var feed = LatestVersions.Find(feeds, a.Name);
            if (feed != null && cached.TryGetValue(feed.Name, out var c) && c.Version.Length > 0) { latest = c.Version; source = "Vendor feed (" + c.Checked + ")"; }
            else if (fleetNewest.TryGetValue(SoftwareScanner.ProductKey(a.Name), out var fv)) { latest = fv; source = "Newest on fleet"; }
            else continue;
            if (SoftwareScanner.CompareVersions(a.Version, latest) < 0) result.Add(new OutdatedApp(host, a, latest, source));
        }
        return result;
    }
}

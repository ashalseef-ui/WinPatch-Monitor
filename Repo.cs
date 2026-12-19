using System;
using System.Collections.Generic;
using System.Data;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Data.Sqlite;

namespace WinPatchMonitor;

internal sealed record RepoFile(string Path, string Kb, string Arch, string OsKey, long Size, string Sha256, string AddedUtc, string VerifiedUtc, string Signature);
internal sealed record ImportItem(string Name, string QuarantinePath, string Status, string Subject, string Sha256);
internal sealed record MissingRow(string Host, string Kb, string Title, string Classification, string Severity, string Released, long SizeBytes, string OsKey, string Arch);

// Maps a device's OS version/build to the repository folder that holds its updates.
// Several products share one servicing line (for example Server 2016 and Windows 10 1607), so one folder serves both.
internal static class OsMap
{
    internal static readonly string[] NonOsKeys = { "ThirdParty", "Office", "Tools" };
    internal static readonly string[] KnownKeys =
    {
        "6.0-WS2008", "6.1-WS2008R2-Win7", "6.2-WS2012", "6.3-WS2012R2-Win8.1",
        "14393-WS2016-Win10-1607", "17763-WS2019-Win10-1809", "19041-Win10", "20348-WS2022",
        "22000-Win11-21H2", "22621-Win11-22H2-23H2", "26100-Win11-24H2-25H2-WS2025",
        "ThirdParty", "Office", "Tools"
    };

    internal static string Key(string? version, string? build)
    {
        var parts = (version ?? "").Split('.');
        if (parts.Length < 2 || !int.TryParse(parts[0], out int major) || !int.TryParse(parts[1], out int minor)) return "unknown";
        if (major == 6)
            return minor switch { 0 => "6.0-WS2008", 1 => "6.1-WS2008R2-Win7", 2 => "6.2-WS2012", 3 => "6.3-WS2012R2-Win8.1", _ => "unknown" };
        if (major != 10) return "unknown";
        int b = 0;
        if (!int.TryParse(build, out b) && parts.Length > 2) int.TryParse(parts[2], out b);
        return b switch
        {
            14393 => "14393-WS2016-Win10-1607",
            17763 => "17763-WS2019-Win10-1809",
            >= 19041 and <= 19045 => "19041-Win10",
            20348 => "20348-WS2022",
            22000 => "22000-Win11-21H2",
            22621 or 22631 => "22621-Win11-22H2-23H2",
            >= 26100 => "26100-Win11-24H2-25H2-WS2025",
            0 => "unknown",
            _ => "10.0-" + b
        };
    }

    internal static string ArchOfDevice(string? osArch)
    {
        string a = (osArch ?? "").ToLowerInvariant();
        if (a.Contains("arm")) return "arm64";
        if (a.Contains("64")) return "x64";
        if (a.Contains("32")) return "x86";
        return "";
    }
}

internal static class Repo
{
    internal const string RootSetting = "repo_root";
    static readonly string[] Exts = { ".msu", ".cab", ".msi", ".msp", ".exe" };

    internal static string? Root => Store.GetSetting(RootSetting, "") is { Length: > 0 } r ? r : null;

    static void Add(SqliteCommand cmd, string name, object? value) => cmd.Parameters.AddWithValue(name, value ?? DBNull.Value);

    internal static void EnsureTable()
    {
        using var c = Store.Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = "CREATE TABLE IF NOT EXISTS repo_files (path TEXT PRIMARY KEY COLLATE NOCASE, kb TEXT, arch TEXT, os_key TEXT, size_bytes INTEGER, mtime_ticks INTEGER, sha256 TEXT, added_utc TEXT, verified_utc TEXT, signature TEXT)";
        cmd.ExecuteNonQuery();
    }

    // Catalog file names look like windows10.0-kb5034441-x64_<hash>.msu
    internal static string KbOf(string name) { var m = Regex.Match(name, @"kb(\d{6,8})", RegexOptions.IgnoreCase); return m.Success ? m.Groups[1].Value : ""; }
    internal static string ArchOf(string name)
    {
        string n = name.ToLowerInvariant();
        if (n.Contains("arm64")) return "arm64";
        if (Regex.IsMatch(n, @"(^|[-_.])(x64|amd64)([-_.]|$)")) return "x64";
        if (Regex.IsMatch(n, @"(^|[-_.])x86([-_.]|$)")) return "x86";
        return "";
    }
    internal static string OsKeyFromPath(string root, string path)
    {
        var rel = System.IO.Path.GetRelativePath(root, path).Split(System.IO.Path.DirectorySeparatorChar);
        if (rel.Length >= 3 && rel[0].Equals("Windows", StringComparison.OrdinalIgnoreCase)) return rel[1];
        if (rel.Length >= 2) return rel[0];
        return "";
    }

    static string Sha256Of(string path) { using var s = File.OpenRead(path); return Convert.ToHexString(SHA256.HashData(s)); }

    // Reject paths that resolve outside the repository root (symlink / .. escapes).
    internal static bool IsUnderRoot(string root, string path)
    {
        try
        {
            string r = System.IO.Path.GetFullPath(root).TrimEnd(System.IO.Path.DirectorySeparatorChar, System.IO.Path.AltDirectorySeparatorChar);
            string p = System.IO.Path.GetFullPath(path);
            if (string.Equals(p, r, StringComparison.OrdinalIgnoreCase)) return true;
            string prefix = r + System.IO.Path.DirectorySeparatorChar;
            return p.StartsWith(prefix, StringComparison.OrdinalIgnoreCase);
        }
        catch { return false; }
    }

    static string RequireUnderRoot(string root, string path)
    {
        if (!IsUnderRoot(root, path))
            throw new InvalidOperationException("Path is outside the repository root: " + path);
        return System.IO.Path.GetFullPath(path);
    }

    static IEnumerable<string> EnumerateRepoFiles(string root)
    {
        string rootFull = System.IO.Path.GetFullPath(root);
        var opt = new System.IO.EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true };
        foreach (var f in Directory.EnumerateFiles(rootFull, "*", opt))
        {
            if (!IsUnderRoot(rootFull, f)) continue;
            if (!Exts.Contains(System.IO.Path.GetExtension(f), StringComparer.OrdinalIgnoreCase)) continue;
            string rel = System.IO.Path.GetRelativePath(rootFull, f);
            if (rel.StartsWith("_Quarantine" + System.IO.Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase) || rel.StartsWith("Manifest" + System.IO.Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase)) continue;
            yield return f;
        }
    }

    internal static List<RepoFile> LoadFiles()
    {
        var list = new List<RepoFile>();
        using var c = Store.Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT path,kb,arch,os_key,size_bytes,sha256,added_utc,verified_utc,signature FROM repo_files ORDER BY os_key, path";
        using var r = cmd.ExecuteReader();
        string S(int i) => r.IsDBNull(i) ? "" : r.GetString(i);
        while (r.Read()) list.Add(new RepoFile(S(0), S(1), S(2), S(3), r.IsDBNull(4) ? 0 : r.GetInt64(4), S(5), S(6), S(7), S(8)));
        return list;
    }

    static void Upsert(SqliteConnection c, SqliteTransaction? tx, RepoFile f, long ticks)
    {
        using var cmd = c.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = @"INSERT INTO repo_files(path,kb,arch,os_key,size_bytes,mtime_ticks,sha256,added_utc,verified_utc,signature) VALUES($p,$k,$a,$o,$s,$t,$h,$ad,$v,$sg)
ON CONFLICT(path) DO UPDATE SET kb=excluded.kb, arch=excluded.arch, os_key=excluded.os_key, size_bytes=excluded.size_bytes, mtime_ticks=excluded.mtime_ticks, sha256=excluded.sha256, verified_utc=excluded.verified_utc,
 signature=CASE WHEN excluded.signature <> '' THEN excluded.signature ELSE repo_files.signature END";
        Add(cmd, "$p", f.Path); Add(cmd, "$k", f.Kb); Add(cmd, "$a", f.Arch); Add(cmd, "$o", f.OsKey); Add(cmd, "$s", f.Size); Add(cmd, "$t", ticks);
        Add(cmd, "$h", f.Sha256); Add(cmd, "$ad", f.AddedUtc); Add(cmd, "$v", f.VerifiedUtc); Add(cmd, "$sg", f.Signature);
        cmd.ExecuteNonQuery();
    }

    // Walks the repository folder. Only new or changed files are hashed, files that disappeared are dropped from the index.
    internal static (int Added, int Changed, int Removed) Reindex(string root, IProgress<string>? progress, CancellationToken ct)
    {
        EnsureTable();
        var known = new Dictionary<string, (long Size, long Ticks, string Sha256)>(StringComparer.OrdinalIgnoreCase);
        using (var c0 = Store.Open())
        using (var cmd0 = c0.CreateCommand())
        {
            cmd0.CommandText = "SELECT path,size_bytes,mtime_ticks,sha256 FROM repo_files";
            using var r0 = cmd0.ExecuteReader();
            while (r0.Read()) known[r0.GetString(0)] = (r0.IsDBNull(1) ? 0 : r0.GetInt64(1), r0.IsDBNull(2) ? 0 : r0.GetInt64(2), r0.IsDBNull(3) ? "" : r0.GetString(3));
        }

        var onDisk = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var fresh = new List<(RepoFile F, long Ticks)>();
        int added = 0, changed = 0;
        string now = DateTime.UtcNow.ToString("yyyy-MM-dd HH:mm:ss");
        foreach (var path in EnumerateRepoFiles(root))
        {
            ct.ThrowIfCancellationRequested();
            onDisk.Add(path);
            try
            {
                var fi = new FileInfo(path);
                long ticks = fi.LastWriteTimeUtc.Ticks;
                bool isKnown = known.TryGetValue(path, out var k);
                progress?.Report("Hashing " + fi.Name + " ...");
                string name = fi.Name;
                string sha256 = Sha256Of(path);
                bool unchanged = isKnown && k.Size == fi.Length && k.Ticks == ticks && string.Equals(k.Sha256, sha256, StringComparison.OrdinalIgnoreCase);
                if (unchanged) continue;
                fresh.Add((new RepoFile(path, KbOf(name), ArchOf(name), OsKeyFromPath(root, path), fi.Length, sha256, now, now, ""), ticks));
                if (isKnown) changed++; else added++;
            }
            catch (Exception ex)
            {
                if (!File.Exists(path)) onDisk.Remove(path);
                progress?.Report("Could not inspect " + System.IO.Path.GetFileName(path) + ": " + ex.Message);
                continue;
            }
        }

        if (fresh.Count > 0)
        {
            progress?.Report("Checking digital signatures of " + fresh.Count + " new file(s) ...");
            var sigs = CheckSignatures(fresh.Select(x => x.F.Path), progress);
            for (int i = 0; i < fresh.Count; i++)
                if (sigs.TryGetValue(fresh[i].F.Path, out var sg)) fresh[i] = (fresh[i].F with { Signature = SigText(sg.Status, sg.Subject) }, fresh[i].Ticks);
        }

        int removed = 0;
        using (var c = Store.Open())
        using (var tx = c.BeginTransaction())
        {
            foreach (var (f, ticks) in fresh) Upsert(c, tx, f, ticks);
            foreach (var gone in known.Keys.Where(p => !onDisk.Contains(p)).ToList())
            {
                using var del = c.CreateCommand();
                del.Transaction = tx;
                del.CommandText = "DELETE FROM repo_files WHERE path=$p";
                Add(del, "$p", gone);
                del.ExecuteNonQuery();
                removed++;
            }
            tx.Commit();
        }
        WriteManifest(root);
        return (added, changed, removed);
    }

    static string SigText(string status, string subject) => subject.Length > 0 ? status + " | " + (subject.Length > 70 ? subject.Substring(0, 70) : subject) : status;

    // Re-hashes every indexed file and compares with the hash recorded when it entered the repository.
    internal static List<string> VerifyAll(IProgress<string>? progress, CancellationToken ct)
    {
        var problems = new List<string>();
        var files = LoadFiles();
        string now = DateTime.UtcNow.ToString("yyyy-MM-dd HH:mm:ss");
        var ok = new List<string>();
        int n = 0;
        foreach (var f in files)
        {
            ct.ThrowIfCancellationRequested();
            progress?.Report($"Verifying {++n}/{files.Count}: {System.IO.Path.GetFileName(f.Path)}");
            if (!File.Exists(f.Path)) { problems.Add("MISSING      " + f.Path); continue; }
            if (!string.Equals(Sha256Of(f.Path), f.Sha256, StringComparison.OrdinalIgnoreCase)) { problems.Add("HASH CHANGED " + f.Path); continue; }
            ok.Add(f.Path);
        }
        using var c = Store.Open();
        using var tx = c.BeginTransaction();
        foreach (var p in ok)
        {
            using var cmd = c.CreateCommand();
            cmd.Transaction = tx;
            cmd.CommandText = "UPDATE repo_files SET verified_utc=$v WHERE path=$p";
            Add(cmd, "$v", now); Add(cmd, "$p", p);
            cmd.ExecuteNonQuery();
        }
        tx.Commit();
        return problems;
    }

    // Authenticode status through Windows PowerShell (one process for the whole batch). An empty or failed result is reported as "Not checked".
    internal static Dictionary<string, (string Status, string Subject)> CheckSignatures(IEnumerable<string> paths, IProgress<string>? progress = null)
    {
        var result = new Dictionary<string, (string Status, string Subject)>(StringComparer.OrdinalIgnoreCase);
        var list = paths.ToList();
        if (list.Count == 0) return result;
        const string script = "$ErrorActionPreference='SilentlyContinue'; foreach ($f in ($env:WPM_FILES -split '\\n')) { if ($f) { $s = Get-AuthenticodeSignature -LiteralPath $f; $sub = ''; if ($s.SignerCertificate) { $sub = $s.SignerCertificate.Subject }; Write-Output ($f + [char]9 + [string]$s.Status + [char]9 + $sub) } }";
        try
        {
            var psi = new ProcessStartInfo("powershell.exe") { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true, CreateNoWindow = true, StandardOutputEncoding = Encoding.UTF8 };
            foreach (var a in new[] { "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script }) psi.ArgumentList.Add(a);
            psi.Environment["WPM_FILES"] = string.Join("\n", list);
            using var p = Process.Start(psi)!;
            string output = p.StandardOutput.ReadToEnd();
            p.WaitForExit(180000);
            foreach (var line in output.Split('\n', StringSplitOptions.RemoveEmptyEntries))
            {
                var cols = line.TrimEnd('\r').Split('\t');
                if (cols.Length >= 2) result[cols[0]] = (cols[1], cols.Length > 2 ? cols[2] : "");
            }
        }
        catch (Exception ex) { progress?.Report("Signature check unavailable: " + ex.Message); }
        foreach (var f in list) if (!result.ContainsKey(f)) result[f] = ("Not checked", "");
        return result;
    }

    // Step 1 of an import: copy to _Quarantine, hash, check the signature. Nothing enters the repository yet.
    internal static List<ImportItem> StageImport(string root, IEnumerable<string> files, IProgress<string>? progress, CancellationToken ct)
    {
        string rootFull = System.IO.Path.GetFullPath(root);
        string q = RequireUnderRoot(rootFull, System.IO.Path.Combine(rootFull, "_Quarantine"));
        Directory.CreateDirectory(q);
        var staged = new List<string>();
        foreach (var src in files)
        {
            ct.ThrowIfCancellationRequested();
            // Destination is always under _Quarantine; only use the source file name (no path segments).
            string safeName = System.IO.Path.GetFileName(src);
            if (string.IsNullOrWhiteSpace(safeName) || safeName is "." or "..") continue;
            string dst = RequireUnderRoot(rootFull, System.IO.Path.Combine(q, safeName));
            string sourceHash = Sha256Of(src);
            if (File.Exists(dst) && !string.Equals(Sha256Of(dst), sourceHash, StringComparison.OrdinalIgnoreCase))
            {
                string stem = System.IO.Path.GetFileNameWithoutExtension(safeName);
                string ext = System.IO.Path.GetExtension(safeName);
                for (int suffix = 1; ; suffix++)
                {
                    dst = RequireUnderRoot(rootFull, System.IO.Path.Combine(q, stem + "_" + sourceHash.Substring(0, 8) + "_" + suffix + ext));
                    if (!File.Exists(dst) || string.Equals(Sha256Of(dst), sourceHash, StringComparison.OrdinalIgnoreCase)) break;
                }
            }
            if (!string.Equals(System.IO.Path.GetFullPath(src), dst, StringComparison.OrdinalIgnoreCase))
            {
                progress?.Report("Copying " + safeName + " ...");
                File.Copy(src, dst, true);
            }
            staged.Add(dst);
        }
        progress?.Report("Checking digital signatures ...");
        var sigs = CheckSignatures(staged, progress);
        var items = new List<ImportItem>();
        foreach (var dst in staged)
        {
            ct.ThrowIfCancellationRequested();
            progress?.Report("Hashing " + System.IO.Path.GetFileName(dst) + " ...");
            var sg = sigs[dst];
            items.Add(new ImportItem(System.IO.Path.GetFileName(dst), dst, sg.Status, sg.Subject, Sha256Of(dst)));
        }
        return items;
    }

    // Step 2: move verified (or explicitly accepted) files into Windows\<osKey>\<month>\ or <ThirdParty|Office|Tools>\<month>\.
    internal static (int Accepted, int Kept) CompleteImport(string root, List<ImportItem> items, string osKey, string month, bool acceptUnverified)
    {
        EnsureTable();
        string rootFull = System.IO.Path.GetFullPath(root);
        // Sanitize folder segments so osKey/month cannot escape the root.
        static string Seg(string s)
        {
            s = (s ?? "").Trim();
            foreach (var c in System.IO.Path.GetInvalidFileNameChars()) s = s.Replace(c, '_');
            if (s is "" or "." or ".." || s.Contains("..")) throw new ArgumentException("Invalid repository folder name.");
            return s;
        }
        string osSeg = Seg(osKey), monthSeg = Seg(month);
        string dir = OsMap.NonOsKeys.Contains(osSeg)
            ? System.IO.Path.Combine(rootFull, osSeg, monthSeg)
            : System.IO.Path.Combine(rootFull, "Windows", osSeg, monthSeg);
        dir = RequireUnderRoot(rootFull, dir);
        string now = DateTime.UtcNow.ToString("yyyy-MM-dd HH:mm:ss");
        int ok = 0, kept = 0;
        foreach (var it in items)
        {
            if (!IsUnderRoot(rootFull, it.QuarantinePath))
                throw new InvalidOperationException("Quarantine path is outside the repository root.");
            if (!File.Exists(it.QuarantinePath)) { kept++; continue; }
            Directory.CreateDirectory(dir);
            string safeName = System.IO.Path.GetFileName(it.Name);
            if (string.IsNullOrWhiteSpace(safeName)) { kept++; continue; }
            string target = RequireUnderRoot(rootFull, System.IO.Path.Combine(dir, safeName));
            if (File.Exists(target) && !string.Equals(Sha256Of(target), it.Sha256, StringComparison.OrdinalIgnoreCase))
            {
                string stem = System.IO.Path.GetFileNameWithoutExtension(safeName);
                string ext = System.IO.Path.GetExtension(safeName);
                for (int suffix = 1; ; suffix++)
                {
                    target = RequireUnderRoot(rootFull, System.IO.Path.Combine(dir, stem + "_" + it.Sha256.Substring(0, 8) + (suffix == 1 ? "" : "_" + suffix) + ext));
                    if (!File.Exists(target) || string.Equals(Sha256Of(target), it.Sha256, StringComparison.OrdinalIgnoreCase)) break;
                }
            }

            try
            {
                File.Copy(it.QuarantinePath, target, true);
            }
            catch
            {
                kept++;
                continue;
            }
            string finalHash = Sha256Of(target);
            if (!string.Equals(finalHash, it.Sha256, StringComparison.OrdinalIgnoreCase))
            {
                try { File.Delete(target); } catch { }
                kept++;
                continue;
            }
            var finalSig = CheckSignatures(new[] { target }).GetValueOrDefault(target);
            if (finalSig.Status != "Valid" && !acceptUnverified)
            {
                try { File.Delete(target); } catch { }
                kept++;
                continue;
            }
            try { File.Delete(it.QuarantinePath); } catch { kept++; continue; }
            var fi = new FileInfo(target);
            using var c = Store.Open();
            string signatureText = SigText(finalSig.Status, finalSig.Subject);
            Upsert(c, null, new RepoFile(target, KbOf(safeName), ArchOf(safeName), OsKeyFromPath(rootFull, target), fi.Length, finalHash, now, now, signatureText), fi.LastWriteTimeUtc.Ticks);
            ok++;
        }
        WriteManifest(rootFull);
        return (ok, kept);
    }

    // Plain CSV copy of the index next to the files, so the repository can be audited without this tool.
    static void WriteManifest(string root)
    {
        try
        {
            var t = new DataTable();
            foreach (var n in new[] { "RelativePath", "KB", "Arch", "OsKey", "SizeBytes", "SHA256", "AddedUtc", "Signature" }) t.Columns.Add(n, typeof(string));
            foreach (var f in LoadFiles()) t.Rows.Add(System.IO.Path.GetRelativePath(root, f.Path), f.Kb, f.Arch, f.OsKey, f.Size.ToString(), f.Sha256, f.AddedUtc, f.Signature);
            string dir = System.IO.Path.Combine(root, "Manifest");
            Directory.CreateDirectory(dir);
            CsvExport.Write(System.IO.Path.Combine(dir, "manifest.csv"), t.DefaultView);
        }
        catch { /* the index in the database stays authoritative */ }
    }

    // Missing updates from the last "Check missing updates" scans, joined with each device's OS so they can be matched to repository files.
    internal static List<MissingRow> LoadMissing()
    {
        var list = new List<MissingRow>();
        using var c = Store.Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT m.host,m.kb,m.title,m.classification,m.severity,m.released,m.size_bytes,d.os_version,d.os_build,d.os_arch FROM missing_updates m JOIN devices d ON d.host = m.host";
        using var r = cmd.ExecuteReader();
        string S(int i) => r.IsDBNull(i) ? "" : Convert.ToString(r.GetValue(i)) ?? "";
        while (r.Read())
        {
            var m = Regex.Match(S(1), @"\d{6,8}");
            list.Add(new MissingRow(S(0), m.Success ? m.Value : "", S(2), S(3), S(4), S(5), r.IsDBNull(6) ? 0 : r.GetInt64(6), OsMap.Key(S(7), S(8)), OsMap.ArchOfDevice(S(9))));
        }
        return list;
    }
}

using System;
using System.Collections.Generic;
using System.Data;
using System.IO;
using System.Linq;
using Microsoft.Data.Sqlite;

namespace WinPatchMonitor;

internal sealed record Device(string Host, string Mode, string Reference);

internal static partial class Store
{
    static readonly object Gate = new();

    // Data lives next to the EXE (portable: copy/move the whole folder). Override with WINPATCH_DB or --db <path>.
    // If the EXE folder is not writable (e.g. Program Files) it falls back to %LOCALAPPDATA%\WinPatchMonitor.
    internal static string DbPath = DefaultDbPath();

    static string DefaultDbPath()
    {
        if (Environment.GetEnvironmentVariable("WINPATCH_DB") is { Length: > 0 } env) return env;
        string legacyDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "WinPatchMonitor");
        string exeDir = Path.GetDirectoryName(Environment.ProcessPath) ?? AppContext.BaseDirectory;
        try
        {
            Directory.CreateDirectory(exeDir);
            string probe = Path.Combine(exeDir, ".write-test");
            File.WriteAllText(probe, "x"); File.Delete(probe);
        }
        catch { return Path.Combine(legacyDir, "inventory.db"); }
        string db = Path.Combine(exeDir, "inventory.db"), old = Path.Combine(legacyDir, "inventory.db");
        // One-time move of an existing inventory from the old location so nothing is lost.
        if (!File.Exists(db) && File.Exists(old)) { try { File.Copy(old, db); } catch { } }
        return db;
    }

    internal static SqliteConnection Open()
    {
        var c = new SqliteConnection($"Data Source={DbPath};Default Timeout=30");
        c.Open();
        foreach (var suffix in new[] { "", "-wal", "-shm" }) HardenFile(DbPath + suffix);
        return c;
    }

    static void Exec(SqliteConnection c, string sql)
    {
        using var cmd = c.CreateCommand();
        cmd.CommandText = sql;
        cmd.ExecuteNonQuery();
    }

    static void P(SqliteCommand cmd, string name, object? value) => cmd.Parameters.AddWithValue(name, value ?? DBNull.Value);

    static int LocalInt(SqliteConnection c, string key, int fallback, int min, int max)
    {
        using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT value FROM settings WHERE key=$k";
        P(cmd, "$k", key);
        var v = cmd.ExecuteScalar() as string;
        return int.TryParse(v, out var i) && i >= min && i <= max ? i : fallback;
    }

    internal static void Init()
    {
        Directory.CreateDirectory(Path.GetDirectoryName(DbPath)!);
        lock (Gate)
        {
            using var c = Open();
            Exec(c, "PRAGMA journal_mode=DELETE");
            Exec(c, "CREATE TABLE IF NOT EXISTS devices (host TEXT PRIMARY KEY COLLATE NOCASE, auth TEXT NOT NULL, credential_ref TEXT, source TEXT NOT NULL, last_scan TEXT, pending INTEGER, reboot TEXT, result TEXT)");

            var existing = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            using (var cmd = c.CreateCommand())
            {
                cmd.CommandText = "PRAGMA table_info(devices)";
                using var r = cmd.ExecuteReader();
                while (r.Read()) existing.Add(r.GetString(1));
            }
            var added = new[]
            {
                ("os", "TEXT"), ("last_boot", "TEXT"), ("hotfix_count", "INTEGER"), ("last_patch", "TEXT"),
                ("reboot_reasons", "TEXT"), ("status", "TEXT"), ("scan_ms", "INTEGER"), ("fail_count", "INTEGER DEFAULT 0"),
                ("upd_scan", "TEXT"), ("upd_status", "TEXT"), ("upd_msg", "TEXT"), ("upd_reboot", "INTEGER"), ("upd_bytes", "INTEGER"),
                ("os_version", "TEXT"), ("os_build", "TEXT"), ("os_arch", "TEXT"), ("os_install", "TEXT"), ("manufacturer", "TEXT"), ("model", "TEXT"),
                ("serial", "TEXT"), ("bios_version", "TEXT"), ("cpu", "TEXT"), ("ram_gb", "REAL"), ("disk_free_gb", "REAL"), ("disk_size_gb", "REAL"),
                ("last_user", "TEXT"), ("domain", "TEXT"),
                ("sw_scan", "TEXT"), ("sw_status", "TEXT"), ("sw_msg", "TEXT"), ("sw_count", "INTEGER"), ("sw_third", "INTEGER"),
                ("missing_kbs", "TEXT"), ("oldest_missing_days", "INTEGER"), ("ou", "TEXT")
            };
            foreach (var (name, type) in added)
                if (!existing.Contains(name)) Exec(c, $"ALTER TABLE devices ADD COLUMN {name} {type}");

            Exec(c, "CREATE TABLE IF NOT EXISTS scan_history (id INTEGER PRIMARY KEY AUTOINCREMENT, host TEXT NOT NULL, ts TEXT NOT NULL, status TEXT, hotfix_count INTEGER, last_patch TEXT, reboot TEXT, pending INTEGER, message TEXT)");
            Exec(c, "CREATE INDEX IF NOT EXISTS ix_history_host_ts ON scan_history(host, ts)");
            Exec(c, "CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT)");
            Exec(c, "CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, applied_utc TEXT NOT NULL)");
            Exec(c, "CREATE TABLE IF NOT EXISTS missing_updates (host TEXT NOT NULL COLLATE NOCASE, update_id TEXT NOT NULL, kb TEXT, title TEXT, classification TEXT, product TEXT, severity TEXT, released TEXT, size_bytes INTEGER, reboot TEXT, downloaded INTEGER, mandatory INTEGER, found_utc TEXT, PRIMARY KEY (host, update_id))");
            Exec(c, "CREATE INDEX IF NOT EXISTS ix_missing_kb ON missing_updates(kb)");
            Exec(c, "CREATE TABLE IF NOT EXISTS software (host TEXT NOT NULL COLLATE NOCASE, name TEXT NOT NULL, version TEXT NOT NULL DEFAULT '', publisher TEXT, install_date TEXT, location TEXT, size_mb REAL, arch TEXT NOT NULL DEFAULT '', category TEXT, microsoft INTEGER, found_utc TEXT, PRIMARY KEY (host, name, version, arch))");
            Exec(c, "CREATE INDEX IF NOT EXISTS ix_software_name ON software(name)");
            bool hasFirstSeen = false;
            using (var swInfo = c.CreateCommand())
            {
                swInfo.CommandText = "PRAGMA table_info(software)";
                using var swRd = swInfo.ExecuteReader();
                while (swRd.Read()) if (string.Equals(swRd.GetString(1), "first_seen", StringComparison.OrdinalIgnoreCase)) hasFirstSeen = true;
            }
            if (!hasFirstSeen) Exec(c, "ALTER TABLE software ADD COLUMN first_seen TEXT");
            Exec(c, "CREATE TABLE IF NOT EXISTS software_changes (id INTEGER PRIMARY KEY AUTOINCREMENT, host TEXT NOT NULL COLLATE NOCASE, ts TEXT NOT NULL, kind TEXT NOT NULL, name TEXT NOT NULL, old_version TEXT, new_version TEXT, publisher TEXT, category TEXT, microsoft INTEGER)");
            Exec(c, "CREATE INDEX IF NOT EXISTS ix_swchg_ts ON software_changes(ts)");
            Exec(c, "CREATE INDEX IF NOT EXISTS ix_swchg_host ON software_changes(host, ts)");
            Exec(c, "CREATE TABLE IF NOT EXISTS host_patches (host TEXT NOT NULL COLLATE NOCASE, kb TEXT NOT NULL, description TEXT, installed_on TEXT, installed_by TEXT, found_utc TEXT, PRIMARY KEY (host, kb))");
            Exec(c, "CREATE TABLE IF NOT EXISTS host_disks (host TEXT NOT NULL COLLATE NOCASE, kind TEXT NOT NULL, name TEXT NOT NULL, detail TEXT, size_gb REAL, free_gb REAL, serial TEXT, found_utc TEXT)");
            Exec(c, "CREATE INDEX IF NOT EXISTS ix_host_disks ON host_disks(host)");
            Exec(c, "CREATE TABLE IF NOT EXISTS host_nics (host TEXT NOT NULL COLLATE NOCASE, name TEXT NOT NULL, mac TEXT, ips TEXT, gateway TEXT, dns TEXT, dhcp INTEGER, found_utc TEXT)");
            Exec(c, "CREATE INDEX IF NOT EXISTS ix_host_nics_mac ON host_nics(mac)");
            Exec(c, "CREATE INDEX IF NOT EXISTS ix_host_nics ON host_nics(host)");
            Exec(c, "CREATE TABLE IF NOT EXISTS latest_versions (feed TEXT PRIMARY KEY, version TEXT, checked_utc TEXT, error TEXT)");
            int changeDays = LocalInt(c, "sw_changes_days", 365, 0, 3650);   // 0 = keep forever
            int historyDays = LocalInt(c, "history_days", 90, 0, 3650);      // 0 = keep forever
            if (changeDays > 0) Exec(c, $"DELETE FROM software_changes WHERE ts < date('now','-{changeDays} days')");
            if (historyDays > 0) Exec(c, $"DELETE FROM scan_history WHERE ts < date('now','-{historyDays} days')");
        }
        foreach (var suffix in new[] { "", "-wal", "-shm" }) HardenFile(DbPath + suffix);
        WarnIfFolderWritableByOthers();
        TryDailyBackup();
    }

    // The inventory lists every installed program on every server, which is a map for an attacker. Best effort: keep access to
    // the current user, SYSTEM and local Administrators, and drop the broad Users / Authenticated Users / Everyone entries.
    // Set WINPATCH_NO_HARDEN=1 to skip this (for example when a scheduled task runs as a different, non-admin account).
    internal static void HardenFile(string path)
    {
        try
        {
            if (Environment.GetEnvironmentVariable("WINPATCH_NO_HARDEN") == "1" || !File.Exists(path)) return;
            var fi = new FileInfo(path);
            var sec = fi.GetAccessControl();
            var me = System.Security.Principal.WindowsIdentity.GetCurrent().User;
            var keep = new List<System.Security.Principal.SecurityIdentifier>
            {
                new System.Security.Principal.SecurityIdentifier(System.Security.Principal.WellKnownSidType.LocalSystemSid, null),
                new System.Security.Principal.SecurityIdentifier(System.Security.Principal.WellKnownSidType.BuiltinAdministratorsSid, null)
            };
            if (me != null) keep.Add(me);
            sec.SetAccessRuleProtection(true, false);
            foreach (var sid in keep)
                sec.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(sid, System.Security.AccessControl.FileSystemRights.FullControl, System.Security.AccessControl.AccessControlType.Allow));
            foreach (var wk in new[] { System.Security.Principal.WellKnownSidType.BuiltinUsersSid, System.Security.Principal.WellKnownSidType.AuthenticatedUserSid, System.Security.Principal.WellKnownSidType.WorldSid })
                sec.PurgeAccessRules(new System.Security.Principal.SecurityIdentifier(wk, null));
            fi.SetAccessControl(sec);
        }
        catch (Exception ex) { DiagLog.Write("-", "harden", "Could not restrict " + path + ": " + ex.Message); }
    }

    internal static string GetSetting(string key, string fallback)
    {
        using var c = Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT value FROM settings WHERE key=$k";
        P(cmd, "$k", key);
        return cmd.ExecuteScalar() as string ?? fallback;
    }

    internal static int GetInt(string key, int fallback, int min, int max)
        => int.TryParse(GetSetting(key, ""), out var v) && v >= min && v <= max ? v : fallback;

    internal static void SetSetting(string key, string value)
    {
        lock (Gate)
        {
            using var c = Open();
            using var cmd = c.CreateCommand();
            cmd.CommandText = "INSERT INTO settings(key,value) VALUES($k,$v) ON CONFLICT(key) DO UPDATE SET value=excluded.value";
            P(cmd, "$k", key); P(cmd, "$v", value);
            cmd.ExecuteNonQuery();
        }
    }

    // Insert many hosts in one transaction. overwrite=false (AD discovery, file import) never changes
    // the authentication mode of a device that already exists.
    internal static int UpsertMany(IEnumerable<string> hosts, string mode, string reference, string source, bool overwrite)
    {
        int added = 0;
        lock (Gate)
        {
            using var c = Open();
            using var tx = c.BeginTransaction();
            using var cmd = c.CreateCommand();
            cmd.Transaction = tx;
            cmd.CommandText = overwrite
                ? "INSERT INTO devices(host,auth,credential_ref,source) VALUES($h,$a,$r,$s) ON CONFLICT(host) DO UPDATE SET auth=excluded.auth,credential_ref=excluded.credential_ref"
                : "INSERT INTO devices(host,auth,credential_ref,source) VALUES($h,$a,$r,$s) ON CONFLICT(host) DO NOTHING";
            var ph = cmd.Parameters.Add("$h", SqliteType.Text);
            var pa = cmd.Parameters.Add("$a", SqliteType.Text);
            var pr = cmd.Parameters.Add("$r", SqliteType.Text);
            var ps = cmd.Parameters.Add("$s", SqliteType.Text);
            foreach (var h in hosts)
            {
                ph.Value = h; pa.Value = mode; pr.Value = reference; ps.Value = source;
                if (cmd.ExecuteNonQuery() > 0) added++;
            }
            tx.Commit();
        }
        return added;
    }

    internal static int Delete(IEnumerable<string> hosts)
    {
        int removed = 0;
        lock (Gate)
        {
            using var c = Open();
            using var tx = c.BeginTransaction();
            using var cmd = c.CreateCommand();
            cmd.Transaction = tx;
            cmd.CommandText = "DELETE FROM devices WHERE host=$h";
            var ph = cmd.Parameters.Add("$h", SqliteType.Text);
            foreach (var h in hosts) { ph.Value = h; removed += cmd.ExecuteNonQuery(); }
            cmd.CommandText = "DELETE FROM missing_updates WHERE host=$h";
            foreach (var h in hosts) { ph.Value = h; cmd.ExecuteNonQuery(); }
            cmd.CommandText = "DELETE FROM host_patches WHERE host=$h";
            foreach (var h in hosts) { ph.Value = h; cmd.ExecuteNonQuery(); }
            cmd.CommandText = "DELETE FROM software WHERE host=$h";
            foreach (var h in hosts) { ph.Value = h; cmd.ExecuteNonQuery(); }
            cmd.CommandText = "DELETE FROM software_changes WHERE host=$h";
            foreach (var h in hosts) { ph.Value = h; cmd.ExecuteNonQuery(); }
            cmd.CommandText = "DELETE FROM host_disks WHERE host=$h";
            foreach (var h in hosts) { ph.Value = h; cmd.ExecuteNonQuery(); }
            cmd.CommandText = "DELETE FROM host_nics WHERE host=$h";
            foreach (var h in hosts) { ph.Value = h; cmd.ExecuteNonQuery(); }
            tx.Commit();
        }
        return removed;
    }

    internal static long Count()
    {
        using var c = Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT COUNT(*) FROM devices";
        return (long)(cmd.ExecuteScalar() ?? 0L);
    }

    internal static int ClearAll()
    {
        lock (Gate)
        {
            using var c = Open();
            using var cmd = c.CreateCommand();
            cmd.CommandText = "DELETE FROM missing_updates";
            cmd.ExecuteNonQuery();
            cmd.CommandText = "DELETE FROM host_patches";
            cmd.ExecuteNonQuery();
            cmd.CommandText = "DELETE FROM software";
            cmd.ExecuteNonQuery();
            cmd.CommandText = "DELETE FROM software_changes";
            cmd.ExecuteNonQuery();
            cmd.CommandText = "DELETE FROM host_disks";
            cmd.ExecuteNonQuery();
            cmd.CommandText = "DELETE FROM host_nics";
            cmd.ExecuteNonQuery();
            cmd.CommandText = "DELETE FROM devices";
            return cmd.ExecuteNonQuery();
        }
    }

    internal static List<Device> GetDevices(IEnumerable<string>? hosts = null)
    {
        var filter = hosts == null ? null : new HashSet<string>(hosts, StringComparer.OrdinalIgnoreCase);
        var list = new List<Device>();
        using var c = Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT host, auth, credential_ref FROM devices ORDER BY host";
        using var r = cmd.ExecuteReader();
        while (r.Read())
        {
            string h = r.GetString(0);
            if (filter != null && !filter.Contains(h)) continue;
            list.Add(new Device(h, r.GetString(1), r.IsDBNull(2) ? "" : r.GetString(2)));
        }
        return list;
    }

    internal static void SaveResult(string host, ScanResult res)
    {
        string now = DateTime.UtcNow.ToString("yyyy-MM-dd HH:mm:ss");
        string reboot = res.RebootPending == null ? "Unknown" : (res.RebootPending.Value ? "Yes" : "No");
        lock (Gate)
        {
            using var c = Open();
            using var tx = c.BeginTransaction();
            using (var cmd = c.CreateCommand())
            {
                cmd.Transaction = tx;
                if (res.Status == "OK")
                {
                    cmd.CommandText = "UPDATE devices SET last_scan=$t,reboot=$b,result=$m,os=$os,last_boot=$lb,hotfix_count=$hc,last_patch=$lp,reboot_reasons=$rr,status='OK',scan_ms=$ms,fail_count=0 WHERE host=$h";
                    P(cmd, "$b", reboot);
                    P(cmd, "$os", res.Os);
                    P(cmd, "$lb", res.LastBootUtc?.ToString("yyyy-MM-dd HH:mm"));
                    P(cmd, "$hc", res.Hotfixes);
                    P(cmd, "$lp", res.LastPatch?.ToString("yyyy-MM-dd"));
                    P(cmd, "$rr", res.RebootReasons);
                }
                else
                {
                    // Keep the last good data (OS, last patch...) but flag the scan as failed.
                    cmd.CommandText = "UPDATE devices SET last_scan=$t,result=$m,status=$st,scan_ms=$ms,fail_count=COALESCE(fail_count,0)+1 WHERE host=$h";
                    P(cmd, "$st", res.Status);
                }
                P(cmd, "$t", now);
                P(cmd, "$m", res.Message);
                P(cmd, "$ms", res.Ms);
                P(cmd, "$h", host);
                cmd.ExecuteNonQuery();
            }
            using (var hist = c.CreateCommand())
            {
                hist.Transaction = tx;
                hist.CommandText = "INSERT INTO scan_history(host,ts,status,hotfix_count,last_patch,reboot,pending,message) VALUES($h,$t,$st,$hc,$lp,$b,$p,$m)";
                P(hist, "$h", host); P(hist, "$t", now); P(hist, "$st", res.Status);
                P(hist, "$hc", res.Hotfixes); P(hist, "$lp", res.LastPatch?.ToString("yyyy-MM-dd"));
                P(hist, "$b", reboot); P(hist, "$p", res.Pending); P(hist, "$m", res.Message);
                hist.ExecuteNonQuery();
            }
            ApplyUpdates(c, tx, host, res, now);
            ApplyFacts(c, tx, host, res);
            ApplySoftware(c, tx, host, res, now);
            ApplyPatches(c, tx, host, res, now);
            tx.Commit();
        }
    }

    // Replaces the stored hotfix list of one host. A failed scan keeps the last good list.
    static void ApplyPatches(SqliteConnection c, SqliteTransaction tx, string host, ScanResult res, string now)
    {
        if (res.Status != "OK" || res.Patches == null) return;
        using (var del = c.CreateCommand())
        {
            del.Transaction = tx;
            del.CommandText = "DELETE FROM host_patches WHERE host=$h";
            P(del, "$h", host);
            del.ExecuteNonQuery();
        }
        using var ins = c.CreateCommand();
        ins.Transaction = tx;
        ins.CommandText = "INSERT OR REPLACE INTO host_patches(host,kb,description,installed_on,installed_by,found_utc) VALUES($h,$k,$d,$o,$b,$t)";
        var ph = ins.Parameters.Add("$h", SqliteType.Text); var pk = ins.Parameters.Add("$k", SqliteType.Text);
        var pd = ins.Parameters.Add("$d", SqliteType.Text); var po = ins.Parameters.Add("$o", SqliteType.Text);
        var pb = ins.Parameters.Add("$b", SqliteType.Text); var pt = ins.Parameters.Add("$t", SqliteType.Text);
        foreach (var p in res.Patches)
        {
            ph.Value = host; pk.Value = p.Id; pd.Value = p.Description; po.Value = p.InstalledOn; pb.Value = p.InstalledBy; pt.Value = now;
            ins.ExecuteNonQuery();
        }
    }

    // Newest-version results of the last "Check latest versions". A failed feed keeps its previous good version.
    internal static void SaveLatest(IEnumerable<(string Name, string Ver, string Err)> results)
    {
        string now = DateTime.Now.ToString("yyyy-MM-dd HH:mm");
        lock (Gate)
        {
            using var c = Open();
            using var tx = c.BeginTransaction();
            foreach (var r in results)
            {
                using var cmd = c.CreateCommand();
                cmd.Transaction = tx;
                if (r.Err.Length == 0)
                    cmd.CommandText = "INSERT INTO latest_versions(feed,version,checked_utc,error) VALUES($f,$v,$t,'') ON CONFLICT(feed) DO UPDATE SET version=$v, checked_utc=$t, error=''";
                else
                    cmd.CommandText = "INSERT INTO latest_versions(feed,version,checked_utc,error) VALUES($f,'',$t,$e) ON CONFLICT(feed) DO UPDATE SET error=$e";
                P(cmd, "$f", r.Name); P(cmd, "$v", r.Ver); P(cmd, "$t", now); P(cmd, "$e", r.Err);
                cmd.ExecuteNonQuery();
            }
            tx.Commit();
        }
    }

    internal static Dictionary<string, (string Version, string Checked)> LoadLatest()
    {
        var d = new Dictionary<string, (string, string)>(StringComparer.OrdinalIgnoreCase);
        using var c = Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT feed,version,checked_utc FROM latest_versions";
        using var r = cmd.ExecuteReader();
        while (r.Read()) d[r.GetString(0)] = (r.IsDBNull(1) ? "" : r.GetString(1), r.IsDBNull(2) ? "" : r.GetString(2));
        return d;
    }

    internal static List<(string Host, PatchRow P, string FoundUtc)> LoadPatches(IEnumerable<string>? hosts = null)
    {
        var filter = hosts == null ? null : new HashSet<string>(hosts, StringComparer.OrdinalIgnoreCase);
        var list = new List<(string, PatchRow, string)>();
        using var c = Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT host,kb,description,installed_on,installed_by,found_utc FROM host_patches ORDER BY host, installed_on DESC, kb";
        using var r = cmd.ExecuteReader();
        string S(int i) => r.IsDBNull(i) ? "" : r.GetString(i);
        while (r.Read())
        {
            string h = r.GetString(0);
            if (filter != null && !filter.Contains(h)) continue;
            list.Add((h, new PatchRow(S(1), S(2), S(3), S(4)), S(5)));
        }
        return list;
    }

    // Host facts (model, serial, RAM, build...). Only overwritten when the scan actually read them.
    static void ApplyFacts(SqliteConnection c, SqliteTransaction tx, string host, ScanResult res)
    {
        var f = res.Facts;
        if (f == null) return;
        using var up = c.CreateCommand();
        up.Transaction = tx;
        up.CommandText = "UPDATE devices SET os_version=$v, os_build=$b, os_arch=$a, os_install=$oi, manufacturer=$mf, model=$md, serial=$sn, bios_version=$bv, cpu=$cpu, ram_gb=$ram, disk_free_gb=$df, disk_size_gb=$ds, last_user=$u, domain=$dm WHERE host=$h";
        P(up, "$v", f.OsVersion); P(up, "$b", f.OsBuild); P(up, "$a", f.OsArch); P(up, "$oi", f.OsInstallDate); P(up, "$mf", f.Manufacturer); P(up, "$md", f.Model);
        P(up, "$sn", f.Serial); P(up, "$bv", f.BiosVersion); P(up, "$cpu", f.Cpu); P(up, "$ram", f.RamGb); P(up, "$df", f.SystemDriveFreeGb); P(up, "$ds", f.SystemDriveSizeGb);
        P(up, "$u", f.LastUser); P(up, "$dm", f.Domain); P(up, "$h", host);
        up.ExecuteNonQuery();

        // Disks and network adapters: replace the stored list only when that query actually succeeded.
        string now = DateTime.UtcNow.ToString("yyyy-MM-dd HH:mm:ss");
        if (f.DisksRead)
        {
            using var del = c.CreateCommand(); del.Transaction = tx;
            del.CommandText = "DELETE FROM host_disks WHERE host=$h"; P(del, "$h", host); del.ExecuteNonQuery();
            foreach (var d in f.Disks)
            {
                using var ins = c.CreateCommand(); ins.Transaction = tx;
                ins.CommandText = "INSERT INTO host_disks(host,kind,name,detail,size_gb,free_gb,serial,found_utc) VALUES($h,$k,$n,$d,$s,$f,$sn,$t)";
                P(ins, "$h", host); P(ins, "$k", d.Kind); P(ins, "$n", d.Name); P(ins, "$d", d.Detail); P(ins, "$s", d.SizeGb); P(ins, "$f", d.FreeGb); P(ins, "$sn", d.Serial); P(ins, "$t", now);
                ins.ExecuteNonQuery();
            }
        }
        if (f.NicsRead)
        {
            using var del = c.CreateCommand(); del.Transaction = tx;
            del.CommandText = "DELETE FROM host_nics WHERE host=$h"; P(del, "$h", host); del.ExecuteNonQuery();
            foreach (var n in f.Nics)
            {
                using var ins = c.CreateCommand(); ins.Transaction = tx;
                ins.CommandText = "INSERT INTO host_nics(host,name,mac,ips,gateway,dns,dhcp,found_utc) VALUES($h,$n,$m,$i,$g,$d,$dh,$t)";
                P(ins, "$h", host); P(ins, "$n", n.Name); P(ins, "$m", n.Mac); P(ins, "$i", n.Ips); P(ins, "$g", n.Gateway); P(ins, "$d", n.Dns); P(ins, "$dh", n.Dhcp ? 1 : 0); P(ins, "$t", now);
                ins.ExecuteNonQuery();
            }
        }
    }

    // Stored disks and network adapters of one device (for the device window).
    internal static (List<DiskInfo> Disks, List<NicInfo> Nics) LoadHardwareDetail(string host)
    {
        var disks = new List<DiskInfo>(); var nics = new List<NicInfo>();
        using var c = Open();
        using (var cmd = c.CreateCommand())
        {
            cmd.CommandText = "SELECT kind,name,detail,size_gb,free_gb,serial FROM host_disks WHERE host=$h ORDER BY kind DESC, name";
            P(cmd, "$h", host);
            using var r = cmd.ExecuteReader();
            string S(int i) => r.IsDBNull(i) ? "" : r.GetString(i);
            while (r.Read()) disks.Add(new DiskInfo(S(0), S(1), S(2), r.IsDBNull(3) ? null : r.GetDouble(3), r.IsDBNull(4) ? null : r.GetDouble(4), S(5)));
        }
        using (var cmd = c.CreateCommand())
        {
            cmd.CommandText = "SELECT name,mac,ips,gateway,dns,dhcp FROM host_nics WHERE host=$h ORDER BY name";
            P(cmd, "$h", host);
            using var r = cmd.ExecuteReader();
            string S(int i) => r.IsDBNull(i) ? "" : r.GetString(i);
            while (r.Read()) nics.Add(new NicInfo(S(0), S(1), S(2), S(3), S(4), !r.IsDBNull(5) && r.GetInt64(5) != 0));
        }
        return (disks, nics);
    }

    // Replaces the stored application list for one host. A failed read keeps the last good list and only records the failure.
    static void ApplySoftware(SqliteConnection c, SqliteTransaction tx, string host, ScanResult res, string now)
    {
        if (res.SoftwareStatus.Length == 0) return;   // no software read was attempted in this scan
        if (res.SoftwareStatus == "OK" && res.Software != null)
        {
            // 1) What was stored before (to keep first_seen and to work out what changed).
            var before = new List<InstalledApp>();
            var firstSeen = new Dictionary<string, string>();
            using (var sel = c.CreateCommand())
            {
                sel.Transaction = tx;
                sel.CommandText = "SELECT name,version,publisher,install_date,location,size_mb,arch,category,microsoft,first_seen FROM software WHERE host=$h";
                P(sel, "$h", host);
                using var rd = sel.ExecuteReader();
                string T(int i) => rd.IsDBNull(i) ? "" : rd.GetString(i);
                while (rd.Read())
                {
                    var o = new InstalledApp(T(0), T(1), T(2), T(3), T(4), rd.IsDBNull(5) ? 0 : rd.GetDouble(5), T(6), "HKLM", T(7), !rd.IsDBNull(8) && rd.GetInt64(8) != 0);
                    // Rows from older versions (patches, per-user, store, duplicates) are not part of the application list any more.
                    if (o.Name.Length == 0 || SoftwareScanner.PatchNameRx.IsMatch(o.Name) || T(6) is "user" or "store") continue;
                    string k = SoftwareScanner.AppKey(o.Name, o.Version);
                    if (firstSeen.ContainsKey(k)) continue;
                    before.Add(o);
                    firstSeen[k] = T(9);
                }
            }

            // 2) Changes since the previous scan. The very first scan of a host is the baseline and logs nothing.
            var changes = new List<(string Kind, InstalledApp App, string OldV, string NewV)>();
            if (before.Count > 0)
            {
                var oldBy = before.GroupBy(x => SoftwareScanner.ProductKey(x.Name).ToLowerInvariant()).ToDictionary(g => g.Key, g => g.ToList());
                var newBy = res.Software.GroupBy(x => SoftwareScanner.ProductKey(x.Name).ToLowerInvariant()).ToDictionary(g => g.Key, g => g.ToList());
                foreach (var key in oldBy.Keys.Union(newBy.Keys).ToList())
                {
                    oldBy.TryGetValue(key, out var oldList); newBy.TryGetValue(key, out var newList);
                    oldList ??= new List<InstalledApp>(); newList ??= new List<InstalledApp>();
                    var removed = oldList.Where(x => !newList.Any(y => SoftwareScanner.AppKey(y.Name, y.Version) == SoftwareScanner.AppKey(x.Name, x.Version))).ToList();
                    var added = newList.Where(y => !oldList.Any(x => SoftwareScanner.AppKey(x.Name, x.Version) == SoftwareScanner.AppKey(y.Name, y.Version))).ToList();
                    // Stable kinds for reports/filters: added | removed | updated
                    // (version-direction detail remains in old_version / new_version columns)
                    if (removed.Count == 1 && added.Count == 1)
                    {
                        changes.Add(("updated", added[0], removed[0].Version ?? "", added[0].Version ?? ""));
                    }
                    else
                    {
                        foreach (var y in added) changes.Add(("added", y, "", y.Version ?? ""));
                        foreach (var x in removed) changes.Add(("removed", x, x.Version ?? "", ""));
                    }
                }
            }
            if (changes.Count > 0)
            {
                using var ic = c.CreateCommand();
                ic.Transaction = tx;
                ic.CommandText = "INSERT INTO software_changes(host,ts,kind,name,old_version,new_version,publisher,category,microsoft) VALUES($h,$t,$k,$n,$o,$v,$p,$g,$m)";
                var cH = ic.Parameters.Add("$h", SqliteType.Text); var cT = ic.Parameters.Add("$t", SqliteType.Text);
                var cK = ic.Parameters.Add("$k", SqliteType.Text); var cN = ic.Parameters.Add("$n", SqliteType.Text);
                var cO = ic.Parameters.Add("$o", SqliteType.Text); var cV = ic.Parameters.Add("$v", SqliteType.Text);
                var cP = ic.Parameters.Add("$p", SqliteType.Text); var cG = ic.Parameters.Add("$g", SqliteType.Text);
                var cM = ic.Parameters.Add("$m", SqliteType.Integer);
                foreach (var ch in changes)
                {
                    cH.Value = host; cT.Value = now; cK.Value = ch.Kind; cN.Value = ch.App.Name; cO.Value = ch.OldV; cV.Value = ch.NewV;
                    cP.Value = ch.App.Publisher; cG.Value = ch.App.Category; cM.Value = ch.App.Microsoft ? 1 : 0;
                    ic.ExecuteNonQuery();
                }
            }

            // 3) Replace the stored list, keeping the original first_seen of anything that was already there.
            using (var del = c.CreateCommand())
            {
                del.Transaction = tx;
                del.CommandText = "DELETE FROM software WHERE host=$h";
                P(del, "$h", host);
                del.ExecuteNonQuery();
            }
            using (var ins = c.CreateCommand())
            {
                ins.Transaction = tx;
                ins.CommandText = "INSERT OR REPLACE INTO software(host,name,version,publisher,install_date,location,size_mb,arch,category,microsoft,found_utc,first_seen) VALUES($h,$n,$v,$p,$d,$l,$s,$a,$c,$m,$t,$f)";
                var ph = ins.Parameters.Add("$h", SqliteType.Text); var pn = ins.Parameters.Add("$n", SqliteType.Text);
                var pv = ins.Parameters.Add("$v", SqliteType.Text); var pp = ins.Parameters.Add("$p", SqliteType.Text);
                var pd = ins.Parameters.Add("$d", SqliteType.Text); var pl = ins.Parameters.Add("$l", SqliteType.Text);
                var ps = ins.Parameters.Add("$s", SqliteType.Real); var pa = ins.Parameters.Add("$a", SqliteType.Text);
                var pc = ins.Parameters.Add("$c", SqliteType.Text); var pm = ins.Parameters.Add("$m", SqliteType.Integer);
                var pt = ins.Parameters.Add("$t", SqliteType.Text); var pf = ins.Parameters.Add("$f", SqliteType.Text);
                foreach (var a in res.Software)
                {
                    string fs = firstSeen.TryGetValue(SoftwareScanner.AppKey(a.Name, a.Version), out var prev) && prev.Length > 0 ? prev : now;
                    ph.Value = host; pn.Value = a.Name; pv.Value = a.Version ?? ""; pp.Value = a.Publisher; pd.Value = a.InstallDate; pl.Value = a.InstallLocation;
                    ps.Value = a.SizeMb; pa.Value = a.Arch ?? ""; pc.Value = a.Category; pm.Value = a.Microsoft ? 1 : 0; pt.Value = now; pf.Value = fs;
                    ins.ExecuteNonQuery();
                }
            }
            using var up = c.CreateCommand();
            up.Transaction = tx;
            up.CommandText = "UPDATE devices SET sw_scan=$t, sw_status='OK', sw_msg=$m, sw_count=$n, sw_third=$x WHERE host=$h";
            P(up, "$t", now); P(up, "$m", res.SoftwareMessage); P(up, "$n", res.Software.Count); P(up, "$x", res.Software.Count(a => !a.Microsoft)); P(up, "$h", host);
            up.ExecuteNonQuery();
        }
        else
        {
            using var up = c.CreateCommand();
            up.Transaction = tx;
            up.CommandText = "UPDATE devices SET sw_status=$st, sw_msg=$m WHERE host=$h";
            P(up, "$st", res.SoftwareStatus); P(up, "$m", res.SoftwareMessage); P(up, "$h", host);
            up.ExecuteNonQuery();
        }
    }

    // Result of a software-only scan: replaces the host's application list and host facts, leaves hotfix/update data untouched.
    internal static void SaveSoftware(string host, ScanResult res)
    {
        string now = DateTime.UtcNow.ToString("yyyy-MM-dd HH:mm:ss");
        lock (Gate)
        {
            using var c = Open();
            using var tx = c.BeginTransaction();
            ApplyFacts(c, tx, host, res);
            ApplySoftware(c, tx, host, res, now);
            using (var hist = c.CreateCommand())
            {
                hist.Transaction = tx;
                hist.CommandText = "INSERT INTO scan_history(host,ts,status,message) VALUES($h,$t,$st,$m)";
                P(hist, "$h", host); P(hist, "$t", now); P(hist, "$st", res.Status); P(hist, "$m", "Software scan: " + res.Message);
                hist.ExecuteNonQuery();
            }
            tx.Commit();
        }
    }

    // Installed applications only: no patches, no leftovers from older scans, one row per host + application + version.
    internal static List<(string Host, InstalledApp A, string FoundUtc, string FirstSeen)> LoadApplications(IEnumerable<string>? hosts = null)
        => LoadSoftware(hosts)
            .Where(r => !SoftwareScanner.PatchNameRx.IsMatch(r.A.Name) && r.A.Arch is not ("user" or "store"))
            .GroupBy(r => (r.Host.ToLowerInvariant(), SoftwareScanner.AppKey(r.A.Name, r.A.Version)))
            .Select(g => g.First()).ToList();

    internal static List<(string Host, InstalledApp A, string FoundUtc, string FirstSeen)> LoadSoftware(IEnumerable<string>? hosts = null)
    {
        var filter = hosts == null ? null : new HashSet<string>(hosts, StringComparer.OrdinalIgnoreCase);
        var list = new List<(string, InstalledApp, string, string)>();
        using var c = Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT host,name,version,publisher,install_date,location,size_mb,arch,category,microsoft,found_utc,first_seen FROM software ORDER BY host,name";
        using var r = cmd.ExecuteReader();
        string S(int i) => r.IsDBNull(i) ? "" : r.GetString(i);
        while (r.Read())
        {
            string h = r.GetString(0);
            if (filter != null && !filter.Contains(h)) continue;
            list.Add((h, new InstalledApp(S(1), S(2), S(3), S(4), S(5), r.IsDBNull(6) ? 0 : r.GetDouble(6), S(7), "HKLM", S(8), !r.IsDBNull(9) && r.GetInt64(9) != 0), S(10), S(11)));
        }
        return list;
    }

    internal static List<(string Ts, string Host, string Kind, string Name, string OldV, string NewV, string Publisher, string Category, bool Microsoft)> LoadSoftwareChanges(IEnumerable<string>? hosts, int days)
    {
        var filter = hosts == null ? null : new HashSet<string>(hosts, StringComparer.OrdinalIgnoreCase);
        var list = new List<(string, string, string, string, string, string, string, string, bool)>();
        using var c = Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT ts,host,kind,name,old_version,new_version,publisher,category,microsoft FROM software_changes WHERE ts >= $since ORDER BY ts DESC, host LIMIT 20000";
        P(cmd, "$since", DateTime.UtcNow.AddDays(-Math.Max(1, days)).ToString("yyyy-MM-dd HH:mm:ss"));
        using var r = cmd.ExecuteReader();
        string S(int i) => r.IsDBNull(i) ? "" : r.GetString(i);
        while (r.Read())
        {
            if (filter != null && !filter.Contains(S(1))) continue;
            list.Add((S(0), S(1), S(2), S(3), S(4), S(5), S(6), S(7), !r.IsDBNull(8) && r.GetInt64(8) != 0));
        }
        return list;
    }

    // Replaces the stored missing-update list for one host. The list and the counters change together or not at all.
    // A failed search keeps the last good list and only records the failure.
    static void ApplyUpdates(SqliteConnection c, SqliteTransaction tx, string host, ScanResult res, string now)
    {
        if (res.UpdatesStatus.Length == 0) return;   // no search was attempted in this scan
        if (res.UpdatesStatus == "OK" && res.Updates != null)
        {
            using (var del = c.CreateCommand())
            {
                del.Transaction = tx;
                del.CommandText = "DELETE FROM missing_updates WHERE host=$h";
                P(del, "$h", host);
                del.ExecuteNonQuery();
            }
            using (var ins = c.CreateCommand())
            {
                ins.Transaction = tx;
                ins.CommandText = "INSERT OR REPLACE INTO missing_updates(host,update_id,kb,title,classification,product,severity,released,size_bytes,reboot,downloaded,mandatory,found_utc) VALUES($h,$id,$kb,$ti,$cl,$pr,$sv,$rl,$sz,$rb,$dl,$md,$t)";
                var ph = ins.Parameters.Add("$h", SqliteType.Text); var pid = ins.Parameters.Add("$id", SqliteType.Text);
                var pkb = ins.Parameters.Add("$kb", SqliteType.Text); var pti = ins.Parameters.Add("$ti", SqliteType.Text);
                var pcl = ins.Parameters.Add("$cl", SqliteType.Text); var ppr = ins.Parameters.Add("$pr", SqliteType.Text);
                var psv = ins.Parameters.Add("$sv", SqliteType.Text); var prl = ins.Parameters.Add("$rl", SqliteType.Text);
                var psz = ins.Parameters.Add("$sz", SqliteType.Integer); var prb = ins.Parameters.Add("$rb", SqliteType.Text);
                var pdl = ins.Parameters.Add("$dl", SqliteType.Integer); var pmd = ins.Parameters.Add("$md", SqliteType.Integer);
                var pt = ins.Parameters.Add("$t", SqliteType.Text);
                foreach (var u in res.Updates)
                {
                    ph.Value = host; pid.Value = u.UpdateId; pkb.Value = u.Kb; pti.Value = u.Title; pcl.Value = u.Classification;
                    ppr.Value = u.Product; psv.Value = u.Severity; prl.Value = u.Released?.ToString("yyyy-MM-dd") ?? (object)DBNull.Value;
                    psz.Value = u.SizeBytes; prb.Value = u.Reboot; pdl.Value = u.Downloaded ? 1 : 0; pmd.Value = u.Mandatory ? 1 : 0; pt.Value = now;
                    ins.ExecuteNonQuery();
                }
            }
            using var up = c.CreateCommand();
            up.Transaction = tx;
            up.CommandText = "UPDATE devices SET pending=$n, upd_scan=$t, upd_status='OK', upd_msg=$m, upd_reboot=$rb, upd_bytes=$by, missing_kbs=$mk, oldest_missing_days=$omd WHERE host=$h";
            P(up, "$n", res.Updates.Count); P(up, "$t", now); P(up, "$m", res.UpdatesMessage);
            P(up, "$rb", res.Updates.Count(u => u.Reboot is "Always" or "May request")); P(up, "$by", res.Updates.Sum(u => u.SizeBytes)); P(up, "$h", host);
            P(up, "$mk", string.Join(", ", res.Updates.Where(u => !string.IsNullOrEmpty(u.Kb)).Select(u => u.Kb)));
            var oldestRel = res.Updates.Where(u => u.Released != null).Select(u => u.Released!.Value).Cast<DateTime?>().Min();
            P(up, "$omd", oldestRel.HasValue ? (int)Math.Floor((DateTime.UtcNow - oldestRel.Value).TotalDays) : (object)DBNull.Value);
            up.ExecuteNonQuery();
        }
        else
        {
            // WUA attempted but failed: record attempt time + status. Keep last good pending / missing_kbs
            // so compliance still reflects the last successful search (stale-but-known beats empty).
            using var up = c.CreateCommand();
            up.Transaction = tx;
            up.CommandText = "UPDATE devices SET upd_scan=$t, upd_status=$st, upd_msg=$m WHERE host=$h";
            P(up, "$t", now); P(up, "$st", res.UpdatesStatus); P(up, "$m", res.UpdatesMessage); P(up, "$h", host);
            up.ExecuteNonQuery();
        }
    }

    // Result of an updates-only search: replaces the host's missing-update list, leaves the WMI inventory untouched.
    internal static void SaveUpdates(string host, ScanResult res)
    {
        string now = DateTime.UtcNow.ToString("yyyy-MM-dd HH:mm:ss");
        lock (Gate)
        {
            using var c = Open();
            using var tx = c.BeginTransaction();
            ApplyUpdates(c, tx, host, res, now);
            using (var hist = c.CreateCommand())
            {
                hist.Transaction = tx;
                hist.CommandText = "INSERT INTO scan_history(host,ts,status,pending,message) VALUES($h,$t,$st,$p,$m)";
                P(hist, "$h", host); P(hist, "$t", now); P(hist, "$st", res.Status); P(hist, "$p", res.Pending); P(hist, "$m", "Updates search: " + res.Message);
                hist.ExecuteNonQuery();
            }
            tx.Commit();
        }
    }

    internal static List<(string Host, MissingUpdate U, string FoundUtc)> LoadMissing(IEnumerable<string>? hosts = null)
    {
        var filter = hosts == null ? null : new HashSet<string>(hosts, StringComparer.OrdinalIgnoreCase);
        var list = new List<(string, MissingUpdate, string)>();
        using var c = Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT host,update_id,kb,title,classification,product,severity,released,size_bytes,reboot,downloaded,mandatory,found_utc FROM missing_updates ORDER BY host";
        using var r = cmd.ExecuteReader();
        string S(int i) => r.IsDBNull(i) ? "" : r.GetString(i);
        while (r.Read())
        {
            string h = r.GetString(0);
            if (filter != null && !filter.Contains(h)) continue;
            DateTime? rel = DateTime.TryParse(S(7), System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.None, out var dt) ? dt : null;
            list.Add((h, new MissingUpdate(S(2), S(3), S(1), S(4), S(5), S(6), rel, r.IsDBNull(8) ? 0 : r.GetInt64(8), S(9),
                !r.IsDBNull(10) && r.GetInt64(10) != 0, !r.IsDBNull(11) && r.GetInt64(11) != 0), S(12)));
        }
        return list;
    }

    static DataTable ReadTable(SqliteCommand cmd, (string Name, Type Type)[] cols)
    {
        var t = new DataTable();
        foreach (var (n, ty) in cols) t.Columns.Add(n, ty);
        using var r = cmd.ExecuteReader();
        t.BeginLoadData();
        while (r.Read())
        {
            var row = t.NewRow();
            for (int i = 0; i < cols.Length; i++) row[i] = r.IsDBNull(i) ? DBNull.Value : r.GetValue(i);
            t.Rows.Add(row);
        }
        t.EndLoadData();
        return t;
    }

    // Compliance is computed at read time so changing the "stale after N days" threshold needs no rescan.
    internal static DataTable LoadGrid(int staleDays)
    {
        using var c = Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = @"SELECT host AS Host, auth AS Auth, os AS OS,
  CASE WHEN status IS NOT NULL AND status <> 'OK' THEN 'Scan failed'
       WHEN upd_status IS NOT NULL AND upd_status <> '' AND upd_status <> 'OK' THEN 'Updates check failed'
       WHEN last_scan IS NULL THEN 'Not scanned'
       WHEN last_patch IS NULL THEN 'No patch data'
       WHEN julianday('now') - julianday(last_patch) > $days THEN 'Stale'
       WHEN pending > 0 THEN 'Updates pending'
       WHEN reboot = 'Yes' THEN 'Reboot pending'
       ELSE 'Compliant' END AS Compliance,
  CASE WHEN last_patch IS NULL THEN NULL ELSE CAST(julianday('now') - julianday(last_patch) AS INTEGER) END AS DaysSincePatch,
  last_patch AS LastPatch, hotfix_count AS Hotfixes, pending AS PendingUpdates,
  missing_kbs AS MissingKBs,
  oldest_missing_days AS OldestMissingDays,
  upd_reboot AS UpdatesNeedReboot, upd_scan AS UpdatesScanUtc, upd_status AS UpdatesStatus, reboot AS RebootPending,
  reboot_reasons AS RebootReason, last_boot AS LastBootUtc, last_scan AS LastScanUtc, status AS Status,
  fail_count AS Failures, source AS Source, upd_msg AS UpdatesNote,
  sw_count AS Apps, sw_third AS ThirdPartyApps, sw_scan AS SoftwareScanUtc, sw_status AS SoftwareStatus,
  sw_msg AS SoftwareNote,
  manufacturer AS Manufacturer, model AS Model, serial AS Serial, os_version AS OSVersion, os_build AS OSBuild, os_arch AS OSArch,
  ram_gb AS RamGB, disk_free_gb AS FreeCGB, disk_size_gb AS SizeCGB, cpu AS CPU, bios_version AS BIOS, last_user AS LoggedOnUser, domain AS Domain, os_install AS OSInstalled,
  result AS Result
FROM devices ORDER BY host";
        P(cmd, "$days", staleDays);
        var table = ReadTable(cmd, new[]
        {
            ("Host", typeof(string)), ("Auth", typeof(string)), ("OS", typeof(string)), ("Compliance", typeof(string)),
            ("DaysSincePatch", typeof(long)), ("LastPatch", typeof(string)), ("Hotfixes", typeof(long)),
            ("PendingUpdates", typeof(long)), ("MissingKBs", typeof(string)), ("OldestMissingDays", typeof(long)),
            ("UpdatesNeedReboot", typeof(long)), ("UpdatesScanUtc", typeof(string)), ("UpdatesStatus", typeof(string)),
            ("RebootPending", typeof(string)), ("RebootReason", typeof(string)),
            ("LastBootUtc", typeof(string)), ("LastScanUtc", typeof(string)), ("Status", typeof(string)),
            ("Failures", typeof(long)), ("Source", typeof(string)), ("UpdatesNote", typeof(string)),
            ("Apps", typeof(long)), ("ThirdPartyApps", typeof(long)), ("SoftwareScanUtc", typeof(string)), ("SoftwareStatus", typeof(string)), ("SoftwareNote", typeof(string)),
            ("Manufacturer", typeof(string)), ("Model", typeof(string)), ("Serial", typeof(string)), ("OSVersion", typeof(string)), ("OSBuild", typeof(string)), ("OSArch", typeof(string)),
            ("RamGB", typeof(double)), ("FreeCGB", typeof(double)), ("SizeCGB", typeof(double)), ("CPU", typeof(string)), ("BIOS", typeof(string)),
            ("LoggedOnUser", typeof(string)), ("Domain", typeof(string)), ("OSInstalled", typeof(string)), ("Result", typeof(string))
        });
        // OS support check (computed from the stored OS name and build; see OsLifecycle.cs)
        foreach (var n in new[] { "OSRelease", "OSSupport", "OSSupportEnds", "OSSupportNote" }) table.Columns.Add(n, typeof(string));
        table.BeginLoadData();
        foreach (DataRow r in table.Rows)
        {
            if (r["OSBuild"] is DBNull || r["OS"] is DBNull) { r["OSSupport"] = ""; continue; }
            var (rel, st, ends, note) = OsLifecycle.Check(Convert.ToString(r["OS"]), Convert.ToString(r["OSBuild"]), DateTime.Today);
            r["OSRelease"] = rel; r["OSSupport"] = st; r["OSSupportEnds"] = ends; r["OSSupportNote"] = note;
        }
        table.EndLoadData();
        return table;
    }

    internal static DataTable LoadHistory()
    {
        using var c = Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT ts AS TimeUtc, host AS Host, status AS Status, hotfix_count AS Hotfixes, last_patch AS LastPatch, reboot AS RebootPending, pending AS PendingUpdates, message AS Message FROM scan_history ORDER BY ts DESC";
        return ReadTable(cmd, new[]
        {
            ("TimeUtc", typeof(string)), ("Host", typeof(string)), ("Status", typeof(string)), ("Hotfixes", typeof(long)),
            ("LastPatch", typeof(string)), ("RebootPending", typeof(string)), ("PendingUpdates", typeof(long)), ("Message", typeof(string))
        });
    }

    internal static string Summarize(DataTable t)
    {
        var g = t.AsEnumerable().GroupBy(r => r.Field<string>("Compliance") ?? "?").ToDictionary(x => x.Key, x => x.Count());
        int Get(string k) => g.TryGetValue(k, out var n) ? n : 0;
        return $"Total {t.Rows.Count} | Compliant {Get("Compliant")} | Stale {Get("Stale")} | Updates pending {Get("Updates pending")} | Updates check failed {Get("Updates check failed")} | Reboot pending {Get("Reboot pending")} | Scan failed {Get("Scan failed")} | No patch data {Get("No patch data")} | Not scanned {Get("Not scanned")}";
    }
}

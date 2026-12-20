using System;
using System.Collections.Generic;
using Microsoft.Data.Sqlite;

namespace WinPatchMonitor;

// Storage for the risk-prioritization feeds (CISA KEV, Microsoft KB-to-CVE map, EPSS).
internal sealed record KevEntry(string Cve, string Vendor, string Product, string Name, string DateAdded, string DueDate, bool Ransomware);
internal sealed record KbCve(string Kb, string Cve, double Cvss, bool Exploited, bool Likely);
internal sealed record EpssEntry(string Cve, double Score, double Percentile);

internal static partial class Store
{
    static void EnsureRiskTables(SqliteConnection c)
    {
        Exec(c, "CREATE TABLE IF NOT EXISTS kev (cve TEXT PRIMARY KEY COLLATE NOCASE, vendor TEXT, product TEXT, name TEXT, date_added TEXT, due_date TEXT, ransomware INTEGER)");
        Exec(c, "CREATE TABLE IF NOT EXISTS kb_cves (kb TEXT NOT NULL, cve TEXT NOT NULL COLLATE NOCASE, cvss REAL, exploited INTEGER, likely INTEGER, PRIMARY KEY (kb, cve))");
        Exec(c, "CREATE INDEX IF NOT EXISTS ix_kb_cves_cve ON kb_cves(cve)");
        Exec(c, "CREATE TABLE IF NOT EXISTS epss (cve TEXT PRIMARY KEY COLLATE NOCASE, score REAL, percentile REAL)");
        Exec(c, "CREATE TABLE IF NOT EXISTS risk_meta (key TEXT PRIMARY KEY, value TEXT)");
    }

    internal static void SaveKev(IEnumerable<KevEntry> items)
    {
        lock (Gate)
        {
            using var c = Open(); EnsureRiskTables(c);
            using var tx = c.BeginTransaction();
            using (var del = c.CreateCommand()) { del.Transaction = tx; del.CommandText = "DELETE FROM kev"; del.ExecuteNonQuery(); }
            foreach (var k in items)
            {
                using var ins = c.CreateCommand(); ins.Transaction = tx;
                ins.CommandText = "INSERT OR REPLACE INTO kev(cve,vendor,product,name,date_added,due_date,ransomware) VALUES($c,$v,$p,$n,$a,$d,$r)";
                P(ins, "$c", k.Cve); P(ins, "$v", k.Vendor); P(ins, "$p", k.Product); P(ins, "$n", k.Name); P(ins, "$a", k.DateAdded); P(ins, "$d", k.DueDate); P(ins, "$r", k.Ransomware ? 1 : 0);
                ins.ExecuteNonQuery();
            }
            tx.Commit();
        }
    }

    // Merges (never wipes): a month that failed to download keeps whatever was stored before.
    internal static void SaveKbCves(IEnumerable<KbCve> items)
    {
        lock (Gate)
        {
            using var c = Open(); EnsureRiskTables(c);
            using var tx = c.BeginTransaction();
            foreach (var k in items)
            {
                using var ins = c.CreateCommand(); ins.Transaction = tx;
                ins.CommandText = "INSERT OR REPLACE INTO kb_cves(kb,cve,cvss,exploited,likely) VALUES($k,$c,$s,$e,$l)";
                P(ins, "$k", k.Kb); P(ins, "$c", k.Cve); P(ins, "$s", k.Cvss); P(ins, "$e", k.Exploited ? 1 : 0); P(ins, "$l", k.Likely ? 1 : 0);
                ins.ExecuteNonQuery();
            }
            tx.Commit();
        }
    }

    internal static void SaveEpss(IEnumerable<EpssEntry> items)
    {
        lock (Gate)
        {
            using var c = Open(); EnsureRiskTables(c);
            using var tx = c.BeginTransaction();
            foreach (var e in items)
            {
                using var ins = c.CreateCommand(); ins.Transaction = tx;
                ins.CommandText = "INSERT OR REPLACE INTO epss(cve,score,percentile) VALUES($c,$s,$p)";
                P(ins, "$c", e.Cve); P(ins, "$s", e.Score); P(ins, "$p", e.Percentile);
                ins.ExecuteNonQuery();
            }
            tx.Commit();
        }
    }

    internal static void SetRiskMeta(string key, string value)
    {
        lock (Gate)
        {
            using var c = Open(); EnsureRiskTables(c);
            using var cmd = c.CreateCommand();
            cmd.CommandText = "INSERT OR REPLACE INTO risk_meta(key,value) VALUES($k,$v)";
            P(cmd, "$k", key); P(cmd, "$v", value);
            cmd.ExecuteNonQuery();
        }
    }

    internal static Dictionary<string, string> LoadRiskMeta()
    {
        var d = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        using var c = Open(); EnsureRiskTables(c);
        using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT key,value FROM risk_meta";
        using var r = cmd.ExecuteReader();
        while (r.Read()) d[r.GetString(0)] = r.IsDBNull(1) ? "" : r.GetString(1);
        return d;
    }

    internal static Dictionary<string, KevEntry> LoadKev()
    {
        var d = new Dictionary<string, KevEntry>(StringComparer.OrdinalIgnoreCase);
        using var c = Open(); EnsureRiskTables(c);
        using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT cve,vendor,product,name,date_added,due_date,ransomware FROM kev";
        using var r = cmd.ExecuteReader();
        string S(int i) => r.IsDBNull(i) ? "" : r.GetString(i);
        while (r.Read()) d[S(0)] = new KevEntry(S(0), S(1), S(2), S(3), S(4), S(5), !r.IsDBNull(6) && r.GetInt64(6) != 0);
        return d;
    }

    internal static List<KbCve> LoadKbCves()
    {
        var list = new List<KbCve>();
        using var c = Open(); EnsureRiskTables(c);
        using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT kb,cve,cvss,exploited,likely FROM kb_cves";
        using var r = cmd.ExecuteReader();
        while (r.Read()) list.Add(new KbCve(r.GetString(0), r.GetString(1), r.IsDBNull(2) ? 0 : r.GetDouble(2), !r.IsDBNull(3) && r.GetInt64(3) != 0, !r.IsDBNull(4) && r.GetInt64(4) != 0));
        return list;
    }

    internal static Dictionary<string, EpssEntry> LoadEpss()
    {
        var d = new Dictionary<string, EpssEntry>(StringComparer.OrdinalIgnoreCase);
        using var c = Open(); EnsureRiskTables(c);
        using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT cve,score,percentile FROM epss";
        using var r = cmd.ExecuteReader();
        while (r.Read()) d[r.GetString(0)] = new EpssEntry(r.GetString(0), r.IsDBNull(1) ? 0 : r.GetDouble(1), r.IsDBNull(2) ? 0 : r.GetDouble(2));
        return d;
    }

    internal static List<string> LoadKbCveIds()
    {
        var list = new List<string>();
        using var c = Open(); EnsureRiskTables(c);
        using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT DISTINCT cve FROM kb_cves";
        using var r = cmd.ExecuteReader();
        while (r.Read()) list.Add(r.GetString(0));
        return list;
    }
}

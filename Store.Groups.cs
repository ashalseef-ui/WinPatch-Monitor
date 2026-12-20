using System;
using System.Collections.Generic;
using Microsoft.Data.Sqlite;

namespace WinPatchMonitor;

// Extra per-device facts that feed the automatic device groups.
internal static partial class Store
{
    // host -> AD distinguishedName (from AD discovery). Only non-empty values are written.
    internal static void SetOu(IDictionary<string, string> ous)
    {
        if (ous.Count == 0) return;
        lock (Gate)
        {
            using var c = Open();
            using var tx = c.BeginTransaction();
            using var cmd = c.CreateCommand();
            cmd.Transaction = tx;
            cmd.CommandText = "UPDATE devices SET ou=$o WHERE host=$h";
            var po = cmd.Parameters.Add("$o", SqliteType.Text);
            var ph = cmd.Parameters.Add("$h", SqliteType.Text);
            foreach (var kv in ous) { if (kv.Value.Length == 0) continue; ph.Value = kv.Key; po.Value = kv.Value; cmd.ExecuteNonQuery(); }
            tx.Commit();
        }
    }

    internal static Dictionary<string, string> LoadOu()
    {
        var d = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        using var c = Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT host,ou FROM devices WHERE ou IS NOT NULL AND ou<>''";
        using var r = cmd.ExecuteReader();
        while (r.Read()) d[r.GetString(0)] = r.GetString(1);
        return d;
    }

    // host -> all stored IP addresses of its IP-enabled adapters (from the hardware scan).
    internal static Dictionary<string, List<string>> LoadHostIps()
    {
        var d = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
        using var c = Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT host,ips FROM host_nics WHERE ips IS NOT NULL AND ips<>''";
        using var r = cmd.ExecuteReader();
        while (r.Read())
        {
            string h = r.GetString(0);
            if (!d.TryGetValue(h, out var list)) d[h] = list = new List<string>();
            foreach (var ip in r.GetString(1).Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries)) list.Add(ip);
        }
        return d;
    }
}

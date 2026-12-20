using System;
using System.IO;
using System.Linq;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Data.Sqlite;

namespace WinPatchMonitor;

internal static partial class Store
{
    // One consistent copy of the inventory per day in a "backups" folder next to inventory.db (SQLite online backup, safe while the
    // program is running). Keeps the newest N copies (setting backup_keep, default 14; 0 turns backups off). Never throws.
    // Backups contain the same sensitive data as the database and get the same restricted permissions.
    internal static void TryDailyBackup()
    {
        try
        {
            int keep = GetInt("backup_keep", 14, 0, 365);
            if (keep == 0 || !File.Exists(DbPath)) return;
            string dir = Path.Combine(Path.GetDirectoryName(Path.GetFullPath(DbPath))!, "backups");
            Directory.CreateDirectory(dir);
            string target = Path.Combine(dir, "inventory-" + DateTime.Now.ToString("yyyyMMdd") + ".db");
            if (File.Exists(target)) return;
            string tmp = target + ".tmp";
            if (File.Exists(tmp)) File.Delete(tmp);
            using (var src = Open())
            using (var dst = new SqliteConnection($"Data Source={tmp}"))
            {
                dst.Open();
                src.BackupDatabase(dst);
            }
            SqliteConnection.ClearAllPools();
            File.Move(tmp, target);
            HardenFile(target);
            foreach (var old in Directory.GetFiles(dir, "inventory-*.db").OrderByDescending(f => f, StringComparer.OrdinalIgnoreCase).Skip(keep))
                try { File.Delete(old); } catch { }
            DiagLog.Write("-", "backup", "Inventory backup written: " + target);
        }
        catch (Exception ex) { DiagLog.Write("-", "backup", "Backup failed: " + ex.Message); }
    }

    // Logs a warning when ordinary users can change files in the program folder (they could replace the .exe or the settings files).
    internal static void WarnIfFolderWritableByOthers()
    {
        try
        {
            string dir = Path.GetDirectoryName(Path.GetFullPath(DbPath))!;
            var rules = new DirectoryInfo(dir).GetAccessControl().GetAccessRules(true, true, typeof(SecurityIdentifier));
            foreach (FileSystemAccessRule r in rules)
            {
                if (r.AccessControlType != AccessControlType.Allow) continue;
                var sid = (SecurityIdentifier)r.IdentityReference;
                bool broad = sid.IsWellKnown(WellKnownSidType.BuiltinUsersSid) || sid.IsWellKnown(WellKnownSidType.AuthenticatedUserSid) || sid.IsWellKnown(WellKnownSidType.WorldSid);
                const FileSystemRights write = FileSystemRights.WriteData | FileSystemRights.AppendData | FileSystemRights.Modify | FileSystemRights.FullControl;
                if (broad && (r.FileSystemRights & write) != 0)
                {
                    DiagLog.Write("-", "security", "WARNING: ordinary users can write to " + dir + ". Restrict this folder to IT staff: the program, inventory.db and the settings files should not be editable by everyone.");
                    return;
                }
            }
        }
        catch { }
    }
}

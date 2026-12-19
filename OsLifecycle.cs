using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text.RegularExpressions;

namespace WinPatchMonitor;

// Operating-system support check, built from the build number and OS name already collected by the scan.
// Dates are Microsoft's end-of-servicing / end-of-support dates (checked Dec 2026). Windows client dates depend on the edition:
// Home/Pro end earlier than Enterprise/Education; LTSC/LTSB and Server follow their own lifecycle.
// Extended Security Updates (ESU) are not detected; the note column says where they can apply. Edit the tables below to change a date.
internal static class OsLifecycle
{
    static DateTime D(string s) => DateTime.ParseExact(s, "yyyy-MM-dd", CultureInfo.InvariantCulture);

    // build -> (Windows version name, Home/Pro end, Enterprise/Education end)
    static readonly Dictionary<int, (string Name, string HomePro, string Ent)> Client = new()
    {
        [2600] = ("Windows XP", "2014-04-08", "2014-04-08"),
        [7601] = ("Windows 7", "2020-01-14", "2020-01-14"),
        [9200] = ("Windows 8", "2016-01-12", "2016-01-12"),
        [9600] = ("Windows 8.1", "2023-01-10", "2023-01-10"),
        [10240] = ("Windows 10 1507", "2017-05-09", "2017-05-09"),
        [10586] = ("Windows 10 1511", "2017-10-10", "2017-10-10"),
        [14393] = ("Windows 10 1607", "2018-04-10", "2019-04-09"),
        [15063] = ("Windows 10 1703", "2018-10-09", "2019-10-08"),
        [16299] = ("Windows 10 1709", "2019-04-09", "2020-10-13"),
        [17134] = ("Windows 10 1803", "2019-11-12", "2021-05-11"),
        [17763] = ("Windows 10 1809", "2020-11-10", "2021-05-11"),
        [18362] = ("Windows 10 1903", "2020-12-08", "2020-12-08"),
        [18363] = ("Windows 10 1909", "2021-05-11", "2022-05-10"),
        [19041] = ("Windows 10 2004", "2021-12-14", "2021-12-14"),
        [19042] = ("Windows 10 20H2", "2022-05-10", "2023-05-09"),
        [19043] = ("Windows 10 21H1", "2022-12-13", "2022-12-13"),
        [19044] = ("Windows 10 21H2", "2023-06-13", "2024-06-11"),
        [19045] = ("Windows 10 22H2", "2025-10-14", "2025-10-14"),
        [22000] = ("Windows 11 21H2", "2023-10-10", "2024-10-08"),
        [22621] = ("Windows 11 22H2", "2024-10-08", "2025-10-14"),
        [22631] = ("Windows 11 23H2", "2025-11-11", "2026-11-10"),
        [26100] = ("Windows 11 24H2", "2026-10-13", "2027-10-12"),
        [26200] = ("Windows 11 25H2", "2027-10-12", "2028-10-10"),
    };

    // LTSC / LTSB editions: build -> end date
    static readonly Dictionary<int, string> Ltsc = new()
    {
        [10240] = "2025-10-14", [14393] = "2026-10-13", [17763] = "2029-01-09", [19044] = "2027-01-12", [26100] = "2034-10-09",
    };

    // Windows Server: build -> (name, end of extended support)
    static readonly Dictionary<int, (string Name, string End)> Server = new()
    {
        [6001] = ("Windows Server 2008", "2020-01-14"),
        [6002] = ("Windows Server 2008", "2020-01-14"),
        [7601] = ("Windows Server 2008 R2", "2020-01-14"),
        [9200] = ("Windows Server 2012", "2023-10-10"),
        [9600] = ("Windows Server 2012 R2", "2023-10-10"),
        [14393] = ("Windows Server 2016", "2027-01-12"),
        [17763] = ("Windows Server 2019", "2029-01-09"),
        [20348] = ("Windows Server 2022", "2031-10-14"),
        [26100] = ("Windows Server 2025", "2034-10-10"),
    };

    // Status: Supported | Ends soon (180 days or less) | Out of support | Unknown
    internal static (string Release, string Status, string Ends, string Note) Check(string? os, string? build, DateTime today)
    {
        string name = os ?? "";
        if (!int.TryParse(Regex.Match(build ?? "", @"\d+").Value, out int b)) return ("", "Unknown", "", "No build number from the last scan.");
        bool server = name.Contains("Server", StringComparison.OrdinalIgnoreCase);
        bool ltsc = Regex.IsMatch(name, @"LTSC|LTSB", RegexOptions.IgnoreCase);
        bool ent = Regex.IsMatch(name, @"Enterprise|Education", RegexOptions.IgnoreCase);

        string release, ends, note = "";
        if (server)
        {
            if (!Server.TryGetValue(b, out var s)) return Unknown(b, server: true);
            release = s.Name; ends = s.End;
            if (b <= 9600) note = "Paid ESU may extend support.";
        }
        else if (ltsc && Ltsc.TryGetValue(b, out var le))
        {
            release = (Client.TryGetValue(b, out var cn) ? cn.Name : "Windows") + " LTSC/LTSB"; ends = le;
        }
        else if (Client.TryGetValue(b, out var c))
        {
            release = c.Name; ends = ent ? c.Ent : c.HomePro;
            if (b == 19045) note = "Windows 10 ESU may extend support.";
            if (!ent && c.HomePro != c.Ent) note += (note.Length > 0 ? " " : "") + "Date is for Home/Pro; Enterprise/Education end " + c.Ent + ".";
        }
        else return Unknown(b, server: false);

        int days = (int)(D(ends) - today.Date).TotalDays;
        string status = days < 0 ? "Out of support" : days <= 180 ? "Ends soon" : "Supported";
        return (release, status, ends, note);
    }

    static (string, string, string, string) Unknown(int b, bool server)
    {
        // Newer than anything in the table is most likely a current release.
        int newest = server ? 26100 : 26200;
        return b > newest ? ("", "Supported", "", "Build is newer than the lifecycle table; check manually.")
                          : ("", "Unknown", "", "Build " + b + " is not in the lifecycle table (OsLifecycle.cs).");
    }
}

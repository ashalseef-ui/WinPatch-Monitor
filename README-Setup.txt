WinPatch Monitor v0.10 - setup notes
====================================

1. BUILD AND RUN
   Build_Windows.bat -> publish\WinPatchMonitor.exe

2. REPORT
   Click "Report..." in the app to write an HTML report plus device and software CSV files to a folder you choose.
   WinPatch-Report-latest.html shows: needs attention, scan problems, software changes in the last 90 days,
   remote access tools found, and products running in more than one version.
   Dated copies are kept 60 days. The report lists every installed program on every server, so keep the folder access-restricted.

3. LEAST-PRIVILEGE MONITORING ACCOUNT (recommended instead of a domain admin)
   Verify each step on ONE test server before rolling out; exact rights can differ between Windows versions and hardening policies.
   a) Create a dedicated domain account, e.g. svc-patchmon. Deny interactive and remote-desktop logon with a GPO.
   b) On each target (by GPO): add it to the local group "Distributed COM Users" (remote DCOM access).
   c) On each target: WMI Control (wmimgmt.msc) -> Properties -> Security. For BOTH root\CIMV2 and root\default
      (the registry provider used for the software list lives in root\default) grant: Enable Account, Remote Enable, Execute Methods.
   d) Firewall: allow inbound "Windows Management Instrumentation (DCOM-In)" and "(WMI-In)" from the scanner machine only.
      DCOM also uses TCP 135 and the dynamic RPC range 49152-65535.
   e) This is enough for: hotfix list, reboot state, host facts and the installed-software list (machine-wide).
      NOT enough for: missing-update search through the Windows Update Agent, which normally needs local administrator.
      Either leave "missing updates" for a separate admin-level run, or accept local admin for that feature.
      Per-user installs need rights to read other users' loaded registry hives and may need admin too.
   f) Save the account in the app (Manage credentials) and select "Saved monitoring account".

3b. SCHEDULED SCANS: EXIT CODES AND OVERLAP
   WinPatchMonitor.exe --scan-all exits with: 0 = finished, every device OK | 1 = finished, some devices had problems |
   2 = fatal error | 4 = skipped because another scan (scheduled or from the window) is running on the same inventory.
   Use these in Task Scheduler / monitoring to alert on 1 and 2. Only one scan runs per inventory at a time (scan.lock next to
   inventory.db). Unexpected program errors are written to startup-error.log next to inventory.db and the window keeps running.

3c. BACKUPS AND FOLDER SECURITY
   Once a day (at program start / scheduled scan) a consistent copy of inventory.db is written to the "backups" folder next to it and
   the newest 14 are kept (setting backup_keep; 0 = off). Copy that folder somewhere else too: it is not a disaster-recovery plan
   by itself. To restore, close the program and copy a backup over inventory.db.
   Keep the program folder writable by IT staff only. If ordinary users can write there, a warning is written to diagnostic.log.
   latest-versions.json and device-groups.json get the same restricted permissions as the database.
   Downloads (latest versions, threat feeds) use the system proxy and sign in with the current Windows account.

4. LOAD ON THE NETWORK
   Default is 20 parallel scans (maximum 100). Start there. Run the first full scan outside busy clinical hours and
   watch scan.log / diag log for time per host before raising it.
   For the missing-updates search from many servers prefer the "server default" update source (WSUS) so every server
   does not download from the internet.

5. WHAT THE SOFTWARE SCAN LISTS
   Only applications shown in Programs and Features (machine-wide, 64-bit and 32-bit entries merged, no architecture
   column). The same product and version is listed once. Windows patches/hotfixes, hidden system components, per-user
   installs and Store apps are not scanned.
   Windows hotfixes / security updates are read by the normal full scan (not "Scan software") and shown only on the
   "Microsoft patches" tab. The "By device" tab lists the installed applications of the device(s) you select.

5b. THIRD-PARTY UPDATE CHECK
   Software window > "Check latest versions" downloads the newest version of known applications from the vendor sites
   (Chrome, Firefox, Thunderbird, 7-Zip, Notepad++, Git, VS Code, PuTTY, VLC, VirtualBox, WinMerge, ShareX, Edge, OBS, Audacity, KeePassXC, qBittorrent, VeraCrypt, PowerToys and more) on THIS computer,
   so it needs internet access here; the scanned servers do not. The list is latest-versions.json in the data folder:
   add one line per application (type github, json, regex or text; json paths accept [0] or [Key=Value] selectors). New built-in feeds are appended to your file automatically, your own lines are never changed. Applications without a feed are compared with the
   newest version found on any scanned device. The "Needs update" tab and the device details window show the result.

5c. OS SUPPORT CHECK
   Every device row has OSRelease, OSSupport (Supported / Ends soon / Out of support / Unknown) and OSSupportEnds, worked
   out from the OS name and build of the last scan using the dates in OsLifecycle.cs. Client dates depend on the edition
   (Home/Pro vs Enterprise/Education, LTSC); ESU is not detected. "Ends soon" means 180 days or less. Edit the tables in
   OsLifecycle.cs to change a date.

5d. FIX FIRST (RISK RANKING OF MISSING WINDOWS UPDATES)
   Missing updates > "Fix first: rank by exploit risk" ranks every missing KB by real-world risk. Run "Check missing updates" first,
   then "Refresh threat feeds" (this computer needs internet; the scanned servers do not). Feeds: CISA Known Exploited
   Vulnerabilities (incl. the ransomware-use flag), Microsoft security update data (KB -> CVE, CVSS, exploitability) and FIRST EPSS.
   Priority: 1 Fix now = KEV + used by ransomware; 2 Urgent = on KEV or Microsoft says exploited; 3 High = EPSS >= 10%, Microsoft
   "exploitation more likely" or CVSS >= 9; 4 Medium = CVSS >= 7 or Critical/Important; 5 Low. Updates with no CVE data fall back to
   Microsoft's severity. Headless: add --refresh-risk to --scan-all; the HTML report then has a "Fix first" section.
   Covers Windows / Microsoft updates only. Third-party software is not assessed yet.

5e. DEVICE GROUPS (AUTOMATIC SEGMENTS)
   Reports & Export > "Device groups (automatic segments)". Pick "Group by": operating system, device type (server / workstation),
   network subnet, department (top-level AD OU), full AD location, compliance state, or any dimension you define. Each group shows
   its patch compliance and how many devices have Fix now / Urgent updates. Nothing is maintained by hand: groups are recomputed
   from scan data, so new or moved devices land in the right group by themselves.
   - Department / OU comes from "Discover AD" (re-run it to pick up OU moves). Manually added devices show "unknown".
   - Subnet comes from the hardware scan and is shown as /24 (the subnet mask is not collected). Use a CIDR in a rule for other sizes.
   - Business criticality, compliance scope or any other segment: edit device-groups.json (next to inventory.db, created on first use with
     disabled examples). A rule matches on Host (regex), Ou (regex on e.g. Radiology/Servers), Os (regex), Type, Subnet (CIDR list).
     First matching rule per dimension wins; a rule with no conditions is the default; unmatched devices show "Unassigned".

6. DATA PROTECTION
   inventory.db lists all installed software. At start the app restricts the database files to the current user, SYSTEM and local
   Administrators (best effort). If a scheduled task must run as a different non-admin account, set the environment
   variable WINPATCH_NO_HARDEN=1 for it. Keep the whole folder somewhere only IT can read, and use BitLocker on the machine.
   Software changes are kept 365 days, scan history 90 days.

7. SOFTWARE SCAN TIME
   The software scan makes many small WMI calls. After each host it writes the call count and duration to the diagnostic log
   ("software ... OK ... WMI calls in ... ms"). Check a few hosts before a fleet-wide run.

8. PATCH REPOSITORY (new in 0.10, read-only: it never changes a server)
   Button "Patch repository..." -> choose the central folder (local disk or share). Suggested layout:
     Windows\<system>\<YYYY-MM>\   e.g. Windows\17763-WS2019-Win10-1809\2026-12\
     ThirdParty\  Office\  Tools\  _Quarantine\  Manifest\
   System folders used (several products share one servicing line):
     6.0-WS2008  6.1-WS2008R2-Win7  6.2-WS2012  6.3-WS2012R2-Win8.1  14393-WS2016-Win10-1607  17763-WS2019-Win10-1809
     19041-Win10  20348-WS2022  22000-Win11-21H2  22621-Win11-22H2-23H2  26100-Win11-24H2-25H2-WS2025
   - Re-index: hashes new files (SHA-256), reads the KB number and architecture from the file name, checks the digital signature.
   - Import files: copies downloads to _Quarantine, checks signature + hash, then moves them to the chosen system/month folder.
     Files that are not confirmed as validly signed stay in _Quarantine unless you accept them.
   - Verify hashes: re-hashes everything and reports files that are missing or changed since they were indexed.
   - "Needs download" tab: every missing KB found by the last "Check missing updates" scans, with devices affected, whether a matching file
     is already in the repository, and a link to the Microsoft Update Catalog to download it.
   - "Device readiness" tab: which devices have all their files in the repository (ready) and which are still blocked.
   - Manifest\manifest.csv is written automatically so the repository can be audited without this tool.
   Run a full scan once first so each device has its OS version stored; the system folder is derived from it.

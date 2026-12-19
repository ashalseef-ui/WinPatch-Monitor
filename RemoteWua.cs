using System;
using System.Collections.Generic;
using System.Reflection;
using System.Runtime.ExceptionServices;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;

namespace WinPatchMonitor;

// Read-only remote Windows Update Agent search over DCOM.
// Only IUpdateSearcher.Search is called: nothing is downloaded or installed, and nothing on the target is changed
// (WUA may refresh its own catalogue metadata cache on the target while searching).
//
// ServerSelection: 2 = Microsoft Windows Update (online, ignores WSUS), 0 = whatever the target's own policy says (WSUS if configured).
internal static class RemoteWua
{
    internal const int SourceMicrosoft = 2;
    internal const int SourceServerDefault = 0;

    const string ProgId = "Microsoft.Update.Session";
    static readonly Guid FallbackClsid = new("4CB43D7F-7EEE-4906-8698-60DA1C38F2FE");
    static readonly Guid IidIDispatch = new("00020400-0000-0000-C000-000000000046");

    // Software only: driver updates are noise for server patch planning. Hidden updates are skipped on purpose.
    const string Criteria = "IsInstalled=0 and IsHidden=0 and Type='Software'";

    internal static List<MissingUpdate> Search(string host, (string Username, string Password)? creds, int serverSelection)
    {
        using var com = new ComSession(host, creds);
        string step = "connect";
        void S(string name) { step = name; DiagLog.Write(host, "wua", "step: " + name); }
        var sw = System.Diagnostics.Stopwatch.StartNew();
        DiagLog.Write(host, "wua", $"search start. account={(creds == null ? "current Windows account" : "saved account " + creds.Value.Username)} source={(serverSelection == SourceMicrosoft ? "Microsoft online" : "server default")} criteria=\"{Criteria}\"");
        try
        {
        object session = com.CreateSession();
        S("set ClientApplicationID");
        try { com.Set(session, "ClientApplicationID", "WinPatchMonitor"); } catch { /* cosmetic */ }
        S("CreateUpdateSearcher");
        object searcher = com.Call(session, "CreateUpdateSearcher") ?? throw new InvalidOperationException("Remote WUA did not return a searcher.");
        S("set Online");
        com.Set(searcher, "Online", true);
        S("set ServerSelection");
        if (serverSelection != SourceServerDefault) com.Set(searcher, "ServerSelection", serverSelection);
        S("Search");
        object result = com.Call(searcher, "Search", Criteria) ?? throw new InvalidOperationException("Remote WUA search returned nothing.");
        S("read results");
        object updates = com.Get(result, "Updates") ?? throw new InvalidOperationException("Remote WUA result has no update list.");

        int count = Convert.ToInt32(com.Get(updates, "Count"));
        var list = new List<MissingUpdate>(count);
        for (int i = 0; i < count; i++)
        {
            object? u = com.Get(updates, "Item", i);
            if (u != null) list.Add(ReadUpdate(com, u));
        }
        DiagLog.Write(host, "wua", $"search OK: {list.Count} missing updates in {sw.ElapsedMilliseconds} ms");
        return list;
        }
        catch (COMException ce)
        {
            DiagLog.Write(host, "wua", $"FAILED at step '{step}' after {sw.ElapsedMilliseconds} ms");
            DiagLog.Error(host, "wua", ce);
            if (step == "connect") ProbeActivation(host);
            throw new COMException($"{ce.Message} [failed at step: {step}]", ce.HResult);
        }
        catch (UnauthorizedAccessException ue)
        {
            DiagLog.Write(host, "wua", $"FAILED at step '{step}' after {sw.ElapsedMilliseconds} ms");
            DiagLog.Error(host, "wua", ue);
            if (step == "connect") ProbeActivation(host);
            throw new UnauthorizedAccessException($"{ue.Message} [failed at step: {step}]", ue);
        }
        catch (Exception ex)
        {
            DiagLog.Write(host, "wua", $"FAILED at step '{step}' after {sw.ElapsedMilliseconds} ms");
            DiagLog.Error(host, "wua", ex);
            throw;
        }
    }

    // Runs only after the connect step failed: tries the plain .NET activation path (no explicit security blanket) so the log shows
    // whether the denial is specific to our activation call or applies to any DCOM activation of WUA on that target.
    static void ProbeActivation(string host)
    {
        DiagLog.Write(host, "wua-probe", "connect failed; probing activation variants (diagnostic only, nothing is changed on the target)");
        object? o = null;
        try
        {
            Type? t = Type.GetTypeFromProgID(ProgId, host, throwOnError: false);
            if (t == null) { DiagLog.Write(host, "wua-probe", "GetTypeFromProgID(Microsoft.Update.Session, host) returned null"); return; }
            o = Activator.CreateInstance(t);
            DiagLog.Write(host, "wua-probe", "plain Activator.CreateInstance (default DCOM security) = SUCCEEDED. So the target allows activation; the denial comes from the explicit security settings (authentication level / identity).");
        }
        catch (Exception ex) { DiagLog.Write(host, "wua-probe", "plain Activator.CreateInstance (default DCOM security) = FAILED: " + DiagLog.Describe(ex) + "  -> the target refuses DCOM activation of Windows Update Agent for this caller regardless of settings (launch/activation permission, UAC remote token filtering, or caller not a local admin on the target)."); }
        finally { if (o != null && Marshal.IsComObject(o)) { try { Marshal.FinalReleaseComObject(o); } catch { } } }
    }

    static MissingUpdate ReadUpdate(ComSession com, object u)
    {
        string title = Str(Try(() => com.Get(u, "Title")));
        string id = "";
        try { id = Str(com.Get(com.Get(u, "Identity")!, "UpdateID")); } catch { }
        if (id.Length == 0) id = title;

        // KB: prefer the KBArticleIDs collection, fall back to "(KB1234567)" in the title.
        string kb = "";
        try
        {
            object? kbs = com.Get(u, "KBArticleIDs");
            if (kbs != null && Convert.ToInt32(com.Get(kbs, "Count")) > 0)
            {
                string first = Str(com.Get(kbs, "Item", 0));
                if (first.Length > 0) kb = first.StartsWith("KB", StringComparison.OrdinalIgnoreCase) ? first.ToUpperInvariant() : "KB" + first;
            }
        }
        catch { }
        if (kb.Length == 0)
        {
            var m = Regex.Match(title, @"\(KB(\d+)\)", RegexOptions.IgnoreCase);
            if (m.Success) kb = "KB" + m.Groups[1].Value;
        }

        string classification = "", product = "";
        try
        {
            object? cats = com.Get(u, "Categories");
            int n = cats == null ? 0 : Convert.ToInt32(com.Get(cats, "Count"));
            for (int i = 0; i < n; i++)
            {
                object? c = com.Get(cats!, "Item", i);
                if (c == null) continue;
                string type = Str(Try(() => com.Get(c, "Type")));
                string name = Str(Try(() => com.Get(c, "Name")));
                if (type.Equals("UpdateClassification", StringComparison.OrdinalIgnoreCase) && classification.Length == 0) classification = name;
                else if (type.Equals("Product", StringComparison.OrdinalIgnoreCase) && product.Length == 0) product = name;
            }
        }
        catch { }

        string reboot = "Unknown";
        try
        {
            object? ib = com.Get(u, "InstallationBehavior");
            if (ib != null)
                reboot = Convert.ToInt32(com.Get(ib, "RebootBehavior")) switch { 0 => "Never", 1 => "Always", 2 => "May request", _ => "Unknown" };
        }
        catch { }

        DateTime? released = null;
        try { if (com.Get(u, "LastDeploymentChangeTime") is DateTime dt && dt.Year >= 2000) released = dt.Date; } catch { }

        long size = 0;
        try { size = Convert.ToInt64(com.Get(u, "MaxDownloadSize")); } catch { }

        bool downloaded = false, mandatory = false;
        try { downloaded = Convert.ToBoolean(com.Get(u, "IsDownloaded")); } catch { }
        try { mandatory = Convert.ToBoolean(com.Get(u, "IsMandatory")); } catch { }

        return new MissingUpdate(kb, title, id, classification, product, Str(Try(() => com.Get(u, "MsrcSeverity"))), released, size, reboot, downloaded, mandatory);
    }

    static string Str(object? o) => (Convert.ToString(o) ?? "").Trim();
    static object? Try(Func<object?> f) { try { return f(); } catch { return null; } }

    // Friendly cause for the Windows Update / WinHTTP errors people actually hit when a server cannot reach Microsoft.
    internal static string? Hint(uint hresult) => hresult switch
    {
        0x8024402C or 0x80072EE7 => "The target cannot resolve Windows Update host names (DNS or proxy on the target).",
        0x80072EE2 or 0x8024401C => "The target timed out reaching Windows Update (internet access or proxy).",
        0x80072EFD or 0x80072EFE or 0x80240438 => "The target cannot connect to Windows Update. Check its firewall and WinHTTP proxy (netsh winhttp show proxy).",
        0x80244022 => "Windows Update returned HTTP 503 (service busy). Retry later.",
        0x80244010 => "Windows Update metadata loop on the target. Retry; if it repeats, reset Windows Update components on that server.",
        0x80070005 => "Access denied by DCOM/WUA on the target. WMI working does not prove this: check Component Services launch/activation rights, that the account is a local administrator on the target (remote UAC filtering for local accounts: LocalAccountTokenFilterPolicy), and try a domain FQDN instead of an IP/short name.",
        0x80070422 => "The Windows Update service (wuauserv) is disabled on the target.",
        _ => null
    };

    // Owns the remote COM objects and, for a saved account, the explicit DCOM identity.
    sealed class ComSession : IDisposable
    {
        const uint ClsctxRemoteServer = 0x10;
        const uint AuthnDefault = 0xFFFFFFFF, AuthnWinNt = 10, AuthzNone = 0, LevelPktPrivacy = 6, ImpImpersonate = 3, SecWinNtAuthIdentityUnicode = 2;

        [StructLayout(LayoutKind.Sequential)]
        struct AuthIdentity { public IntPtr User; public uint UserLength; public IntPtr Domain; public uint DomainLength; public IntPtr Password; public uint PasswordLength; public uint Flags; }
        [StructLayout(LayoutKind.Sequential)]
        struct AuthInfo { public uint AuthnSvc; public uint AuthzSvc; public IntPtr ServerPrincName; public uint AuthnLevel; public uint ImpLevel; public IntPtr AuthIdentityData; public uint Capabilities; }
        [StructLayout(LayoutKind.Sequential)]
        struct ServerInfo { public uint Reserved1; public IntPtr Name; public IntPtr Auth; public uint Reserved2; }
        [StructLayout(LayoutKind.Sequential)]
        struct MultiQi { public IntPtr Iid; public IntPtr Itf; public int Hr; }

        [DllImport("ole32.dll")]
        static extern int CoCreateInstanceEx(ref Guid clsid, IntPtr outer, uint ctx, IntPtr serverInfo, uint count, [In, Out] MultiQi[] results);
        [DllImport("ole32.dll")]
        static extern int CoSetProxyBlanket(IntPtr proxy, uint authnSvc, uint authzSvc, IntPtr serverPrincName, uint authnLevel, uint impLevel, IntPtr authInfo, uint capabilities);

        readonly string host;
        readonly bool local;   // target is this very PC: use normal local COM activation, no DCOM network hop, no explicit blanket
        readonly List<object> held = new();
        IntPtr identity = IntPtr.Zero, userP = IntPtr.Zero, domainP = IntPtr.Zero, passP = IntPtr.Zero;
        int passLen;

        internal ComSession(string host, (string Username, string Password)? creds)
        {
            this.host = host;
            local = Scanner.IsLocal(host);
            if (local || creds == null) return;
            string user = creds.Value.Username, domain = "";
            int slash = user.IndexOf('\\');
            if (slash > 0) { domain = user.Substring(0, slash); user = user.Substring(slash + 1); }   // DOMAIN\user; a UPN (user@domain) is passed whole
            userP = Marshal.StringToCoTaskMemUni(user);
            domainP = domain.Length > 0 ? Marshal.StringToCoTaskMemUni(domain) : IntPtr.Zero;
            passP = Marshal.StringToCoTaskMemUni(creds.Value.Password);
            passLen = creds.Value.Password.Length;
            var id = new AuthIdentity
            {
                User = userP, UserLength = (uint)user.Length, Domain = domainP, DomainLength = (uint)domain.Length,
                Password = passP, PasswordLength = (uint)passLen, Flags = SecWinNtAuthIdentityUnicode
            };
            identity = Marshal.AllocCoTaskMem(Marshal.SizeOf<AuthIdentity>());
            Marshal.StructureToPtr(id, identity, false);
        }

        internal object CreateSession()
        {
            if (local)
            {
                DiagLog.Write(host, "wua", "target is this PC: using local COM activation (no remote DCOM)");
                Type? lt = Type.GetTypeFromProgID(ProgId, throwOnError: false);
                if (lt == null) throw new InvalidOperationException("Windows Update Agent COM class is not registered on this PC.");
                return Track(Activator.CreateInstance(lt) ?? throw new InvalidOperationException("Cannot create local WUA session."))!;
            }

            // Both modes: activate with CoCreateInstanceEx, then set the proxy blanket to PKT_PRIVACY + IMPERSONATE.
            // Current account = no explicit identity (caller's token). Saved account = explicit identity.
            // (Activator.CreateInstance leaves the proxy at the machine default, usually IDENTIFY, which WUA can refuse.)
            Guid clsid = LocalClsid();
            IntPtr nameP = Marshal.StringToCoTaskMemUni(host), authP = IntPtr.Zero, srvP = IntPtr.Zero, iidP = IntPtr.Zero;
            try
            {
                authP = Marshal.AllocCoTaskMem(Marshal.SizeOf<AuthInfo>());
                Marshal.StructureToPtr(new AuthInfo
                {
                    AuthnSvc = AuthnWinNt, AuthzSvc = AuthzNone, ServerPrincName = IntPtr.Zero, AuthnLevel = LevelPktPrivacy,
                    ImpLevel = ImpImpersonate, AuthIdentityData = identity, Capabilities = 0
                }, authP, false);   // identity is IntPtr.Zero for the current account
                srvP = Marshal.AllocCoTaskMem(Marshal.SizeOf<ServerInfo>());
                Marshal.StructureToPtr(new ServerInfo { Name = nameP, Auth = identity != IntPtr.Zero ? authP : IntPtr.Zero }, srvP, false);
                iidP = Marshal.AllocCoTaskMem(16);
                Marshal.Copy(IidIDispatch.ToByteArray(), 0, iidP, 16);

                var qi = new[] { new MultiQi { Iid = iidP } };
                DiagLog.Write(host, "wua", $"CoCreateInstanceEx CLSID={clsid:B} explicitIdentity={(identity != IntPtr.Zero)} authnLevel=PKT_PRIVACY imp=IMPERSONATE");
                int hr = CoCreateInstanceEx(ref clsid, IntPtr.Zero, ClsctxRemoteServer, srvP, 1, qi);
                DiagLog.Write(host, "wua", $"CoCreateInstanceEx hr=0x{(uint)hr:X8} interfaceHr=0x{(uint)qi[0].Hr:X8}");
                if (hr < 0) Marshal.ThrowExceptionForHR(hr);
                if (qi[0].Hr < 0) Marshal.ThrowExceptionForHR(qi[0].Hr);
                try
                {
                    int bhr = SetBlanket(qi[0].Itf);
                    DiagLog.Write(host, "wua", $"CoSetProxyBlanket hr=0x{(uint)bhr:X8}");
                    if (bhr < 0) Marshal.ThrowExceptionForHR(bhr);
                    return Track(Marshal.GetObjectForIUnknown(qi[0].Itf))!;
                }
                finally { Marshal.Release(qi[0].Itf); }
            }
            finally
            {
                Marshal.FreeCoTaskMem(nameP);
                if (authP != IntPtr.Zero) Marshal.FreeCoTaskMem(authP);
                if (srvP != IntPtr.Zero) Marshal.FreeCoTaskMem(srvP);
                if (iidP != IntPtr.Zero) Marshal.FreeCoTaskMem(iidP);
            }
        }

        static Guid LocalClsid()
        {
            try { var t = Type.GetTypeFromProgID(ProgId, throwOnError: false); if (t != null && t.GUID != Guid.Empty) return t.GUID; } catch { }
            return FallbackClsid;
        }

        int SetBlanket(IntPtr proxy) =>
            identity != IntPtr.Zero
                ? CoSetProxyBlanket(proxy, AuthnWinNt, AuthzNone, new IntPtr(-1), LevelPktPrivacy, ImpImpersonate, identity, 0)
                : CoSetProxyBlanket(proxy, AuthnDefault, AuthzNone, new IntPtr(-1), LevelPktPrivacy, ImpImpersonate, new IntPtr(-1), 0);   // COLE_DEFAULT_AUTHINFO = caller's token

        // Every object returned by a remote call is a new proxy; with an explicit identity it needs the blanket too.
        object? Track(object? o)
        {
            if (o != null && Marshal.IsComObject(o))
            {
                held.Add(o);
                if (!local) ApplyBlanket(o);
            }
            return o;
        }

        void ApplyBlanket(object o)
        {
            IntPtr unk = IntPtr.Zero, disp = IntPtr.Zero;
            try { unk = Marshal.GetIUnknownForObject(o); SetBlanket(unk); } catch { } finally { if (unk != IntPtr.Zero) Marshal.Release(unk); }
            try { disp = Marshal.GetIDispatchForObject(o); SetBlanket(disp); } catch { } finally { if (disp != IntPtr.Zero) Marshal.Release(disp); }
        }

        object? Invoke(object o, string name, BindingFlags flags, object?[] args)
        {
            try { return o.GetType().InvokeMember(name, flags, null, o, args); }
            catch (TargetInvocationException tie) when (tie.InnerException != null)
            {
                ExceptionDispatchInfo.Capture(tie.InnerException).Throw();
                throw;
            }
        }

        internal object? Get(object o, string name, params object?[] args)
        {
            try { return Track(Invoke(o, name, BindingFlags.GetProperty, args)); }
            catch (Exception ex) when (args.Length > 0 && ex is MissingMemberException or COMException)
            {
                // Indexed members such as Item(i) are exposed as a property on some builds and as a method on others.
                return Track(Invoke(o, name, BindingFlags.InvokeMethod | BindingFlags.GetProperty, args));
            }
        }
        internal void Set(object o, string name, object value) => Invoke(o, name, BindingFlags.SetProperty, new[] { value });
        internal object? Call(object o, string name, params object?[] args) => Track(Invoke(o, name, BindingFlags.InvokeMethod, args));

        public void Dispose()
        {
            foreach (var o in held) { try { Marshal.FinalReleaseComObject(o); } catch { } }
            held.Clear();
            if (passP != IntPtr.Zero)
            {
                for (int i = 0; i < passLen * 2; i++) Marshal.WriteByte(passP, i, 0);
                Marshal.FreeCoTaskMem(passP); passP = IntPtr.Zero;
            }
            if (userP != IntPtr.Zero) { Marshal.FreeCoTaskMem(userP); userP = IntPtr.Zero; }
            if (domainP != IntPtr.Zero) { Marshal.FreeCoTaskMem(domainP); domainP = IntPtr.Zero; }
            if (identity != IntPtr.Zero) { Marshal.FreeCoTaskMem(identity); identity = IntPtr.Zero; }
        }
    }
}

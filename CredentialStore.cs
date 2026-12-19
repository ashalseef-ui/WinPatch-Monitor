using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security;
using System.Text;

namespace WinPatchMonitor;

internal static class CredentialStore
{
    const int Generic = 1, LocalMachine = 2;
    internal const string Prefix = "WinPatchMonitor/";
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct NativeCredential
    {
        public uint Flags, Type;
        [MarshalAs(UnmanagedType.LPWStr)] public string TargetName;
        public IntPtr Comment;
        public System.Runtime.InteropServices.ComTypes.FILETIME LastWritten;
        public uint CredentialBlobSize;
        public IntPtr CredentialBlob;
        public uint Persist, AttributeCount;
        public IntPtr Attributes, TargetAlias;
        [MarshalAs(UnmanagedType.LPWStr)] public string UserName;
    }
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, EntryPoint = "CredWriteW", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)] static extern bool CredWrite(ref NativeCredential credential, uint flags);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, EntryPoint = "CredReadW", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)] static extern bool CredRead(string target, uint type, uint flags, out IntPtr credential);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, EntryPoint = "CredDeleteW", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)] static extern bool CredDelete(string target, uint type, uint flags);
    [DllImport("advapi32.dll")] static extern void CredFree(IntPtr buffer);

    internal static string Target(string reference)
    {
        if (string.IsNullOrWhiteSpace(reference) || reference.Length > 100 || !System.Text.RegularExpressions.Regex.IsMatch(reference, @"^[a-zA-Z0-9_.-]+$"))
            throw new ArgumentException("Credential name must be 1-100 letters, numbers, dots, dashes or underscores.");
        return Prefix + reference;
    }
    internal static void Save(string reference, string username, string password)
    {
        if (string.IsNullOrWhiteSpace(username) || string.IsNullOrEmpty(password)) throw new ArgumentException("Username and password are required.");
        byte[] bytes = Encoding.Unicode.GetBytes(password);
        if (bytes.Length > 2560) throw new ArgumentException("Password is too long for Windows Credential Manager.");
        IntPtr ptr = IntPtr.Zero;
        try
        {
            ptr = Marshal.AllocHGlobal(bytes.Length);
            Marshal.Copy(bytes, 0, ptr, bytes.Length);
            var cred = new NativeCredential { Type = Generic, TargetName = Target(reference), UserName = username, CredentialBlob = ptr, CredentialBlobSize = (uint)bytes.Length, Persist = LocalMachine };
            if (!CredWrite(ref cred, 0)) throw new Win32Exception(Marshal.GetLastWin32Error());
        }
        finally
        {
            Array.Clear(bytes, 0, bytes.Length);
            if (ptr != IntPtr.Zero) { for (int i = 0; i < bytes.Length; i++) Marshal.WriteByte(ptr, i, 0); Marshal.FreeHGlobal(ptr); }
        }
    }
    internal static string? GetUsername(string reference)
    {
        if (!CredRead(Target(reference), Generic, 0, out IntPtr ptr))
        {
            int error = Marshal.GetLastWin32Error();
            if (error == 1168) return null;
            throw new Win32Exception(error);
        }
        try { return Marshal.PtrToStructure<NativeCredential>(ptr).UserName; }
        finally { CredFree(ptr); }
    }
    internal static (string Username, string Password) ReadForConnection(string reference)
    {
        if (!CredRead(Target(reference), Generic, 0, out IntPtr ptr)) throw new Win32Exception(Marshal.GetLastWin32Error());
        try
        {
            var cred = Marshal.PtrToStructure<NativeCredential>(ptr);
            if (cred.CredentialBlobSize > 2560 || cred.CredentialBlobSize % 2 != 0) throw new InvalidOperationException("Invalid credential data.");
            byte[] bytes = new byte[(int)cred.CredentialBlobSize];
            try
            {
                Marshal.Copy(cred.CredentialBlob, bytes, 0, bytes.Length);
                return (cred.UserName, Encoding.Unicode.GetString(bytes));
            }
            finally { Array.Clear(bytes, 0, bytes.Length); }
        }
        finally { CredFree(ptr); }
    }
    internal static void Delete(string reference)
    {
        if (!CredDelete(Target(reference), Generic, 0)) throw new Win32Exception(Marshal.GetLastWin32Error());
    }
}

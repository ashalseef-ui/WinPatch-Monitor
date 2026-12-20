using System.Net;
using System.Net.Http;

namespace WinPatchMonitor;

internal static class NetDefaults
{
    // Uses the system proxy and signs in to an authenticating corporate proxy with the current Windows account.
    internal static HttpClientHandler Handler() => new() { UseProxy = true, DefaultProxyCredentials = CredentialCache.DefaultCredentials };
}

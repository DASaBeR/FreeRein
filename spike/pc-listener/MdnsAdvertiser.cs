using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace FreeRein.Spike.PcListener;

/// <summary>
/// Advertises _freerein._tcp through the Windows built-in DNS-SD API (dnsapi.dll, Windows 10 1809+).
/// Using the OS responder avoids fighting Windows over UDP 5353. The advertisement holds only
/// non-secret data (instance id, protocol version), as required by ADR-006.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class MdnsAdvertiser : IDisposable
{
    private const uint DnsQueryRequestVersion1 = 1;
    private const uint DnsRequestPending = 9506;

    [StructLayout(LayoutKind.Sequential)]
    private struct DnsServiceRegisterRequest
    {
        public uint Version;
        public uint InterfaceIndex;
        public IntPtr pServiceInstance;
        public IntPtr pRegisterCompletionCallback;
        public IntPtr pQueryContext;
        public IntPtr hCredentials;
        public int unicastEnabled;
    }

    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    private delegate void RegisterComplete(uint status, IntPtr context, IntPtr instance);

    [DllImport("dnsapi.dll", CharSet = CharSet.Unicode)]
    private static extern IntPtr DnsServiceConstructInstance(
        string pServiceName, string pHostName, IntPtr pIp4, IntPtr pIp6,
        ushort wPort, ushort wPriority, ushort wWeight, uint dwPropertiesCount,
        [In] string[] keys, [In] string[] values);

    [DllImport("dnsapi.dll")]
    private static extern void DnsServiceFreeInstance(IntPtr pInstance);

    [DllImport("dnsapi.dll")]
    private static extern uint DnsServiceRegister(ref DnsServiceRegisterRequest pRequest, IntPtr pCancel);

    [DllImport("dnsapi.dll")]
    private static extern uint DnsServiceDeRegister(ref DnsServiceRegisterRequest pRequest, IntPtr pCancel);

    private readonly ILogger _log;
    private readonly RegisterComplete _callback; // kept alive for the native side
    private readonly IntPtr _ip4;
    private DnsServiceRegisterRequest _request;
    private IntPtr _instance;
    private bool _registered;

    public MdnsAdvertiser(ILogger log, string instanceName, ushort port, IPAddress? ipv4, IReadOnlyDictionary<string, string> txt)
    {
        _log = log;
        _callback = OnRegistered;

        var host = Dns.GetHostName() + ".local";
        var serviceName = $"{instanceName}._freerein._tcp.local";

        if (ipv4 is { AddressFamily: AddressFamily.InterNetwork })
        {
            _ip4 = Marshal.AllocHGlobal(4);
            Marshal.Copy(ipv4.GetAddressBytes(), 0, _ip4, 4); // network byte order
        }

        _instance = DnsServiceConstructInstance(serviceName, host, _ip4, IntPtr.Zero, port, 0, 0,
            (uint)txt.Count, txt.Keys.ToArray(), txt.Values.ToArray());
        if (_instance == IntPtr.Zero) throw new InvalidOperationException("DnsServiceConstructInstance failed");

        _request = new DnsServiceRegisterRequest
        {
            Version = DnsQueryRequestVersion1,
            InterfaceIndex = 0, // all interfaces
            pServiceInstance = _instance,
            pRegisterCompletionCallback = Marshal.GetFunctionPointerForDelegate(_callback),
        };

        var rc = DnsServiceRegister(ref _request, IntPtr.Zero);
        if (rc != DnsRequestPending)
            throw new InvalidOperationException($"DnsServiceRegister failed: {rc}");
        _registered = true;
        _log.LogInformation("mDNS: registering {Service} -> {Host}:{Port}", serviceName, host, port);
    }

    private void OnRegistered(uint status, IntPtr context, IntPtr instance)
    {
        if (status == 0) _log.LogInformation("mDNS: registration complete");
        else _log.LogWarning("mDNS: registration failed with status {Status}", status);
        if (instance != IntPtr.Zero) DnsServiceFreeInstance(instance);
    }

    public void Dispose()
    {
        if (_registered)
        {
            _request.pRegisterCompletionCallback = Marshal.GetFunctionPointerForDelegate(_callback);
            DnsServiceDeRegister(ref _request, IntPtr.Zero);
            _registered = false;
            // Deregistration completes asynchronously and may still read the instance,
            // so the native memory is intentionally not freed here (process is exiting).
            return;
        }
        if (_instance != IntPtr.Zero) { DnsServiceFreeInstance(_instance); _instance = IntPtr.Zero; }
        if (_ip4 != IntPtr.Zero) Marshal.FreeHGlobal(_ip4);
    }
}

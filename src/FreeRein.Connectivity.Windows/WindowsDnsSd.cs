using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using FreeRein.Connectivity.Protocol;
using FreeRein.Connectivity.Transport;

namespace FreeRein.Connectivity.Windows;

internal static partial class DnsApiNative
{
    public const uint DnsQueryRequestVersion1 = 1;
    public const uint DnsRequestPending = 9506;
    public const uint ErrorSuccess = 0;
    public const uint ErrorCancelled = 1223;
    public const ushort DnsTypePtr = 0x000C;
    public const int DnsFreeRecordList = 1;

    [StructLayout(LayoutKind.Sequential)]
    public struct DnsServiceRegisterRequest
    {
        public uint Version;
        public uint InterfaceIndex;
        public IntPtr pServiceInstance;
        public IntPtr pRegisterCompletionCallback;
        public IntPtr pQueryContext;
        public IntPtr hCredentials;
        public int UnicastEnabled;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct DnsServiceBrowseRequest
    {
        public uint Version;
        public uint InterfaceIndex;
        public IntPtr QueryName;
        public IntPtr pBrowseCallback;
        public IntPtr pQueryContext;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct DnsServiceResolveRequest
    {
        public uint Version;
        public uint InterfaceIndex;
        public IntPtr QueryName;
        public IntPtr pResolveCompletionCallback;
        public IntPtr pQueryContext;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct DnsServiceCancel
    {
        public IntPtr Reserved;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct DnsServiceInstance
    {
        public IntPtr pszInstanceName;
        public IntPtr pszHostName;
        public IntPtr ip4Address;
        public IntPtr ip6Address;
        public ushort wPort;
        public ushort wPriority;
        public ushort wWeight;
        public uint dwPropertyCount;
        public IntPtr keys;
        public IntPtr values;
        public uint dwInterfaceIndex;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct DnsRecordPtrHeader
    {
        public IntPtr pNext;
        public IntPtr pName;
        public ushort wType;
        public ushort wDataLength;
        public uint Flags;
        public uint dwTtl;
        public uint dwReserved;
        public IntPtr pNameHost;
    }

    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    public delegate void RegisterCallback(uint status, IntPtr context, IntPtr instance);

    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    public delegate void BrowseCallback(uint status, IntPtr context, IntPtr dnsRecord);

    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    public delegate void ResolveCallback(uint status, IntPtr context, IntPtr instance);

    [LibraryImport("dnsapi.dll", StringMarshalling = StringMarshalling.Utf16)]
    public static partial IntPtr DnsServiceConstructInstance(
        string pServiceName,
        string pHostName,
        IntPtr pIp4,
        IntPtr pIp6,
        ushort wPort,
        ushort wPriority,
        ushort wWeight,
        uint dwPropertiesCount,
        string[] keys,
        string[] values);

    [LibraryImport("dnsapi.dll")]
    public static partial void DnsServiceFreeInstance(IntPtr pInstance);

    [LibraryImport("dnsapi.dll")]
    public static partial uint DnsServiceRegister(ref DnsServiceRegisterRequest pRequest, IntPtr pCancel);

    [LibraryImport("dnsapi.dll")]
    public static partial uint DnsServiceDeRegister(ref DnsServiceRegisterRequest pRequest, IntPtr pCancel);

    [LibraryImport("dnsapi.dll")]
    public static partial uint DnsServiceBrowse(ref DnsServiceBrowseRequest pRequest, ref DnsServiceCancel pCancel);

    [LibraryImport("dnsapi.dll")]
    public static partial uint DnsServiceBrowseCancel(ref DnsServiceCancel pCancel);

    [LibraryImport("dnsapi.dll")]
    public static partial uint DnsServiceResolve(ref DnsServiceResolveRequest pRequest, ref DnsServiceCancel pCancel);

    [LibraryImport("dnsapi.dll")]
    public static partial uint DnsServiceResolveCancel(ref DnsServiceCancel pCancel);

    [LibraryImport("dnsapi.dll")]
    public static partial void DnsFree(IntPtr pData, int freeType);
}

/// <summary>
/// Advertises <c>_freerein._tcp</c> via Windows' built-in DNS-SD responder (<c>dnsapi.dll</c>, Windows 10 1809+).
/// Using the OS responder avoids UDP 5353 port conflicts with Windows' <c>dnscache</c> service.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class WindowsDnsSdAdvertiser : IMdnsAdvertiser
{
    // Must stay rooted across async Win32 DnsServiceRegister / DnsServiceDeRegister completions that can fire after DisposeAsync.
    private static readonly DnsApiNative.RegisterCallback SharedCallback = OnRegistered;
    private static readonly IntPtr RegisterContext = new(1);
    private static readonly IntPtr DeregisterContext = new(2);
    private static readonly ConcurrentDictionary<IntPtr, byte> LiveInstances = new();
    private readonly object gate = new();
    private DnsApiNative.DnsServiceRegisterRequest request;
    private IntPtr ip4Ptr;
    private IntPtr ip6Ptr;
    private IntPtr instancePtr;
    private bool active;
    private bool disposed;

    /// <summary>Creates a Windows DNS-SD advertiser.</summary>
    public WindowsDnsSdAdvertiser()
    {
    }

    /// <inheritdoc />
    public ValueTask StartAsync(MdnsServiceRecord record, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ObjectDisposedException.ThrowIf(disposed, this);

        IReadOnlyDictionary<string, string> txt = MdnsAdvertisementRules.BuildValidatedTxt(record);

        lock (gate)
        {
            if (active)
            {
                throw new InvalidOperationException("Advertiser is already active.");
            }

            string host = $"{Dns.GetHostName()}.local";
            string serviceName = $"{record.InstanceName}.{MdnsServiceRecord.ServiceType}.local";

            IPAddress? v4 = record.Addresses.FirstOrDefault(a => a.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork);
            IPAddress? v6 = record.Addresses.FirstOrDefault(a => a.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6);

            if (v4 is not null)
            {
                ip4Ptr = Marshal.AllocHGlobal(4);
                Marshal.Copy(v4.GetAddressBytes(), 0, ip4Ptr, 4);
            }

            if (v6 is not null)
            {
                ip6Ptr = Marshal.AllocHGlobal(16);
                Marshal.Copy(v6.GetAddressBytes(), 0, ip6Ptr, 16);
            }

            string[] keys = txt.Keys.ToArray();
            string[] values = txt.Values.ToArray();
            instancePtr = DnsApiNative.DnsServiceConstructInstance(
                serviceName,
                host,
                ip4Ptr,
                ip6Ptr,
                (ushort)record.Port,
                0,
                0,
                (uint)keys.Length,
                keys,
                values);

            if (instancePtr == IntPtr.Zero)
            {
                FreeAddressMemoryLocked();
                throw new InvalidOperationException("DnsServiceConstructInstance failed.");
            }

            LiveInstances[instancePtr] = 0;
            request = new DnsApiNative.DnsServiceRegisterRequest
            {
                Version = DnsApiNative.DnsQueryRequestVersion1,
                InterfaceIndex = 0,
                pServiceInstance = instancePtr,
                pRegisterCompletionCallback = Marshal.GetFunctionPointerForDelegate(SharedCallback),
                pQueryContext = RegisterContext,
            };

            uint status = DnsApiNative.DnsServiceRegister(ref request, IntPtr.Zero);
            if (status != DnsApiNative.DnsRequestPending && status != DnsApiNative.ErrorSuccess)
            {
                FreeInstanceOnce(instancePtr);
                instancePtr = IntPtr.Zero;
                FreeAddressMemoryLocked();
                throw new InvalidOperationException($"DnsServiceRegister failed with Win32 status {status}.");
            }

            active = true;
        }

        return ValueTask.CompletedTask;
    }

    /// <inheritdoc />
    public ValueTask StopAsync(CancellationToken cancellationToken)
    {
        lock (gate)
        {
            if (!active)
            {
                return ValueTask.CompletedTask;
            }

            request.pRegisterCompletionCallback = Marshal.GetFunctionPointerForDelegate(SharedCallback);
            request.pQueryContext = DeregisterContext;
            uint status = DnsApiNative.DnsServiceDeRegister(ref request, IntPtr.Zero);
            active = false;
            if (status != DnsApiNative.DnsRequestPending)
            {
                FreeInstanceOnce(instancePtr);
            }

            instancePtr = IntPtr.Zero;
            FreeAddressMemoryLocked();
        }

        return ValueTask.CompletedTask;
    }

    /// <inheritdoc />
    public ValueTask DisposeAsync()
    {
        if (disposed)
        {
            return ValueTask.CompletedTask;
        }

        disposed = true;
        return StopAsync(CancellationToken.None);
    }

    private static void OnRegistered(uint status, IntPtr context, IntPtr instance)
    {
        // DnsServiceRegister and DnsServiceDeRegister invoke the same callback with the same pServiceInstance.
        // Only free the native instance once deregistration finishes (or if registration itself failed).
        if (instance != IntPtr.Zero && (context == DeregisterContext || status != DnsApiNative.ErrorSuccess))
        {
            FreeInstanceOnce(instance);
        }
    }

    private static void FreeInstanceOnce(IntPtr instance)
    {
        if (instance != IntPtr.Zero && LiveInstances.TryRemove(instance, out _))
        {
            DnsApiNative.DnsServiceFreeInstance(instance);
        }
    }

    private void FreeAddressMemoryLocked()
    {
        if (ip4Ptr != IntPtr.Zero)
        {
            Marshal.FreeHGlobal(ip4Ptr);
            ip4Ptr = IntPtr.Zero;
        }

        if (ip6Ptr != IntPtr.Zero)
        {
            Marshal.FreeHGlobal(ip6Ptr);
            ip6Ptr = IntPtr.Zero;
        }
    }
}

/// <summary>
/// Browses and resolves <c>_freerein._tcp</c> instances via Windows' built-in DNS-SD API (<c>dnsapi.dll</c>).
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class WindowsDnsSdBrowser : IMdnsBrowser
{
    private static readonly DnsApiNative.BrowseCallback SharedBrowseCallback = OnBrowseResultStatic;
    private static readonly DnsApiNative.ResolveCallback SharedResolveCallback = OnResolveCompleteStatic;
    private static readonly ConcurrentDictionary<IntPtr, WindowsDnsSdBrowser> ActiveBrowsers = new();
    private static long nextBrowserId;

    private readonly IntPtr browserToken;
    private readonly ConcurrentDictionary<string, DnsApiNative.DnsServiceCancel> pendingResolves = new(StringComparer.Ordinal);
    private readonly object gate = new();
    private DnsApiNative.DnsServiceCancel browseCancel;
    private IntPtr queryNamePtr;
    private bool browsing;
    private bool disposed;

    /// <summary>Creates a Windows DNS-SD browser.</summary>
    public WindowsDnsSdBrowser()
    {
        browserToken = new IntPtr(Interlocked.Increment(ref nextBrowserId));
    }

    /// <inheritdoc />
    public event EventHandler<MdnsServiceRecord>? ServiceDiscovered;

    /// <inheritdoc />
    public event EventHandler<string>? ServiceRemoved;

    /// <inheritdoc />
    public ValueTask StartAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ObjectDisposedException.ThrowIf(disposed, this);

        lock (gate)
        {
            if (browsing)
            {
                return ValueTask.CompletedTask;
            }

            ActiveBrowsers[browserToken] = this;
            queryNamePtr = Marshal.StringToHGlobalUni($"{MdnsServiceRecord.ServiceType}.local");
            var request = new DnsApiNative.DnsServiceBrowseRequest
            {
                Version = DnsApiNative.DnsQueryRequestVersion1,
                InterfaceIndex = 0,
                QueryName = queryNamePtr,
                pBrowseCallback = Marshal.GetFunctionPointerForDelegate(SharedBrowseCallback),
                pQueryContext = browserToken,
            };

            browseCancel = default;
            uint status = DnsApiNative.DnsServiceBrowse(ref request, ref browseCancel);
            if (status != DnsApiNative.DnsRequestPending && status != DnsApiNative.ErrorSuccess)
            {
                ActiveBrowsers.TryRemove(browserToken, out _);
                Marshal.FreeHGlobal(queryNamePtr);
                queryNamePtr = IntPtr.Zero;
                throw new InvalidOperationException($"DnsServiceBrowse failed with Win32 status {status}.");
            }

            browsing = true;
        }

        return ValueTask.CompletedTask;
    }

    /// <inheritdoc />
    public ValueTask StopAsync(CancellationToken cancellationToken)
    {
        lock (gate)
        {
            if (!browsing)
            {
                return ValueTask.CompletedTask;
            }

            ActiveBrowsers.TryRemove(browserToken, out _);
            DnsApiNative.DnsServiceBrowseCancel(ref browseCancel);
            browsing = false;

            foreach (KeyValuePair<string, DnsApiNative.DnsServiceCancel> item in pendingResolves)
            {
                DnsApiNative.DnsServiceCancel cancel = item.Value;
                DnsApiNative.DnsServiceResolveCancel(ref cancel);
            }

            pendingResolves.Clear();
            if (queryNamePtr != IntPtr.Zero)
            {
                Marshal.FreeHGlobal(queryNamePtr);
                queryNamePtr = IntPtr.Zero;
            }
        }

        return ValueTask.CompletedTask;
    }

    /// <inheritdoc />
    public ValueTask DisposeAsync()
    {
        if (disposed)
        {
            return ValueTask.CompletedTask;
        }

        disposed = true;
        return StopAsync(CancellationToken.None);
    }

    private static void OnBrowseResultStatic(uint status, IntPtr context, IntPtr dnsRecordPtr)
    {
        if (ActiveBrowsers.TryGetValue(context, out WindowsDnsSdBrowser? browser))
        {
            browser.OnBrowseResult(status, dnsRecordPtr);
            return;
        }

        if (dnsRecordPtr != IntPtr.Zero)
        {
            DnsApiNative.DnsFree(dnsRecordPtr, DnsApiNative.DnsFreeRecordList);
        }
    }

    private void OnBrowseResult(uint status, IntPtr dnsRecordPtr)
    {
        try
        {
            if (status != DnsApiNative.ErrorSuccess || dnsRecordPtr == IntPtr.Zero || disposed)
            {
                return;
            }

            IntPtr current = dnsRecordPtr;
            while (current != IntPtr.Zero)
            {
                DnsApiNative.DnsRecordPtrHeader record = Marshal.PtrToStructure<DnsApiNative.DnsRecordPtrHeader>(current);
                if (record.wType == DnsApiNative.DnsTypePtr && record.pNameHost != IntPtr.Zero)
                {
                    string? serviceInstanceFqdn = Marshal.PtrToStringUni(record.pNameHost);
                    if (!string.IsNullOrEmpty(serviceInstanceFqdn))
                    {
                        if (record.dwTtl == 0)
                        {
                            ServiceRemoved?.Invoke(this, ExtractInstanceName(serviceInstanceFqdn));
                        }
                        else
                        {
                            StartResolve(serviceInstanceFqdn);
                        }
                    }
                }

                current = record.pNext;
            }
        }
        finally
        {
            if (dnsRecordPtr != IntPtr.Zero)
            {
                DnsApiNative.DnsFree(dnsRecordPtr, DnsApiNative.DnsFreeRecordList);
            }
        }
    }

    private void StartResolve(string serviceInstanceFqdn)
    {
        IntPtr instanceQueryPtr = Marshal.StringToHGlobalUni(serviceInstanceFqdn);
        IntPtr keyPtr = Marshal.StringToHGlobalUni($"{browserToken.ToInt64()}|{serviceInstanceFqdn}");
        var cancel = new DnsApiNative.DnsServiceCancel();
        var request = new DnsApiNative.DnsServiceResolveRequest
        {
            Version = DnsApiNative.DnsQueryRequestVersion1,
            InterfaceIndex = 0,
            QueryName = instanceQueryPtr,
            pResolveCompletionCallback = Marshal.GetFunctionPointerForDelegate(SharedResolveCallback),
            pQueryContext = keyPtr,
        };

        uint status = DnsApiNative.DnsServiceResolve(ref request, ref cancel);
        Marshal.FreeHGlobal(instanceQueryPtr);

        if (status == DnsApiNative.DnsRequestPending)
        {
            pendingResolves[serviceInstanceFqdn] = cancel;
        }
        else
        {
            Marshal.FreeHGlobal(keyPtr);
        }
    }

    private static void OnResolveCompleteStatic(uint status, IntPtr context, IntPtr instancePtr)
    {
        string? raw = context != IntPtr.Zero ? Marshal.PtrToStringUni(context) : null;
        if (context != IntPtr.Zero)
        {
            Marshal.FreeHGlobal(context);
        }

        int sep = raw?.IndexOf('|', StringComparison.Ordinal) ?? -1;
        if (sep > 0 &&
            long.TryParse(raw.AsSpan(0, sep), NumberStyles.Integer, CultureInfo.InvariantCulture, out long tokenId) &&
            ActiveBrowsers.TryGetValue(new IntPtr(tokenId), out WindowsDnsSdBrowser? browser))
        {
            browser.OnResolveComplete(status, raw![(sep + 1)..], instancePtr);
            return;
        }

        if (instancePtr != IntPtr.Zero)
        {
            DnsApiNative.DnsServiceFreeInstance(instancePtr);
        }
    }

    private void OnResolveComplete(uint status, string fqdn, IntPtr instancePtr)
    {
        pendingResolves.TryRemove(fqdn, out _);

        try
        {
            if (status != DnsApiNative.ErrorSuccess || instancePtr == IntPtr.Zero || disposed)
            {
                return;
            }

            DnsApiNative.DnsServiceInstance inst = Marshal.PtrToStructure<DnsApiNative.DnsServiceInstance>(instancePtr);
            MdnsServiceRecord? parsed = TryBuildRecord(inst);
            if (parsed is not null)
            {
                ServiceDiscovered?.Invoke(this, parsed);
            }
        }
        finally
        {
            if (instancePtr != IntPtr.Zero)
            {
                DnsApiNative.DnsServiceFreeInstance(instancePtr);
            }
        }
    }

    private static MdnsServiceRecord? TryBuildRecord(DnsApiNative.DnsServiceInstance inst)
    {
        string? fullName = inst.pszInstanceName != IntPtr.Zero ? Marshal.PtrToStringUni(inst.pszInstanceName) : null;
        if (string.IsNullOrEmpty(fullName) || inst.wPort == 0)
        {
            return null;
        }

        var addresses = new List<IPAddress>();
        if (inst.ip4Address != IntPtr.Zero)
        {
            byte[] v4 = new byte[4];
            Marshal.Copy(inst.ip4Address, v4, 0, 4);
            addresses.Add(new IPAddress(v4));
        }

        if (inst.ip6Address != IntPtr.Zero)
        {
            byte[] v6 = new byte[16];
            Marshal.Copy(inst.ip6Address, v6, 0, 16);
            addresses.Add(new IPAddress(v6));
        }

        var txt = new Dictionary<string, string>(StringComparer.Ordinal);
        int propCount = checked((int)Math.Min(inst.dwPropertyCount, 16));
        for (int i = 0; i < propCount; i++)
        {
            IntPtr kPtr = Marshal.ReadIntPtr(inst.keys, i * IntPtr.Size);
            IntPtr vPtr = Marshal.ReadIntPtr(inst.values, i * IntPtr.Size);
            string? key = kPtr != IntPtr.Zero ? Marshal.PtrToStringUni(kPtr) : null;
            string? val = vPtr != IntPtr.Zero ? Marshal.PtrToStringUni(vPtr) : null;
            if (key is not null && val is not null && MdnsAdvertisementRules.AllowedTxtKeys.Contains(key))
            {
                txt[key] = val;
            }
        }

        if (!txt.TryGetValue("v", out string? verRaw) ||
            !int.TryParse(verRaw, NumberStyles.Integer, CultureInfo.InvariantCulture, out int ver) ||
            ver != ProtocolConstants.MajorVersion)
        {
            return null;
        }

        if (!txt.TryGetValue("id", out string? deviceId) || !HeaderRules.IsValidIdentifier(deviceId, 63))
        {
            return null;
        }

        txt.TryGetValue("fp", out string? fp);
        return new MdnsServiceRecord
        {
            InstanceName = ExtractInstanceName(fullName),
            DeviceId = deviceId,
            ProtocolVersion = ver,
            FingerprintPrefix = fp,
            Port = inst.wPort,
            Addresses = addresses,
        };
    }

    private static string ExtractInstanceName(string fqdn)
    {
        int idx = fqdn.IndexOf($".{MdnsServiceRecord.ServiceType}", StringComparison.OrdinalIgnoreCase);
        return idx > 0 ? fqdn[..idx] : fqdn;
    }
}

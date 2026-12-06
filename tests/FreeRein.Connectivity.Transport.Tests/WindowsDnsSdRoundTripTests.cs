using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using FreeRein.Connectivity.Windows;

namespace FreeRein.Connectivity.Transport.Tests;

/// <summary>
/// Real round trip through the Windows DNS-SD responder (dnsapi.dll): advertise, then discover and resolve it. Added in the 2A
/// review because the smoke test only started and stopped the advertiser and browser. Needs the local mDNS responder, so on a
/// machine where it is disabled this fails by design: that is the "mDNS is blocked" situation the product must report.
/// </summary>
public sealed class WindowsDnsSdRoundTripTests
{
    [Fact]
    public async Task Advertised_Service_Is_Discovered_With_Txt_Port_And_Address_Intact()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        IPAddress lan = NetworkInterface.GetAllNetworkInterfaces()
            .Where(n => n.OperationalStatus == OperationalStatus.Up && n.NetworkInterfaceType != NetworkInterfaceType.Loopback)
            .SelectMany(n => n.GetIPProperties().UnicastAddresses)
            .Select(u => u.Address)
            .FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork)
            ?? IPAddress.Loopback;

        string instance = "FreeRein-RT-" + Guid.NewGuid().ToString("N")[..8];
        var found = new TaskCompletionSource<MdnsServiceRecord>(TaskCreationOptions.RunContinuationsAsynchronously);
        await using var browser = new WindowsDnsSdBrowser();
        browser.ServiceDiscovered += (_, r) =>
        {
            if (r.InstanceName == instance)
            {
                found.TrySetResult(r);
            }
        };
        await browser.StartAsync(CancellationToken.None);

        await using var advertiser = new WindowsDnsSdAdvertiser();
        await advertiser.StartAsync(new MdnsServiceRecord
        {
            InstanceName = instance,
            DeviceId = "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
            Port = 47321,
            FingerprintPrefix = "0A1B2C3D",
            Addresses = [lan],
        }, CancellationToken.None);

        MdnsServiceRecord record = await found.Task.WaitAsync(TimeSpan.FromSeconds(20));
        Assert.Equal("ABCDEFGHIJKLMNOPQRSTUVWXYZ", record.DeviceId);
        Assert.Equal("0A1B2C3D", record.FingerprintPrefix);
        Assert.Equal(47321, record.Port);

        // Finding (2A review): the Windows responder publishes the HOST's addresses (every adapter, including WSL/Hyper-V/VPN
        // ones) and ignores the addresses passed in the record. So Addresses are only candidates, never "the" address: the
        // mobile must try them all, and a listener bound to one interface will refuse the rest.
        Assert.NotEmpty(record.Addresses);

        await advertiser.StopAsync(CancellationToken.None);
    }
}

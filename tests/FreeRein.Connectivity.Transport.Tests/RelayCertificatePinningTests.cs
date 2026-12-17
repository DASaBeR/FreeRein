using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using FreeRein.Connectivity.Security;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Xunit;

namespace FreeRein.Connectivity.Transport.Tests;

/// <summary>
/// Remote access plan 10B: a Relay installed in IP mode has a self-signed certificate; the PC trusts it only when its
/// public key matches the <c>sha256/…</c> pin from the enrollment link. A system-trusted certificate needs no pin.
/// </summary>
public sealed class RelayCertificatePinningTests
{
    [Fact]
    public void ComputePin_MatchesInstallScriptFormat()
    {
        using X509Certificate2 cert = CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
        string pin = RelayCertificatePinning.ComputePin(cert);

        // install.sh: openssl x509 -pubkey | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | base64
        string expected = "sha256/" + Convert.ToBase64String(SHA256.HashData(cert.PublicKey.ExportSubjectPublicKeyInfo()));
        Assert.Equal(expected, pin);
        Assert.Equal(51, pin.Length);
        Assert.True(EnrollmentLink.IsValidSpkiPin(pin));
    }

    [Fact]
    public void IsTrusted_SystemTrustedNeedsNoPin()
    {
        using X509Certificate2 cert = CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
        Assert.True(RelayCertificatePinning.IsTrusted(cert, SslPolicyErrors.None, pin: null, DateTimeOffset.UtcNow));
    }

    [Fact]
    public void IsTrusted_UntrustedCertificate_OnlyWithMatchingPin()
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        using X509Certificate2 cert = CreateSelfSigned(now.AddDays(-1), now.AddDays(30));
        using X509Certificate2 other = CreateSelfSigned(now.AddDays(-1), now.AddDays(30));
        string pin = RelayCertificatePinning.ComputePin(cert);
        const SslPolicyErrors selfSigned = SslPolicyErrors.RemoteCertificateChainErrors | SslPolicyErrors.RemoteCertificateNameMismatch;

        Assert.True(RelayCertificatePinning.IsTrusted(cert, selfSigned, pin, now));
        Assert.False(RelayCertificatePinning.IsTrusted(cert, selfSigned, pin: null, now));
        Assert.False(RelayCertificatePinning.IsTrusted(cert, selfSigned, pin: string.Empty, now));
        Assert.False(RelayCertificatePinning.IsTrusted(other, selfSigned, pin, now));
        Assert.False(RelayCertificatePinning.IsTrusted(cert, selfSigned, RelayCertificatePinning.ComputePin(other), now));
        Assert.False(RelayCertificatePinning.IsTrusted(null, SslPolicyErrors.RemoteCertificateNotAvailable, pin, now));
        Assert.False(RelayCertificatePinning.IsTrusted(cert, selfSigned | SslPolicyErrors.RemoteCertificateNotAvailable, pin, now));
    }

    [Fact]
    public void IsTrusted_PinnedCertificateOutsideValidity_Rejected()
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        using X509Certificate2 expired = CreateSelfSigned(now.AddDays(-30), now.AddDays(-1));
        using X509Certificate2 notYet = CreateSelfSigned(now.AddDays(1), now.AddDays(30));
        const SslPolicyErrors errors = SslPolicyErrors.RemoteCertificateChainErrors;

        Assert.False(RelayCertificatePinning.IsTrusted(expired, errors, RelayCertificatePinning.ComputePin(expired), now));
        Assert.False(RelayCertificatePinning.IsTrusted(notYet, errors, RelayCertificatePinning.ComputePin(notYet), now));
    }

    [Fact]
    public async Task RelayClient_OverRealTls_AcceptsPinnedSelfSigned_RejectsWrongPinAndUnpinned()
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        using X509Certificate2 serverCert = CreateSelfSigned(now.AddDays(-1), now.AddDays(30), exportable: true);
        using X509Certificate2 otherCert = CreateSelfSigned(now.AddDays(-1), now.AddDays(30));
        int port = GetFreePort();

        WebApplicationBuilder builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(k => k.Listen(IPAddress.Loopback, port, o => o.UseHttps(serverCert)));
        await using WebApplication app = builder.Build();
        app.UseWebSockets();
        app.Map("/ws", async (HttpContext ctx) =>
        {
            if (ctx.WebSockets.IsWebSocketRequest)
            {
                using System.Net.WebSockets.WebSocket ws = await ctx.WebSockets.AcceptWebSocketAsync();
                await ws.CloseAsync(System.Net.WebSockets.WebSocketCloseStatus.NormalClosure, "test", CancellationToken.None);
            }
        });
        await app.StartAsync();

        using var identity = DeviceIdentity.Generate();
        var uri = new Uri($"wss://127.0.0.1:{port}/ws");

        // Correct pin: TLS succeeds (the test server then closes, so authentication itself fails, but not with a TLS error).
        await using (var pinned = new RelayClient(identity, new RelayClientOptions { SpkiPin = RelayCertificatePinning.ComputePin(serverCert) }))
        {
            Exception ex = await Assert.ThrowsAnyAsync<Exception>(async () => await pinned.ConnectAsync(uri, CancellationToken.None));
            Assert.False(HasAuthenticationException(ex), ex.ToString());
        }

        // Wrong pin and no pin: rejected at TLS.
        foreach (string? pin in new[] { RelayCertificatePinning.ComputePin(otherCert), null })
        {
            await using var client = new RelayClient(identity, new RelayClientOptions { SpkiPin = pin });
            Exception ex = await Assert.ThrowsAnyAsync<Exception>(async () => await client.ConnectAsync(uri, CancellationToken.None));
            Assert.True(HasAuthenticationException(ex), ex.ToString());
        }

        await app.StopAsync();
    }

    private static bool HasAuthenticationException(Exception? ex)
    {
        for (; ex is not null; ex = ex.InnerException)
        {
            if (ex is AuthenticationException)
            {
                return true;
            }
        }

        return false;
    }

    private static int GetFreePort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        return ((IPEndPoint)listener.LocalEndpoint).Port;
    }

    private static X509Certificate2 CreateSelfSigned(DateTimeOffset notBefore, DateTimeOffset notAfter, bool exportable = false)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=freerein-relay", key, HashAlgorithmName.SHA256);
        var san = new SubjectAlternativeNameBuilder();
        san.AddIpAddress(IPAddress.Parse("203.0.113.7"));
        request.CertificateExtensions.Add(san.Build());
        X509Certificate2 cert = request.CreateSelfSigned(notBefore, notAfter);
        if (!exportable)
        {
            return cert;
        }

        // SslStream on Windows needs a persisted key; round-trip through PFX.
        using (cert)
        {
            return X509CertificateLoader.LoadPkcs12(cert.Export(X509ContentType.Pfx), password: null);
        }
    }
}

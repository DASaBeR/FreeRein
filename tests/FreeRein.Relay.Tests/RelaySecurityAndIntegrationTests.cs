using System.Globalization;
using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using FreeRein.Connectivity;
using FreeRein.Connectivity.Protocol;
using FreeRein.Connectivity.Security;
using FreeRein.Connectivity.Security.Noise;
using FreeRein.Connectivity.Transport;
using FreeRein.Relay.Metrics;
using FreeRein.Relay.Storage;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace FreeRein.Relay.Tests;

public sealed class RelaySecurityAndIntegrationTests : IDisposable
{
    private readonly string tempDir;
    private static readonly Uri RelayWsUri = new("ws://localhost/ws");

    public RelaySecurityAndIntegrationTests()
    {
        tempDir = Path.Combine(Path.GetTempPath(), "freerein-relay-sec-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
    }

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        if (Directory.Exists(tempDir))
        {
            try
            {
                Directory.Delete(tempDir, recursive: true);
            }
            catch
            {
                // Ignore transient SQLite WAL lock on Windows teardown.
            }
        }
    }

    [Fact]
    public async Task Integration_EndToEnd_PairViaRendezvous_Grant_And_KK_Reconnect_Over_Relay()
    {
        await using RelayTestFactory factory = new(tempDir);
        RelayRegistry registry = factory.Services.GetRequiredService<RelayRegistry>();
        await registry.CreateTenantAsync("home");

        string pcInvite = (await registry.CreateInviteAsync("home", TimeSpan.FromHours(1), maxUses: 1)).Token;
        string mobInvite = (await registry.CreateInviteAsync("home", TimeSpan.FromHours(1), maxUses: 1)).Token;

        using var pcId = DeviceIdentity.Generate();
        using var mobId = DeviceIdentity.Generate();
        var pcPairStore = new InMemoryPairStore();

        // 1. Both devices enroll using their 1-use invites and authenticate to the Relay.
        await using (RelayClient pcRelay = CreateClient(factory, pcId))
        await using (RelayClient mobRelay = CreateClient(factory, mobId))
        {
            await pcRelay.ConnectAndEnrollAsync(RelayWsUri, pcInvite, CancellationToken.None);
            await mobRelay.ConnectAndEnrollAsync(RelayWsUri, mobInvite, CancellationToken.None);

            // 2. PC opens a single-use rendezvous and creates a QR pairing session (Mode C).
            string rv = Base64Url.Encode(RandomNumberGenerator.GetBytes(16));
            DateTimeOffset rvExp = DateTimeOffset.UtcNow.AddSeconds(90);
            await pcRelay.OpenRendezvousAsync(rv, rvExp, CancellationToken.None);

            using var pairingService = new QrPairingService(pcId, pcPairStore, mode: NoiseMode.Relay);
            ActivePairingSession session = pairingService.BeginSession(
                lanEndpoints: null,
                relayUrl: "wss://relay.test/ws",
                rendezvousId: rv,
                ttl: TimeSpan.FromSeconds(90));

            string? pcSas = null;
            string? mobSas = null;

            await using ITransportConnection pcTransport = pcRelay.AsTransportConnection(ownsClient: false);
            await using ITransportConnection mobTransport = mobRelay.AsTransportConnection(ownsClient: false);

            Task<PairingCompletion> pcTask = pairingService.AcceptPairingAsync(
                pcTransport,
                initialHandshakeFrame: null,
                confirmSasAsync: (req, _) =>
                {
                    pcSas = req.SasCode;
                    return ValueTask.FromResult(true);
                }).AsTask();

            Task<PairingCompletion> mobTask = PairingClient.PairAsync(
                mobTransport,
                mobId,
                deviceName: "Redmi 9T",
                platform: "android",
                qrUri: session.QrUri,
                confirmSasAsync: (req, _) =>
                {
                    mobSas = req.SasCode;
                    return ValueTask.FromResult(true);
                },
                mode: NoiseMode.Relay).AsTask();

            PairingCompletion[] results = await Task.WhenAll(pcTask, mobTask);
            PairingCompletion pcDone = results[0];
            PairingCompletion mobDone = results[1];

            await using NoiseSecureChannel pcPairChannel = pcDone.Channel;
            await using NoiseSecureChannel mobPairChannel = mobDone.Channel;

            Assert.NotNull(pcSas);
            Assert.Equal(pcSas, mobSas);
            Assert.Equal(mobId.DeviceId, pcDone.Peer.DeviceId);
            Assert.Equal(pcId.DeviceId, mobDone.Peer.DeviceId);

            // 3. PC submits BOTH Ed25519-signed PairStatements to create the persistent Relay pair grant.
            // DeviceA/DeviceB order in statement is sorted, so match sigA -> DeviceA, sigB -> DeviceB.
            SignedPairStatement sigA = string.Equals(pcDone.LocalStatement.Statement.DeviceA, pcId.DeviceId, StringComparison.Ordinal)
                ? pcDone.LocalStatement
                : pcDone.RemoteStatement;
            SignedPairStatement sigB = string.Equals(pcDone.LocalStatement.Statement.DeviceB, pcId.DeviceId, StringComparison.Ordinal)
                ? pcDone.LocalStatement
                : pcDone.RemoteStatement;

            await pcRelay.CreateGrantAsync(sigA, sigB, CancellationToken.None);
        }

        // 4. Reconnect fresh RelayClients (no invites needed), observe presence, run Noise_KK, and ping/pong.
        await using RelayClient pcRelay2 = CreateClient(factory, pcId);
        await using RelayClient mobRelay2 = CreateClient(factory, mobId);

        var presenceTcs = new TaskCompletionSource<RelayPresenceEvent>(TaskCreationOptions.RunContinuationsAsynchronously);
        pcRelay2.PresenceChanged += (_, ev) =>
        {
            if (ev.PeerDeviceId == mobId.DeviceId && ev.Presence == RelayPeerPresence.Online)
            {
                presenceTcs.TrySetResult(ev);
            }
        };

        await pcRelay2.ConnectAsync(RelayWsUri, CancellationToken.None);
        await mobRelay2.ConnectAsync(RelayWsUri, CancellationToken.None);

        RelayPresenceEvent presence = await presenceTcs.Task.WaitAsync(TimeSpan.FromSeconds(3));
        Assert.Equal(RelayPeerPresence.Online, presence.Presence);

        await using ITransportConnection pcKkTransport = pcRelay2.AsTransportConnection(ownsClient: false);
        await using ITransportConnection mobKkTransport = mobRelay2.AsTransportConnection(ownsClient: false);

        Task<NoiseSecureChannel> pcKkTask = NoiseSecureChannel.EstablishAsync(
            pcKkTransport,
            new SecureChannelOptions
            {
                Pattern = NoisePattern.KK,
                Initiator = false,
                LocalRole = PeerRole.Pc,
                Mode = NoiseMode.Relay,
                LocalStatic = pcId.StaticKeyPair,
                RemotePeer = new PeerKeyInfo(mobId.StaticPublicKey, mobId.SigningPublicKey),
                DestinationId = mobId.DeviceId,
                OwnsTransport = false,
            },
            CancellationToken.None).AsTask();

        Task<NoiseSecureChannel> mobKkTask = NoiseSecureChannel.EstablishAsync(
            mobKkTransport,
            new SecureChannelOptions
            {
                Pattern = NoisePattern.KK,
                Initiator = true,
                LocalRole = PeerRole.Mobile,
                Mode = NoiseMode.Relay,
                LocalStatic = mobId.StaticKeyPair,
                RemotePeer = new PeerKeyInfo(pcId.StaticPublicKey, pcId.SigningPublicKey),
                DestinationId = pcId.DeviceId,
                OwnsTransport = false,
            },
            CancellationToken.None).AsTask();

        NoiseSecureChannel[] kkChannels = await Task.WhenAll(pcKkTask, mobKkTask);
        await using NoiseSecureChannel pcCh = kkChannels[0];
        await using NoiseSecureChannel mobCh = kkChannels[1];

        using JsonDocument pingBody = JsonDocument.Parse("{}");
        await mobCh.SendAsync("ping", "c-1", pingBody.RootElement, CancellationToken.None);
        InnerMessage? gotPing = await pcCh.ReceiveAsync(CancellationToken.None);
        Assert.NotNull(gotPing);
        Assert.Equal("ping", gotPing!.Kind);

        await pcCh.SendAsync("pong", "c-1", pingBody.RootElement, CancellationToken.None);
        InnerMessage? gotPong = await mobCh.ReceiveAsync(CancellationToken.None);
        Assert.NotNull(gotPong);
        Assert.Equal("pong", gotPong!.Kind);
    }

    [Fact]
    public async Task Integration_GrantRevoke_Blocks_Subsequent_Forwarding()
    {
        await using RelayTestFactory factory = new(tempDir);
        (DeviceIdentity pcId, DeviceIdentity mobId) = await SeedGrantedPairAsync(factory, "home");
        using DeviceIdentity _pc = pcId;
        using DeviceIdentity _mob = mobId;

        await using RelayClient pc = CreateClient(factory, pcId);
        await using RelayClient mob = CreateClient(factory, mobId);
        await pc.ConnectAsync(RelayWsUri, CancellationToken.None);
        await mob.ConnectAsync(RelayWsUri, CancellationToken.None);

        // Before revoke: frame forwards cleanly.
        await mob.SendFrameAsync(EncodeDataFrame(pcId.DeviceId, null, "before-revoke"u8.ToArray()), CancellationToken.None);
        byte[]? gotBefore = await pc.ReceiveFrameAsync(CancellationToken.None);
        Assert.NotNull(gotBefore);

        // Revoke grant.
        await pc.RevokeGrantAsync(mobId.DeviceId, CancellationToken.None);

        // After revoke: Relay rejects with NOT_AUTHORIZED.
        var errTcs = new TaskCompletionSource<ProtocolErrorCode>(TaskCreationOptions.RunContinuationsAsynchronously);
        mob.ControlErrorReceived += (_, code) => errTcs.TrySetResult(code);

        await mob.SendFrameAsync(EncodeDataFrame(pcId.DeviceId, null, "after-revoke"u8.ToArray()), CancellationToken.None);
        ProtocolErrorCode err = await errTcs.Task.WaitAsync(TimeSpan.FromSeconds(3));
        Assert.Equal(ProtocolErrorCode.NotAuthorized, err);
    }

    [Fact]
    public async Task Integration_Superseded_Closes_Oldest_Connection_When_MaxPerDevice_Exceeded()
    {
        await using RelayTestFactory factory = new(tempDir, maxConnectionsPerDevice: 1);
        RelayRegistry registry = factory.Services.GetRequiredService<RelayRegistry>();
        await registry.CreateTenantAsync("home");

        using var devId = DeviceIdentity.Generate();
        await registry.RegisterDeviceAsync("home", devId.DeviceId, devId.SigningPublicKey, devId.StaticPublicKey);

        await using RelayClient first = CreateClient(factory, devId);
        await first.ConnectAsync(RelayWsUri, CancellationToken.None);

        await using RelayClient second = CreateClient(factory, devId);
        await second.ConnectAsync(RelayWsUri, CancellationToken.None);

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(3));
        byte[]? eof = await first.ReceiveFrameAsync(cts.Token);
        Assert.Null(eof);
        Assert.Equal(ProtocolErrorCode.Superseded, first.LastError);
        Assert.Equal(RelayClientState.Authenticated, second.State);
    }

    [Fact]
    public async Task Sec_CrossTenantRoutingDenied_And_CrossTenantGrantRejected()
    {
        await using RelayTestFactory factory = new(tempDir);
        RelayRegistry registry = factory.Services.GetRequiredService<RelayRegistry>();
        await registry.CreateTenantAsync("tenant-a");
        await registry.CreateTenantAsync("tenant-b");

        using var devA = DeviceIdentity.Generate();
        using var devB = DeviceIdentity.Generate();
        await registry.RegisterDeviceAsync("tenant-a", devA.DeviceId, devA.SigningPublicKey, devA.StaticPublicKey);
        await registry.RegisterDeviceAsync("tenant-b", devB.DeviceId, devB.SigningPublicKey, devB.StaticPublicKey);

        await using RelayClient clientA = CreateClient(factory, devA);
        await using RelayClient clientB = CreateClient(factory, devB);
        await clientA.ConnectAsync(RelayWsUri, CancellationToken.None);
        await clientB.ConnectAsync(RelayWsUri, CancellationToken.None);

        // 1. Cross-tenant frame forwarding denied.
        var errTcs = new TaskCompletionSource<ProtocolErrorCode>(TaskCreationOptions.RunContinuationsAsynchronously);
        clientB.ControlErrorReceived += (_, code) => errTcs.TrySetResult(code);

        await clientB.SendFrameAsync(EncodeDataFrame(devA.DeviceId, null, "cross-tenant"u8.ToArray()), CancellationToken.None);
        Assert.Equal(ProtocolErrorCode.NotAuthorized, await errTcs.Task.WaitAsync(TimeSpan.FromSeconds(3)));

        // 2. Cross-tenant dual-signed grant.create denied when AllowCrossTenantPairs=false.
        byte[] hh = RandomNumberGenerator.GetBytes(32);
        var stmt = new PairStatement(ProtocolConstants.MajorVersion, devA.DeviceId, devB.DeviceId, hh, DateTimeOffset.UtcNow.ToUnixTimeSeconds());
        SignedPairStatement sigA = PairStatementCodec.Sign(devA, stmt);
        SignedPairStatement sigB = PairStatementCodec.Sign(devB, stmt);

        ProtocolException ex = await Assert.ThrowsAsync<ProtocolException>(async () =>
            await clientA.CreateGrantAsync(sigA, sigB, CancellationToken.None));
        Assert.Equal(ProtocolErrorCode.NotAuthorized, ex.Error.Code);

        RelayMetrics metrics = factory.Services.GetRequiredService<RelayMetrics>();
        Assert.True(metrics.RoutingDenials >= 2);
    }

    [Fact]
    public async Task Sec_DestinationIdManipulation_UngrantedPeerInSameTenantDenied()
    {
        await using RelayTestFactory factory = new(tempDir);
        (DeviceIdentity pcId, DeviceIdentity mobId) = await SeedGrantedPairAsync(factory, "home");
        using DeviceIdentity _pc = pcId;
        using DeviceIdentity _mob = mobId;

        RelayRegistry registry = factory.Services.GetRequiredService<RelayRegistry>();
        using var bystanderId = DeviceIdentity.Generate();
        await registry.RegisterDeviceAsync("home", bystanderId.DeviceId, bystanderId.SigningPublicKey, bystanderId.StaticPublicKey);

        await using RelayClient mob = CreateClient(factory, mobId);
        await using RelayClient bystander = CreateClient(factory, bystanderId);
        await mob.ConnectAsync(RelayWsUri, CancellationToken.None);
        await bystander.ConnectAsync(RelayWsUri, CancellationToken.None);

        var errTcs = new TaskCompletionSource<ProtocolErrorCode>(TaskCreationOptions.RunContinuationsAsynchronously);
        mob.ControlErrorReceived += (_, code) => errTcs.TrySetResult(code);

        // mob has a grant to pc, NOT to bystander -> dst manipulation must fail.
        await mob.SendFrameAsync(EncodeDataFrame(bystanderId.DeviceId, null, "hijack"u8.ToArray()), CancellationToken.None);
        Assert.Equal(ProtocolErrorCode.NotAuthorized, await errTcs.Task.WaitAsync(TimeSpan.FromSeconds(3)));

        RelayMetrics metrics = factory.Services.GetRequiredService<RelayMetrics>();
        Assert.True(metrics.RoutingDenials >= 1);
    }

    [Fact]
    public async Task Sec_UnilateralPairGrant_Rejected()
    {
        await using RelayTestFactory factory = new(tempDir);
        RelayRegistry registry = factory.Services.GetRequiredService<RelayRegistry>();
        await registry.CreateTenantAsync("home");

        using var devA = DeviceIdentity.Generate();
        using var devB = DeviceIdentity.Generate();
        await registry.RegisterDeviceAsync("home", devA.DeviceId, devA.SigningPublicKey, devA.StaticPublicKey);
        await registry.RegisterDeviceAsync("home", devB.DeviceId, devB.SigningPublicKey, devB.StaticPublicKey);

        await using RelayClient clientA = CreateClient(factory, devA);
        await clientA.ConnectAsync(RelayWsUri, CancellationToken.None);

        byte[] hh = RandomNumberGenerator.GetBytes(32);
        var stmt = new PairStatement(ProtocolConstants.MajorVersion, devA.DeviceId, devB.DeviceId, hh, DateTimeOffset.UtcNow.ToUnixTimeSeconds());
        SignedPairStatement validA = PairStatementCodec.Sign(devA, stmt);
        // Attacker supplies devA's signature for BOTH sigA and sigB (unilateral grant attempt).
        SignedPairStatement forgedB = new(stmt, validA.Signature);

        ProtocolException ex = await Assert.ThrowsAsync<ProtocolException>(async () =>
            await clientA.CreateGrantAsync(validA, forgedB, CancellationToken.None));
        Assert.Equal(ProtocolErrorCode.NotAuthorized, ex.Error.Code);

        bool hasGrant = await registry.HasActiveGrantAsync(devA.DeviceId, devB.DeviceId, allowCrossTenant: false);
        Assert.False(hasGrant);
    }

    [Fact]
    public async Task Sec_Invite_SingleUse_And_Expired_Rejected()
    {
        await using RelayTestFactory factory = new(tempDir);
        RelayRegistry registry = factory.Services.GetRequiredService<RelayRegistry>();
        await registry.CreateTenantAsync("home");

        string oneTimeInvite = (await registry.CreateInviteAsync("home", TimeSpan.FromHours(1), maxUses: 1)).Token;
        CreatedRelayInvite expiredCreated = await registry.CreateInviteAsync("home", TimeSpan.FromSeconds(60), maxUses: 1);
        string expiredInvite = expiredCreated.Token;

        // Backdate expires_at in SQLite so the invite is deterministically expired without sleeping.
        await using (var conn = new SqliteConnection($"Data Source={Path.Combine(tempDir, "relay.db")}"))
        {
            await conn.OpenAsync();
            await using SqliteCommand cmd = conn.CreateCommand();
            cmd.CommandText = "UPDATE invites SET expires_at = expires_at - 3600 WHERE id = $id;";
            cmd.Parameters.AddWithValue("$id", expiredCreated.InviteId);
            await cmd.ExecuteNonQueryAsync();
        }

        using var dev1 = DeviceIdentity.Generate();
        using var dev2 = DeviceIdentity.Generate();
        using var dev3 = DeviceIdentity.Generate();

        // First use succeeds.
        await using (RelayClient c1 = CreateClient(factory, dev1))
        {
            await c1.ConnectAndEnrollAsync(RelayWsUri, oneTimeInvite, CancellationToken.None);
            Assert.Equal(RelayClientState.Authenticated, c1.State);
        }

        // Second use of the same 1-use invite fails.
        await using (RelayClient c2 = CreateClient(factory, dev2))
        {
            ProtocolException ex = await Assert.ThrowsAsync<ProtocolException>(async () =>
                await c2.ConnectAndEnrollAsync(RelayWsUri, oneTimeInvite, CancellationToken.None));
            Assert.Equal(ProtocolErrorCode.NotAuthorized, ex.Error.Code);
        }

        // Expired invite fails.
        await using (RelayClient c3 = CreateClient(factory, dev3))
        {
            ProtocolException ex = await Assert.ThrowsAsync<ProtocolException>(async () =>
                await c3.ConnectAndEnrollAsync(RelayWsUri, expiredInvite, CancellationToken.None));
            Assert.Equal(ProtocolErrorCode.NotAuthorized, ex.Error.Code);
        }
    }

    [Fact]
    public async Task Sec_PreAuth_NonControl_Frame_Rejected_And_Closed()
    {
        await using RelayTestFactory factory = new(tempDir);
        WebSocketClient wsClient = factory.Server.CreateWebSocketClient();
        using WebSocket ws = await wsClient.ConnectAsync(RelayWsUri, CancellationToken.None);

        // Read auth.challenge first.
        byte[] buf = new byte[4096];
        WebSocketReceiveResult challengeRes = await ws.ReceiveAsync(buf, CancellationToken.None);
        Assert.Equal(WebSocketMessageType.Binary, challengeRes.MessageType);

        // Send a Data frame before authenticating -> must receive auth.fail (NOT_AUTHORIZED) and close.
        byte[] dataFrame = EncodeDataFrame("SOME_DEVICE", null, "unauthorized"u8.ToArray());
        await ws.SendAsync(dataFrame, WebSocketMessageType.Binary, true, CancellationToken.None);

        WebSocketReceiveResult failRes = await ws.ReceiveAsync(buf, CancellationToken.None);
        Assert.Equal(WebSocketMessageType.Binary, failRes.MessageType);
        Assert.True(FrameCodec.TryDecode(buf.AsMemory(0, failRes.Count), FrameCodecOptions.Default, out Frame failFrame, out _));
        string failJson = Encoding.UTF8.GetString(failFrame.Body.Span);
        Assert.Contains("auth.fail", failJson, StringComparison.Ordinal);
        Assert.Contains("NOT_AUTHORIZED", failJson, StringComparison.Ordinal);

        WebSocketReceiveResult closeRes = await ws.ReceiveAsync(buf, CancellationToken.None);
        Assert.Equal(WebSocketMessageType.Close, closeRes.MessageType);

        RelayMetrics metrics = factory.Services.GetRequiredService<RelayMetrics>();
        Assert.True(metrics.AuthFailures >= 1);
    }

    [Fact]
    public async Task Sec_OversizedFrame_PreAuth_And_PostAuth_Closed()
    {
        await using RelayTestFactory factory = new(tempDir, maxFrameBytes: 8192);

        // 1. Pre-auth frame > 2048 bytes -> closed with FRAME_TOO_LARGE.
        WebSocketClient wsClient = factory.Server.CreateWebSocketClient();
        using (WebSocket ws = await wsClient.ConnectAsync(RelayWsUri, CancellationToken.None))
        {
            byte[] buf = new byte[4096];
            _ = await ws.ReceiveAsync(buf, CancellationToken.None); // auth.challenge

            byte[] oversizedPreAuth = new byte[3000];
            await ws.SendAsync(oversizedPreAuth, WebSocketMessageType.Binary, true, CancellationToken.None);

            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(3));
            WebSocketReceiveResult closeRes = await ws.ReceiveAsync(buf, cts.Token);
            Assert.Equal(WebSocketMessageType.Close, closeRes.MessageType);
            Assert.Equal("FRAME_TOO_LARGE", ws.CloseStatusDescription);
        }

        // 2. Post-auth frame > 8192 bytes -> closed with FRAME_TOO_LARGE.
        (DeviceIdentity pcId, DeviceIdentity mobId) = await SeedGrantedPairAsync(factory, "home");
        using DeviceIdentity _pc = pcId;
        using DeviceIdentity _mob = mobId;

        await using RelayClient pc = CreateClient(factory, pcId);
        await pc.ConnectAsync(RelayWsUri, CancellationToken.None);

        byte[] oversizedPostAuth = new byte[12000];
        await pc.SendFrameAsync(oversizedPostAuth, CancellationToken.None);

        using var cts2 = new CancellationTokenSource(TimeSpan.FromSeconds(3));
        byte[]? eof = await pc.ReceiveFrameAsync(cts2.Token);
        Assert.Null(eof);
        Assert.Equal(ProtocolErrorCode.FrameTooLarge, pc.LastError);
    }

    [Fact]
    public async Task Sec_PerDeviceFlood_RateLimited()
    {
        await using RelayTestFactory factory = new(tempDir, framesPerSecond: 3);
        (DeviceIdentity pcId, DeviceIdentity mobId) = await SeedGrantedPairAsync(factory, "home");
        using DeviceIdentity _pc = pcId;
        using DeviceIdentity _mob = mobId;

        await using RelayClient pc = CreateClient(factory, pcId);
        await using RelayClient mob = CreateClient(factory, mobId);
        await pc.ConnectAsync(RelayWsUri, CancellationToken.None);
        await mob.ConnectAsync(RelayWsUri, CancellationToken.None);

        var rateLimitTcs = new TaskCompletionSource<ProtocolErrorCode>(TaskCreationOptions.RunContinuationsAsynchronously);
        pc.ControlErrorReceived += (_, code) =>
        {
            if (code == ProtocolErrorCode.RateLimited)
            {
                rateLimitTcs.TrySetResult(code);
            }
        };

        byte[] smallFrame = EncodeDataFrame(mobId.DeviceId, null, "flood"u8.ToArray());
        for (int i = 0; i < 10; i++)
        {
            await pc.SendFrameAsync(smallFrame, CancellationToken.None);
        }

        ProtocolErrorCode hit = await rateLimitTcs.Task.WaitAsync(TimeSpan.FromSeconds(3));
        Assert.Equal(ProtocolErrorCode.RateLimited, hit);

        RelayMetrics metrics = factory.Services.GetRequiredService<RelayMetrics>();
        Assert.True(metrics.RateLimitHits >= 1);
    }

    [Fact]
    public async Task Sec_RelaySeesOnlyCiphertext_NeverApplicationPlaintext()
    {
        const string SecretMarker = "SUPER_SECRET_AGENT_PROMPT_MARKER_9911";

        await using RelayTestFactory factory = new(tempDir);
        (DeviceIdentity pcId, DeviceIdentity mobId) = await SeedGrantedPairAsync(factory, "home");
        using DeviceIdentity _pc = pcId;
        using DeviceIdentity _mob = mobId;

        await using RelayClient pcRelay = CreateClient(factory, pcId);
        await using RelayClient mobRelay = CreateClient(factory, mobId);
        await pcRelay.ConnectAsync(RelayWsUri, CancellationToken.None);
        await mobRelay.ConnectAsync(RelayWsUri, CancellationToken.None);

        // Tap raw wire frames received by PC from the Relay to prove the Relay only forwards ciphertext.
        List<byte[]> capturedWireFrames = [];
        await using ITransportConnection pcWireTap = new WireTapTransport(pcRelay.AsTransportConnection(ownsClient: false), capturedWireFrames);
        await using ITransportConnection mobTransport = mobRelay.AsTransportConnection(ownsClient: false);

        Task<NoiseSecureChannel> pcTask = NoiseSecureChannel.EstablishAsync(
            pcWireTap,
            new SecureChannelOptions
            {
                Pattern = NoisePattern.KK,
                Initiator = false,
                LocalRole = PeerRole.Pc,
                Mode = NoiseMode.Relay,
                LocalStatic = pcId.StaticKeyPair,
                RemotePeer = new PeerKeyInfo(mobId.StaticPublicKey, mobId.SigningPublicKey),
                DestinationId = mobId.DeviceId,
                OwnsTransport = false,
            },
            CancellationToken.None).AsTask();

        Task<NoiseSecureChannel> mobTask = NoiseSecureChannel.EstablishAsync(
            mobTransport,
            new SecureChannelOptions
            {
                Pattern = NoisePattern.KK,
                Initiator = true,
                LocalRole = PeerRole.Mobile,
                Mode = NoiseMode.Relay,
                LocalStatic = mobId.StaticKeyPair,
                RemotePeer = new PeerKeyInfo(pcId.StaticPublicKey, pcId.SigningPublicKey),
                DestinationId = pcId.DeviceId,
                OwnsTransport = false,
            },
            CancellationToken.None).AsTask();

        NoiseSecureChannel[] channels = await Task.WhenAll(pcTask, mobTask);
        await using NoiseSecureChannel pcCh = channels[0];
        await using NoiseSecureChannel mobCh = channels[1];

        using JsonDocument secretBody = JsonDocument.Parse($"{{\"code\":\"INTERNAL_ERROR\",\"message\":\"{SecretMarker}\",\"retryable\":false}}");
        await mobCh.SendAsync("error", "c-secret", secretBody.RootElement, CancellationToken.None);

        InnerMessage? received = await pcCh.ReceiveAsync(CancellationToken.None);
        Assert.NotNull(received);
        Assert.Contains(SecretMarker, received!.Body.GetRawText(), StringComparison.Ordinal);

        // 1. Plaintext marker must NEVER appear in any raw wire frame transiting the Relay.
        Assert.NotEmpty(capturedWireFrames);
        foreach (byte[] rawFrame in capturedWireFrames)
        {
            Assert.DoesNotContain(SecretMarker, Encoding.Latin1.GetString(rawFrame), StringComparison.Ordinal);
        }

        // 2. Plaintext marker must NEVER appear in /metrics.
        using HttpClient http = factory.CreateClient();
        string metricsText = await http.GetStringAsync("/metrics");
        Assert.DoesNotContain(SecretMarker, metricsText, StringComparison.Ordinal);

        // 3. Plaintext marker must NEVER appear in relay.db.
        SqliteConnection.ClearAllPools();
        using var fs = new FileStream(Path.Combine(tempDir, "relay.db"), FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        byte[] dbBytes = new byte[fs.Length];
        await fs.ReadExactlyAsync(dbBytes);
        Assert.DoesNotContain(SecretMarker, Encoding.Latin1.GetString(dbBytes), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Relay_NoArbitraryForwarding()
    {
        await using RelayTestFactory factory = new(tempDir);
        using HttpClient http = factory.CreateClient();

        using var connectReq = new HttpRequestMessage(new HttpMethod("CONNECT"), "http://example.com:443/");
        HttpResponseMessage connectResp = await http.SendAsync(connectReq);
        Assert.True(
            connectResp.StatusCode is System.Net.HttpStatusCode.NotFound or System.Net.HttpStatusCode.MethodNotAllowed or System.Net.HttpStatusCode.BadRequest,
            $"Unexpected status for CONNECT: {connectResp.StatusCode}");

        HttpResponseMessage proxyResp = await http.GetAsync("/proxy?url=http://127.0.0.1/");
        Assert.Equal(System.Net.HttpStatusCode.NotFound, proxyResp.StatusCode);
    }

    private static async Task<(DeviceIdentity Pc, DeviceIdentity Mob)> SeedGrantedPairAsync(RelayTestFactory factory, string tenantName)
    {
        RelayRegistry registry = factory.Services.GetRequiredService<RelayRegistry>();
        RelayTenant tenant = await registry.CreateTenantAsync(tenantName);
        var pc = DeviceIdentity.Generate();
        var mob = DeviceIdentity.Generate();
        await registry.RegisterDeviceAsync(tenantName, pc.DeviceId, pc.SigningPublicKey, pc.StaticPublicKey);
        await registry.RegisterDeviceAsync(tenantName, mob.DeviceId, mob.SigningPublicKey, mob.StaticPublicKey);
        await registry.CreateGrantAsync(pc.DeviceId, mob.DeviceId, tenant.Id);
        return (pc, mob);
    }

    private static RelayClient CreateClient(RelayTestFactory factory, DeviceIdentity identity) =>
        new(identity, new RelayClientOptions
        {
            WebSocketFactory = async (uri, ct) =>
            {
                WebSocketClient wsClient = factory.Server.CreateWebSocketClient();
                return await wsClient.ConnectAsync(uri, ct);
            },
        });

    private static byte[] EncodeDataFrame(string dst, string? spoofedSrc, byte[] body)
    {
        var header = new OuterHeader
        {
            Type = FrameType.Data,
            Dst = dst,
            Src = spoofedSrc,
            Channel = "ch-relay-4b-test",
            Id = "AAAAAAAAAAAAAAAA",
        };
        Assert.True(FrameCodec.TryEncode(header, body, FrameCodecOptions.Default, out byte[]? encoded, out _));
        return encoded!;
    }

    private sealed class WireTapTransport(ITransportConnection inner, List<byte[]> captured) : ITransportConnection
    {
        public EndpointKind Kind => inner.Kind;

        public int MaxFrameBytes => inner.MaxFrameBytes;

        public ProtocolErrorCode? CloseReason => inner.CloseReason;

        public ValueTask SendAsync(ReadOnlyMemory<byte> frame, CancellationToken cancellationToken) =>
            inner.SendAsync(frame, cancellationToken);

        public async ValueTask<byte[]?> ReceiveAsync(CancellationToken cancellationToken)
        {
            byte[]? frame = await inner.ReceiveAsync(cancellationToken).ConfigureAwait(false);
            if (frame is not null)
            {
                captured.Add(frame);
            }

            return frame;
        }

        public ValueTask CloseAsync(ProtocolErrorCode? reason, CancellationToken cancellationToken) =>
            inner.CloseAsync(reason, cancellationToken);

        public ValueTask DisposeAsync() => inner.DisposeAsync();
    }

    private sealed class RelayTestFactory(
        string dataDir,
        int maxConnectionsPerDevice = 4,
        int framesPerSecond = 200,
        int maxFrameBytes = 65536) : WebApplicationFactory<Program>
    {
        protected override void ConfigureWebHost(IWebHostBuilder builder)
        {
            builder.UseEnvironment("Testing");
            builder.ConfigureAppConfiguration((_, config) =>
            {
                config.AddInMemoryCollection(new Dictionary<string, string?>
                {
                    ["FREEREIN_RELAY:DataDir"] = dataDir,
                    ["FREEREIN_RELAY:PublicUrl"] = "wss://relay.test/ws",
                    ["FREEREIN_RELAY:Limits:MaxConnectionsPerDevice"] = maxConnectionsPerDevice.ToString(CultureInfo.InvariantCulture),
                    ["FREEREIN_RELAY:Limits:FramesPerSecond"] = framesPerSecond.ToString(CultureInfo.InvariantCulture),
                    ["FREEREIN_RELAY:Limits:MaxFrameBytes"] = maxFrameBytes.ToString(CultureInfo.InvariantCulture),
                });
            });
        }
    }
}

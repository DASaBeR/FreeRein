using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using FreeRein.Connectivity;
using FreeRein.Connectivity.Protocol;
using FreeRein.Connectivity.Security;
using FreeRein.Connectivity.Security.Noise;
using FreeRein.Connectivity.Transport;
using FreeRein.Relay.Storage;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Xunit;

namespace FreeRein.Relay.Tests;

/// <summary>
/// CI log-redaction check (roadmap 5B, threat model <c>Sec_NoSecretsInLogs</c>):
/// runs a full enrollment, rendezvous pairing, grant creation, and encrypted KK session through the Relay
/// with <see cref="LogLevel.Trace"/> logging enabled and asserts that no invite token, QR secret/PSK,
/// or application plaintext ever appears in any log line, metric, or SQLite database byte.
/// </summary>
public sealed class LogRedactionCiTests : IDisposable
{
    private readonly string tempDir;
    private static readonly Uri RelayWsUri = new("ws://localhost/ws");

    public LogRedactionCiTests()
    {
        tempDir = Path.Combine(Path.GetTempPath(), "freerein-log-redact-" + Guid.NewGuid().ToString("N"));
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
    public async Task Ci_LogRedaction_NoInvitesPsksOrPlaintextLeakToLogsMetricsOrDb()
    {
        const string SecretPromptMarker = "CI_SECRET_PROMPT_MARKER_5B_7788";
        var logCapture = new CapturingLoggerProvider();

        await using var factory = new LogCapturingRelayFactory(tempDir, logCapture);
        RelayRegistry registry = factory.Services.GetRequiredService<RelayRegistry>();
        await registry.CreateTenantAsync("ci-tenant");

        string pcInvite = (await registry.CreateInviteAsync("ci-tenant", TimeSpan.FromHours(1), maxUses: 1)).Token;
        string mobInvite = (await registry.CreateInviteAsync("ci-tenant", TimeSpan.FromHours(1), maxUses: 1)).Token;

        using var pcId = DeviceIdentity.Generate();
        using var mobId = DeviceIdentity.Generate();
        var pcPairStore = new InMemoryPairStore();

        string qrUri;
        string qrPskParam;

        // 1. Enroll, open rendezvous, run Noise_XXpsk3 pairing, and create dual-signed pair grant.
        await using (RelayClient pcRelay = CreateClient(factory, pcId))
        await using (RelayClient mobRelay = CreateClient(factory, mobId))
        {
            await pcRelay.ConnectAndEnrollAsync(RelayWsUri, pcInvite, CancellationToken.None);
            await mobRelay.ConnectAndEnrollAsync(RelayWsUri, mobInvite, CancellationToken.None);

            string rv = Base64Url.Encode(RandomNumberGenerator.GetBytes(16));
            await pcRelay.OpenRendezvousAsync(rv, DateTimeOffset.UtcNow.AddSeconds(90), CancellationToken.None);

            using var pairingService = new QrPairingService(pcId, pcPairStore, mode: NoiseMode.Relay);
            ActivePairingSession session = pairingService.BeginSession(
                lanEndpoints: null,
                relayUrl: "wss://relay.ci/ws",
                rendezvousId: rv,
                ttl: TimeSpan.FromSeconds(90));
            qrUri = session.QrUri;

            Assert.True(PairingUri.TryParse(qrUri, TimeProvider.System, out PairingQrPayload? parsedQr, out _));
            using (PairingQrPayload qrOwned = parsedQr!)
            {
                qrPskParam = Base64Url.Encode(qrOwned.CopyPsk());
            }
            Assert.True(qrPskParam.Length >= 40);

            await using ITransportConnection pcTransport = pcRelay.AsTransportConnection(ownsClient: false);
            await using ITransportConnection mobTransport = mobRelay.AsTransportConnection(ownsClient: false);

            Task<PairingCompletion> pcTask = pairingService.AcceptPairingAsync(
                pcTransport,
                initialHandshakeFrame: null,
                confirmSasAsync: (_, _) => ValueTask.FromResult(true)).AsTask();

            Task<PairingCompletion> mobTask = PairingClient.PairAsync(
                mobTransport,
                mobId,
                "CI-Phone",
                "android",
                qrUri,
                confirmSasAsync: (_, _) => ValueTask.FromResult(true),
                mode: NoiseMode.Relay).AsTask();

            PairingCompletion[] paired = await Task.WhenAll(pcTask, mobTask);
            await using NoiseSecureChannel _p1 = paired[0].Channel;
            await using NoiseSecureChannel _m1 = paired[1].Channel;

            SignedPairStatement sigA = string.Equals(paired[0].LocalStatement.Statement.DeviceA, pcId.DeviceId, StringComparison.Ordinal)
                ? paired[0].LocalStatement
                : paired[0].RemoteStatement;
            SignedPairStatement sigB = string.Equals(paired[0].LocalStatement.Statement.DeviceB, pcId.DeviceId, StringComparison.Ordinal)
                ? paired[0].LocalStatement
                : paired[0].RemoteStatement;

            await pcRelay.CreateGrantAsync(sigA, sigB, CancellationToken.None);
        }

        // 2. Reconnect via KK and send a secret marker inside Noise ciphertext.
        await using (RelayClient pcRelay2 = CreateClient(factory, pcId))
        await using (RelayClient mobRelay2 = CreateClient(factory, mobId))
        {
            await pcRelay2.ConnectAsync(RelayWsUri, CancellationToken.None);
            await mobRelay2.ConnectAsync(RelayWsUri, CancellationToken.None);

            await using ITransportConnection pcT = pcRelay2.AsTransportConnection(ownsClient: false);
            await using ITransportConnection mobT = mobRelay2.AsTransportConnection(ownsClient: false);

            Task<NoiseSecureChannel> pcKk = NoiseSecureChannel.EstablishAsync(
                pcT,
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

            Task<NoiseSecureChannel> mobKk = NoiseSecureChannel.EstablishAsync(
                mobT,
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

            NoiseSecureChannel[] kk = await Task.WhenAll(pcKk, mobKk);
            await using NoiseSecureChannel pcCh = kk[0];
            await using NoiseSecureChannel mobCh = kk[1];

            using JsonDocument body = JsonDocument.Parse($"{{\"code\":\"INTERNAL_ERROR\",\"message\":\"{SecretPromptMarker}\",\"retryable\":false}}");
            await mobCh.SendAsync("error", "c-ci", body.RootElement, CancellationToken.None);
            InnerMessage? got = await pcCh.ReceiveAsync(CancellationToken.None);
            Assert.NotNull(got);
        }

        // 3. Assert ZERO secret leakage across all Trace logs, /metrics, and relay.db.
        string[] forbiddenSecrets = [pcInvite, mobInvite, qrUri, qrPskParam, SecretPromptMarker];

        string allLogs = string.Join('\n', logCapture.Entries);
        Assert.NotEmpty(allLogs);
        foreach (string secret in forbiddenSecrets)
        {
            Assert.DoesNotContain(secret, allLogs, StringComparison.Ordinal);
        }

        using HttpClient http = factory.CreateClient();
        string metricsText = await http.GetStringAsync("/metrics");
        foreach (string secret in forbiddenSecrets)
        {
            Assert.DoesNotContain(secret, metricsText, StringComparison.Ordinal);
        }

        SqliteConnection.ClearAllPools();
        using var fs = new FileStream(Path.Combine(tempDir, "relay.db"), FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        byte[] dbBytes = new byte[fs.Length];
        await fs.ReadExactlyAsync(dbBytes);
        string dbText = Encoding.Latin1.GetString(dbBytes);
        foreach (string secret in forbiddenSecrets)
        {
            Assert.DoesNotContain(secret, dbText, StringComparison.Ordinal);
        }
    }

    private static RelayClient CreateClient(WebApplicationFactory<Program> factory, DeviceIdentity identity) =>
        new(identity, new RelayClientOptions
        {
            WebSocketFactory = async (uri, ct) =>
            {
                WebSocketClient wsClient = factory.Server.CreateWebSocketClient();
                return await wsClient.ConnectAsync(uri, ct);
            },
        });

    private sealed class CapturingLoggerProvider : ILoggerProvider
    {
        public ConcurrentQueue<string> Entries { get; } = new();

        public ILogger CreateLogger(string categoryName) => new CapturingLogger(categoryName, Entries);

        public void Dispose()
        {
        }

        private sealed class CapturingLogger(string category, ConcurrentQueue<string> entries) : ILogger
        {
            public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

            public bool IsEnabled(LogLevel logLevel) => true;

            public void Log<TState>(
                LogLevel logLevel,
                EventId eventId,
                TState state,
                Exception? exception,
                Func<TState, Exception?, string> formatter)
            {
                string msg = formatter(state, exception);
                entries.Enqueue($"[{logLevel}] {category}: {msg} {exception}");
            }
        }
    }

    private sealed class LogCapturingRelayFactory(string dataDir, CapturingLoggerProvider capture) : WebApplicationFactory<Program>
    {
        protected override void ConfigureWebHost(IWebHostBuilder builder)
        {
            builder.UseEnvironment("Testing");
            builder.ConfigureLogging(logging =>
            {
                logging.SetMinimumLevel(LogLevel.Trace);
                logging.AddProvider(capture);
            });
            builder.ConfigureAppConfiguration((_, config) =>
            {
                config.AddInMemoryCollection(new Dictionary<string, string?>
                {
                    ["FREEREIN_RELAY:DataDir"] = dataDir,
                    ["FREEREIN_RELAY:PublicUrl"] = "wss://relay.ci/ws",
                });
            });
        }
    }
}


using System.Globalization;
using System.Net.WebSockets;
using FreeRein.Connectivity;
using FreeRein.Connectivity.Protocol;
using FreeRein.Connectivity.Security;
using FreeRein.Connectivity.Transport;
using FreeRein.Relay.Storage;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace FreeRein.Relay.Tests;

/// <summary>
/// Remote access plan 10B: a PC enrolled with an operator-issued invite may mint single-use, short-lived invites for the
/// phone it is pairing; phones (enrolled with such a device invite) and revoked devices may not.
/// </summary>
public sealed class DeviceInviteTests : IDisposable
{
    private static readonly Uri RelayWsUri = new("ws://localhost/ws");
    private readonly string tempDir;

    public DeviceInviteTests()
    {
        tempDir = Path.Combine(Path.GetTempPath(), "freerein-relay-invite-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
    }

    private string DbPath => Path.Combine(tempDir, "relay.db");

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        try
        {
            Directory.Delete(tempDir, recursive: true);
        }
        catch (IOException)
        {
            // Transient SQLite lock on Windows teardown.
        }
    }

    [Fact]
    public async Task Registry_OperatorEnrolledPc_CanMint_PhoneEnrolledWithIt_CannotMint()
    {
        RelayRegistry registry = await NewRegistryAsync();
        await registry.CreateTenantAsync("home");
        using DeviceIdentity pc = DeviceIdentity.Generate();
        using DeviceIdentity phone = DeviceIdentity.Generate();

        RelayDevice pcDevice = await EnrollAsync(registry, pc, (await registry.CreateInviteAsync("home", TimeSpan.FromMinutes(30), maxUses: 1)).Token);
        Assert.True(pcDevice.CanInvite);

        (DeviceInviteResult result, CreatedRelayInvite? invite) = await registry.CreateDeviceInviteAsync(pc.DeviceId, TimeSpan.FromMinutes(2));
        Assert.Equal(DeviceInviteResult.Created, result);
        Assert.NotNull(invite);
        Assert.Equal(1, invite.MaxUses);
        Assert.Equal("home", invite.TenantName);

        RelayDevice phoneDevice = await EnrollAsync(registry, phone, invite.Token);
        Assert.False(phoneDevice.CanInvite);
        Assert.Equal(pcDevice.TenantId, phoneDevice.TenantId);
        Assert.False((await registry.GetDeviceAsync(phone.DeviceId))!.CanInvite);

        (DeviceInviteResult phoneResult, CreatedRelayInvite? phoneInvite) = await registry.CreateDeviceInviteAsync(phone.DeviceId, TimeSpan.FromMinutes(2));
        Assert.Equal(DeviceInviteResult.NotAllowed, phoneResult);
        Assert.Null(phoneInvite);
    }

    [Fact]
    public async Task Registry_DeviceInvite_IsSingleUse()
    {
        RelayRegistry registry = await NewRegistryAsync();
        await registry.CreateTenantAsync("home");
        using DeviceIdentity pc = DeviceIdentity.Generate();
        using DeviceIdentity phone1 = DeviceIdentity.Generate();
        using DeviceIdentity phone2 = DeviceIdentity.Generate();
        await EnrollAsync(registry, pc, (await registry.CreateInviteAsync("home", TimeSpan.FromMinutes(30), maxUses: 1)).Token);

        (_, CreatedRelayInvite? invite) = await registry.CreateDeviceInviteAsync(pc.DeviceId, TimeSpan.FromMinutes(2));
        Assert.NotNull(await TryEnrollAsync(registry, phone1, invite!.Token));
        Assert.Null(await TryEnrollAsync(registry, phone2, invite.Token));
    }

    [Fact]
    public async Task Registry_DeviceInvite_TtlIsCappedAtFiveMinutes()
    {
        RelayRegistry registry = await NewRegistryAsync();
        await registry.CreateTenantAsync("home");
        using DeviceIdentity pc = DeviceIdentity.Generate();
        await EnrollAsync(registry, pc, (await registry.CreateInviteAsync("home", TimeSpan.FromMinutes(30), maxUses: 1)).Token);

        DateTimeOffset before = DateTimeOffset.UtcNow;
        (_, CreatedRelayInvite? invite) = await registry.CreateDeviceInviteAsync(pc.DeviceId, TimeSpan.FromHours(5));
        Assert.True(invite!.ExpiresAt <= DateTimeOffset.UtcNow + RelayRegistry.MaxDeviceInviteTtl + TimeSpan.FromSeconds(2));
        Assert.True(invite.ExpiresAt >= before + RelayRegistry.MaxDeviceInviteTtl - TimeSpan.FromSeconds(2));

        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => registry.CreateDeviceInviteAsync(pc.DeviceId, TimeSpan.Zero));
    }

    [Fact]
    public async Task Registry_DeviceInvite_RateLimitedPerHour_AndResetsAfterAnHour()
    {
        RelayRegistry registry = await NewRegistryAsync();
        await registry.CreateTenantAsync("home");
        using DeviceIdentity pc = DeviceIdentity.Generate();
        using DeviceIdentity otherPc = DeviceIdentity.Generate();
        await EnrollAsync(registry, pc, (await registry.CreateInviteAsync("home", TimeSpan.FromMinutes(30), maxUses: 1)).Token);
        await EnrollAsync(registry, otherPc, (await registry.CreateInviteAsync("home", TimeSpan.FromMinutes(30), maxUses: 1)).Token);

        for (int i = 0; i < RelayRegistry.MaxDeviceInvitesPerHour; i++)
        {
            Assert.Equal(DeviceInviteResult.Created, (await registry.CreateDeviceInviteAsync(pc.DeviceId, TimeSpan.FromMinutes(1))).Result);
        }

        (DeviceInviteResult limited, CreatedRelayInvite? none) = await registry.CreateDeviceInviteAsync(pc.DeviceId, TimeSpan.FromMinutes(1));
        Assert.Equal(DeviceInviteResult.RateLimited, limited);
        Assert.Null(none);

        // The limit is per creator, not per tenant.
        Assert.Equal(DeviceInviteResult.Created, (await registry.CreateDeviceInviteAsync(otherPc.DeviceId, TimeSpan.FromMinutes(1))).Result);

        // Invites older than an hour no longer count.
        await ExecuteSqlAsync("UPDATE invites SET created_at = created_at - 3601 WHERE created_by = $id;", ("$id", pc.DeviceId));
        Assert.Equal(DeviceInviteResult.Created, (await registry.CreateDeviceInviteAsync(pc.DeviceId, TimeSpan.FromMinutes(1))).Result);
    }

    [Fact]
    public async Task Registry_RevokedOrUnknownDevice_CannotMint()
    {
        RelayRegistry registry = await NewRegistryAsync();
        await registry.CreateTenantAsync("home");
        using DeviceIdentity pc = DeviceIdentity.Generate();
        await EnrollAsync(registry, pc, (await registry.CreateInviteAsync("home", TimeSpan.FromMinutes(30), maxUses: 1)).Token);

        Assert.True(await registry.RevokeDeviceAsync(pc.DeviceId));
        Assert.Equal(DeviceInviteResult.NotAllowed, (await registry.CreateDeviceInviteAsync(pc.DeviceId, TimeSpan.FromMinutes(1))).Result);
        Assert.Equal(DeviceInviteResult.NotAllowed, (await registry.CreateDeviceInviteAsync("unknown-device", TimeSpan.FromMinutes(1))).Result);
    }

    [Fact]
    public async Task Registry_Migration_AddsColumns_ExistingDevicesKeepInviteRight()
    {
        RelayRegistry registry = await NewRegistryAsync();
        await registry.CreateTenantAsync("home");
        using DeviceIdentity pc = DeviceIdentity.Generate();
        await EnrollAsync(registry, pc, (await registry.CreateInviteAsync("home", TimeSpan.FromMinutes(30), maxUses: 1)).Token);

        // Turn the database back into the pre-10B schema (as a v0.2.0-beta.1 Relay left it).
        await ExecuteSqlAsync("""
            DROP INDEX IF EXISTS ix_invites_created_by;
            ALTER TABLE invites DROP COLUMN created_by;
            ALTER TABLE devices DROP COLUMN can_invite;
            """);
        SqliteConnection.ClearAllPools();

        var upgraded = new RelayRegistry(DbPath);
        await upgraded.EnsureSchemaAsync();
        await upgraded.EnsureSchemaAsync(); // Idempotent.

        // Every pre-10B device was enrolled by the operator, so it keeps the right to invite its phones.
        Assert.True((await upgraded.GetDeviceAsync(pc.DeviceId))!.CanInvite);
        Assert.Equal(DeviceInviteResult.Created, (await upgraded.CreateDeviceInviteAsync(pc.DeviceId, TimeSpan.FromMinutes(1))).Result);
    }

    [Fact]
    public async Task Router_InviteCreate_PcGetsInvite_PhoneCanEnrollWithIt_PhoneIsRefused()
    {
        await using RelayTestFactory factory = new(tempDir);
        RelayRegistry registry = factory.Services.GetRequiredService<RelayRegistry>();
        await registry.CreateTenantAsync("home");
        string pcInvite = (await registry.CreateInviteAsync("home", TimeSpan.FromMinutes(30), maxUses: 1)).Token;
        using DeviceIdentity pc = DeviceIdentity.Generate();
        using DeviceIdentity phone = DeviceIdentity.Generate();

        await using RelayClient pcRelay = CreateClient(factory, pc);
        await pcRelay.ConnectAndEnrollAsync(RelayWsUri, pcInvite, CancellationToken.None);

        DateTimeOffset before = DateTimeOffset.UtcNow;
        (string token, DateTimeOffset expiresAt) = await pcRelay.CreateDeviceInviteAsync(TimeSpan.FromMinutes(2), CancellationToken.None);
        Assert.True(Base64Url.TryDecode(token, 32, out _));
        Assert.InRange(expiresAt, before.AddSeconds(110), before.AddSeconds(125));

        await using RelayClient phoneRelay = CreateClient(factory, phone);
        await phoneRelay.ConnectAndEnrollAsync(RelayWsUri, token, CancellationToken.None);
        Assert.Equal(RelayClientState.Authenticated, phoneRelay.State);

        ProtocolException refused = await Assert.ThrowsAsync<ProtocolException>(async () =>
            await phoneRelay.CreateDeviceInviteAsync(TimeSpan.FromMinutes(2), CancellationToken.None));
        Assert.Equal(ProtocolErrorCode.NotAuthorized, refused.Error.Code);
    }

    [Fact]
    public async Task Router_InviteCreate_RequestedTtlAboveFiveMinutesIsClamped()
    {
        await using RelayTestFactory factory = new(tempDir);
        RelayRegistry registry = factory.Services.GetRequiredService<RelayRegistry>();
        await registry.CreateTenantAsync("home");
        string pcInvite = (await registry.CreateInviteAsync("home", TimeSpan.FromMinutes(30), maxUses: 1)).Token;
        using DeviceIdentity pc = DeviceIdentity.Generate();
        await using RelayClient pcRelay = CreateClient(factory, pc);
        await pcRelay.ConnectAndEnrollAsync(RelayWsUri, pcInvite, CancellationToken.None);

        (_, DateTimeOffset expiresAt) = await pcRelay.CreateDeviceInviteAsync(TimeSpan.FromHours(3), CancellationToken.None);
        Assert.True(expiresAt <= DateTimeOffset.UtcNow + RelayRegistry.MaxDeviceInviteTtl + TimeSpan.FromSeconds(2));
    }

    [Fact]
    public async Task Router_InviteCreate_EleventhInHourIsRateLimited()
    {
        await using RelayTestFactory factory = new(tempDir);
        RelayRegistry registry = factory.Services.GetRequiredService<RelayRegistry>();
        await registry.CreateTenantAsync("home");
        string pcInvite = (await registry.CreateInviteAsync("home", TimeSpan.FromMinutes(30), maxUses: 1)).Token;
        using DeviceIdentity pc = DeviceIdentity.Generate();
        await using RelayClient pcRelay = CreateClient(factory, pc);
        await pcRelay.ConnectAndEnrollAsync(RelayWsUri, pcInvite, CancellationToken.None);

        for (int i = 0; i < RelayRegistry.MaxDeviceInvitesPerHour; i++)
        {
            await pcRelay.CreateDeviceInviteAsync(TimeSpan.FromMinutes(1), CancellationToken.None);
        }

        ProtocolException limited = await Assert.ThrowsAsync<ProtocolException>(async () =>
            await pcRelay.CreateDeviceInviteAsync(TimeSpan.FromMinutes(1), CancellationToken.None));
        Assert.Equal(ProtocolErrorCode.RateLimited, limited.Error.Code);
    }

    // Regression (2026-12-19 field test): a Windows PC 35 s ahead of the Relay could never pair through it, because the
    // rendezvous expiry allowed only 5 s of clock difference while authentication allows 5 minutes.
    [Theory]
    [InlineData(155)] // PC clock 35 s ahead, QR valid 120 s by the PC's clock
    [InlineData(120 + 299)] // PC clock almost 5 minutes ahead
    [InlineData(-60)] // PC clock 3 minutes behind: exp is already past by the Relay's clock
    public async Task Router_Rendezvous_AcceptsPcClockSkewWithinAuthTolerance(int expSecondsFromRelayNow)
    {
        await using RelayTestFactory factory = new(tempDir);
        using DeviceIdentity pc = DeviceIdentity.Generate();
        await using RelayClient pcRelay = await EnrolledPcAsync(factory, pc);
        string rv = Base64Url.Encode(System.Security.Cryptography.RandomNumberGenerator.GetBytes(16));

        await pcRelay.OpenRendezvousAsync(rv, DateTimeOffset.UtcNow.AddSeconds(expSecondsFromRelayNow), CancellationToken.None);
    }

    [Theory]
    [InlineData(120 + 300 + 30)] // beyond the lifetime plus the skew tolerance
    [InlineData(-300 - 30)] // expired longer ago than the skew tolerance
    public async Task Router_Rendezvous_RejectsExpiryOutsideSkewTolerance(int expSecondsFromRelayNow)
    {
        await using RelayTestFactory factory = new(tempDir);
        using DeviceIdentity pc = DeviceIdentity.Generate();
        await using RelayClient pcRelay = await EnrolledPcAsync(factory, pc);
        string rv = Base64Url.Encode(System.Security.Cryptography.RandomNumberGenerator.GetBytes(16));

        ProtocolException refused = await Assert.ThrowsAsync<ProtocolException>(async () =>
            await pcRelay.OpenRendezvousAsync(rv, DateTimeOffset.UtcNow.AddSeconds(expSecondsFromRelayNow), CancellationToken.None));
        Assert.Equal(ProtocolErrorCode.NotAuthorized, refused.Error.Code);
    }

    private static async Task<RelayClient> EnrolledPcAsync(RelayTestFactory factory, DeviceIdentity pc)
    {
        RelayRegistry registry = factory.Services.GetRequiredService<RelayRegistry>();
        await registry.CreateTenantAsync("home");
        string pcInvite = (await registry.CreateInviteAsync("home", TimeSpan.FromMinutes(30), maxUses: 1)).Token;
        RelayClient pcRelay = CreateClient(factory, pc);
        await pcRelay.ConnectAndEnrollAsync(RelayWsUri, pcInvite, CancellationToken.None);
        return pcRelay;
    }

    private async Task<RelayRegistry> NewRegistryAsync()
    {
        var registry = new RelayRegistry(DbPath);
        await registry.EnsureSchemaAsync();
        return registry;
    }

    private static async Task<RelayDevice> EnrollAsync(RelayRegistry registry, DeviceIdentity identity, string invite) =>
        await TryEnrollAsync(registry, identity, invite) ?? throw new InvalidOperationException("enrollment refused");

    private static Task<RelayDevice?> TryEnrollAsync(RelayRegistry registry, DeviceIdentity identity, string invite) =>
        registry.TryEnrollWithInviteAsync(invite, identity.SigningPublicKey, identity.StaticPublicKey);

    private async Task ExecuteSqlAsync(string sql, params (string Name, object Value)[] parameters)
    {
        await using var conn = new SqliteConnection($"Data Source={DbPath}");
        await conn.OpenAsync();
        await using SqliteCommand cmd = conn.CreateCommand();
        cmd.CommandText = sql;
        foreach ((string name, object value) in parameters)
        {
            cmd.Parameters.AddWithValue(name, value);
        }

        await cmd.ExecuteNonQueryAsync();
    }

    private static RelayClient CreateClient(RelayTestFactory factory, DeviceIdentity identity) =>
        new(identity, new RelayClientOptions
        {
            WebSocketFactory = async (uri, ct) =>
            {
                WebSocketClient wsClient = factory.Server.CreateWebSocketClient();
                WebSocket ws = await wsClient.ConnectAsync(uri, ct);
                return ws;
            },
        });

    private sealed class RelayTestFactory(string dataDir) : WebApplicationFactory<Program>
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
                    ["FREEREIN_RELAY:Limits:FramesPerSecond"] = 200.ToString(CultureInfo.InvariantCulture),
                });
            });
        }
    }
}

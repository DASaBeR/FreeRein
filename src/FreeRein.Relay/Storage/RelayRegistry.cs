using System.Security.Cryptography;
using System.Text;
using FreeRein.Connectivity.Security;
using Microsoft.Data.Sqlite;

namespace FreeRein.Relay.Storage;

/// <summary>Tenant row in the Relay SQLite registry (ADR-008).</summary>
public sealed record RelayTenant(long Id, string Name, DateTimeOffset CreatedAt);

/// <summary>Device registration row (public keys only; never private keys or content).</summary>
public sealed record RelayDevice(
    string DeviceId,
    long TenantId,
    string TenantName,
    ReadOnlyMemory<byte> Ed25519PublicKey,
    ReadOnlyMemory<byte> X25519PublicKey,
    DateTimeOffset CreatedAt,
    DateTimeOffset? LastSeenAt,
    DateTimeOffset? RevokedAt,
    bool CanInvite = false);

/// <summary>Result of creating a one-time enrollment invite. Plaintext <see cref="Token"/> is returned once and never stored.</summary>
public sealed record CreatedRelayInvite(string InviteId, string TenantName, string Token, DateTimeOffset ExpiresAt, int MaxUses);

/// <summary>Outcome of <see cref="RelayRegistry.CreateDeviceInviteAsync"/>.</summary>
public enum DeviceInviteResult
{
    /// <summary>The invite was created.</summary>
    Created,

    /// <summary>The device is unknown, revoked, or was not enrolled with an operator-issued invite.</summary>
    NotAllowed,

    /// <summary>The device has created too many invites in the last hour.</summary>
    RateLimited,
}

/// <summary>Pair grant row allowing the Relay to route ciphertext between two devices.</summary>
public sealed record RelayPairGrant(
    string DeviceA,
    string DeviceB,
    long TenantId,
    DateTimeOffset CreatedAt,
    DateTimeOffset? RevokedAt);

/// <summary>
/// Single-file SQLite registry for tenants, devices (public keys only), hashed enrollment invites, pair grants,
/// and revocations (ADR-008). Never stores messages, payloads, or transcripts.
/// </summary>
public sealed class RelayRegistry
{
    private readonly string connectionString;
    private readonly TimeProvider timeProvider;

    /// <summary>Creates a SQLite registry backed by <paramref name="databasePath"/>.</summary>
    public RelayRegistry(string databasePath, TimeProvider? timeProvider = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(databasePath);
        string? dir = Path.GetDirectoryName(databasePath);
        if (!string.IsNullOrEmpty(dir))
        {
            Directory.CreateDirectory(dir);
        }

        var builder = new SqliteConnectionStringBuilder
        {
            DataSource = databasePath,
            Mode = SqliteOpenMode.ReadWriteCreate,
            Pooling = true,
        };
        connectionString = builder.ToString();
        this.timeProvider = timeProvider ?? TimeProvider.System;
    }

    /// <summary>Creates tables and pragmas if they do not exist yet.</summary>
    public async Task EnsureSchemaAsync(CancellationToken cancellationToken = default)
    {
        await using SqliteConnection conn = await OpenAsync(cancellationToken).ConfigureAwait(false);
        await using SqliteCommand cmd = conn.CreateCommand();
        cmd.CommandText =
            """
            PRAGMA journal_mode = WAL;
            PRAGMA foreign_keys = ON;
            PRAGMA busy_timeout = 5000;

            CREATE TABLE IF NOT EXISTS tenants (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL UNIQUE,
                created_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS devices (
                device_id TEXT PRIMARY KEY,
                tenant_id INTEGER NOT NULL REFERENCES tenants(id),
                ed25519_pub BLOB NOT NULL,
                x25519_pub BLOB NOT NULL,
                created_at INTEGER NOT NULL,
                last_seen_at INTEGER NULL,
                revoked_at INTEGER NULL
            );

            CREATE TABLE IF NOT EXISTS invites (
                id TEXT PRIMARY KEY,
                tenant_id INTEGER NOT NULL REFERENCES tenants(id),
                token_hash BLOB NOT NULL UNIQUE,
                expires_at INTEGER NOT NULL,
                max_uses INTEGER NOT NULL,
                uses INTEGER NOT NULL DEFAULT 0,
                created_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS pair_grants (
                device_a TEXT NOT NULL,
                device_b TEXT NOT NULL,
                tenant_id INTEGER NOT NULL REFERENCES tenants(id),
                created_at INTEGER NOT NULL,
                revoked_at INTEGER NULL,
                PRIMARY KEY (device_a, device_b)
            );

            CREATE TABLE IF NOT EXISTS revocations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target_type TEXT NOT NULL,
                target_id TEXT NOT NULL,
                revoked_at INTEGER NOT NULL,
                reason TEXT NULL
            );
            """;
        await cmd.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);

        // Remote access plan 10B. invites.created_by: NULL for operator-issued invites (admin CLI / setup), otherwise the
        // device that minted it. devices.can_invite: only devices enrolled with an operator-issued invite (the user's PCs)
        // may mint invites, so a device enrolled through a PC-minted invite (a phone) can never add more devices.
        // Rows that predate the column were all enrolled with operator-issued invites, hence DEFAULT 1.
        await EnsureColumnAsync(conn, "invites", "created_by", "TEXT NULL", cancellationToken).ConfigureAwait(false);
        await EnsureColumnAsync(conn, "devices", "can_invite", "INTEGER NOT NULL DEFAULT 1", cancellationToken).ConfigureAwait(false);

        await using SqliteCommand index = conn.CreateCommand();
        index.CommandText = "CREATE INDEX IF NOT EXISTS ix_invites_created_by ON invites (created_by, created_at);";
        await index.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Longest lifetime of a device-minted invite.</summary>
    public static readonly TimeSpan MaxDeviceInviteTtl = TimeSpan.FromMinutes(5);

    /// <summary>Most invites one device may mint per rolling hour.</summary>
    public const int MaxDeviceInvitesPerHour = 10;

    /// <summary>
    /// Creates a single-use invite in <paramref name="creatorDeviceId"/>'s tenant on behalf of that device (a PC adding a
    /// phone). Allowed only for active devices with <c>can_invite</c>; at most <see cref="MaxDeviceInvitesPerHour"/> per
    /// rolling hour (counted from the database, so a restart does not reset it); TTL clamped to
    /// <see cref="MaxDeviceInviteTtl"/>.
    /// </summary>
    public async Task<(DeviceInviteResult Result, CreatedRelayInvite? Invite)> CreateDeviceInviteAsync(
        string creatorDeviceId,
        TimeSpan ttl,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(creatorDeviceId);
        if (ttl <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(ttl), "TTL must be positive.");
        }

        if (ttl > MaxDeviceInviteTtl)
        {
            ttl = MaxDeviceInviteTtl;
        }

        DateTimeOffset now = timeProvider.GetUtcNow();
        await using SqliteConnection conn = await OpenAsync(cancellationToken).ConfigureAwait(false);
        await using var tx = (SqliteTransaction)await conn.BeginTransactionAsync(cancellationToken).ConfigureAwait(false);

        long tenantId;
        string tenantName;
        await using (SqliteCommand find = conn.CreateCommand())
        {
            find.Transaction = tx;
            find.CommandText =
                """
                SELECT d.tenant_id, t.name FROM devices d JOIN tenants t ON t.id = d.tenant_id
                WHERE d.device_id = $id AND d.revoked_at IS NULL AND d.can_invite = 1;
                """;
            find.Parameters.AddWithValue("$id", creatorDeviceId);
            await using SqliteDataReader r = await find.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
            if (!await r.ReadAsync(cancellationToken).ConfigureAwait(false))
            {
                return (DeviceInviteResult.NotAllowed, null);
            }

            tenantId = r.GetInt64(0);
            tenantName = r.GetString(1);
        }

        await using (SqliteCommand count = conn.CreateCommand())
        {
            count.Transaction = tx;
            count.CommandText = "SELECT COUNT(*) FROM invites WHERE created_by = $id AND created_at > $since;";
            count.Parameters.AddWithValue("$id", creatorDeviceId);
            count.Parameters.AddWithValue("$since", (now - TimeSpan.FromHours(1)).ToUnixTimeSeconds());
            long recent = (long)(await count.ExecuteScalarAsync(cancellationToken).ConfigureAwait(false) ?? 0L);
            if (recent >= MaxDeviceInvitesPerHour)
            {
                return (DeviceInviteResult.RateLimited, null);
            }
        }

        CreatedRelayInvite invite = await InsertInviteAsync(conn, tx, tenantId, tenantName, ttl, 1, creatorDeviceId, cancellationToken).ConfigureAwait(false);
        await tx.CommitAsync(cancellationToken).ConfigureAwait(false);
        return (DeviceInviteResult.Created, invite);
    }

    private static async Task EnsureColumnAsync(SqliteConnection conn, string table, string column, string definition, CancellationToken cancellationToken)
    {
        await using SqliteCommand info = conn.CreateCommand();
        info.CommandText = $"SELECT 1 FROM pragma_table_info('{table}') WHERE name = '{column}';";
        if (await info.ExecuteScalarAsync(cancellationToken).ConfigureAwait(false) is not null)
        {
            return;
        }

        await using SqliteCommand alter = conn.CreateCommand();
        alter.CommandText = $"ALTER TABLE {table} ADD COLUMN {column} {definition};";
        await alter.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Verifies the database is writable (used by <c>/healthz</c>).</summary>
    public async Task<bool> CheckWritableAsync(CancellationToken cancellationToken = default)
    {
        try
        {
            await using SqliteConnection conn = await OpenAsync(cancellationToken).ConfigureAwait(false);
            await using SqliteCommand cmd = conn.CreateCommand();
            cmd.CommandText = "BEGIN IMMEDIATE; ROLLBACK;";
            await cmd.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
            return true;
        }
        catch
        {
            return false;
        }
    }

    /// <summary>Creates a new tenant label.</summary>
    public async Task<RelayTenant> CreateTenantAsync(string name, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(name) || name.Length > 64)
        {
            throw new ArgumentException("Tenant name must be 1..64 non-whitespace characters.", nameof(name));
        }

        string trimmed = name.Trim();
        long now = timeProvider.GetUtcNow().ToUnixTimeSeconds();
        await using SqliteConnection conn = await OpenAsync(cancellationToken).ConfigureAwait(false);
        await using SqliteCommand cmd = conn.CreateCommand();
        cmd.CommandText = "INSERT INTO tenants (name, created_at) VALUES ($name, $now); SELECT last_insert_rowid();";
        cmd.Parameters.AddWithValue("$name", trimmed);
        cmd.Parameters.AddWithValue("$now", now);
        long id = Convert.ToInt64(await cmd.ExecuteScalarAsync(cancellationToken).ConfigureAwait(false), System.Globalization.CultureInfo.InvariantCulture);
        return new RelayTenant(id, trimmed, DateTimeOffset.FromUnixTimeSeconds(now));
    }

    /// <summary>Lists all tenants.</summary>
    public async Task<IReadOnlyList<RelayTenant>> ListTenantsAsync(CancellationToken cancellationToken = default)
    {
        var list = new List<RelayTenant>();
        await using SqliteConnection conn = await OpenAsync(cancellationToken).ConfigureAwait(false);
        await using SqliteCommand cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT id, name, created_at FROM tenants ORDER BY id;";
        await using SqliteDataReader reader = await cmd.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
        while (await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
        {
            list.Add(new RelayTenant(reader.GetInt64(0), reader.GetString(1), DateTimeOffset.FromUnixTimeSeconds(reader.GetInt64(2))));
        }

        return list;
    }

    /// <summary>Creates a one-time (or bounded-use) enrollment invite stored hashed with SHA-256.</summary>
    public async Task<CreatedRelayInvite> CreateInviteAsync(
        string tenantName,
        TimeSpan ttl,
        int maxUses = 1,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(tenantName);
        if (ttl <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(ttl), "TTL must be positive.");
        }

        if (maxUses <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(maxUses), "maxUses must be positive.");
        }

        await using SqliteConnection conn = await OpenAsync(cancellationToken).ConfigureAwait(false);
        long? tenantId = await FindTenantIdAsync(conn, tenantName.Trim(), cancellationToken).ConfigureAwait(false);
        if (tenantId is null)
        {
            throw new InvalidOperationException($"Tenant '{tenantName}' does not exist.");
        }

        return await InsertInviteAsync(conn, null, tenantId.Value, tenantName.Trim(), ttl, maxUses, null, cancellationToken).ConfigureAwait(false);
    }

    private async Task<CreatedRelayInvite> InsertInviteAsync(
        SqliteConnection conn,
        SqliteTransaction? tx,
        long tenantId,
        string tenantName,
        TimeSpan ttl,
        int maxUses,
        string? createdBy,
        CancellationToken cancellationToken)
    {
        byte[] rawToken = RandomNumberGenerator.GetBytes(32);
        string token = Base64Url.Encode(rawToken);
        byte[] hash = SHA256.HashData(Encoding.ASCII.GetBytes(token));
        string inviteId = Base64Url.Encode(RandomNumberGenerator.GetBytes(9));

        DateTimeOffset now = timeProvider.GetUtcNow();
        DateTimeOffset expiresAt = now + ttl;

        await using SqliteCommand cmd = conn.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText =
            """
            INSERT INTO invites (id, tenant_id, token_hash, expires_at, max_uses, uses, created_at, created_by)
            VALUES ($id, $tid, $hash, $exp, $max, 0, $now, $by);
            """;
        cmd.Parameters.AddWithValue("$id", inviteId);
        cmd.Parameters.AddWithValue("$tid", tenantId);
        cmd.Parameters.AddWithValue("$hash", hash);
        cmd.Parameters.AddWithValue("$exp", expiresAt.ToUnixTimeSeconds());
        cmd.Parameters.AddWithValue("$max", maxUses);
        cmd.Parameters.AddWithValue("$now", now.ToUnixTimeSeconds());
        cmd.Parameters.AddWithValue("$by", (object?)createdBy ?? DBNull.Value);
        await cmd.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);

        return new CreatedRelayInvite(inviteId, tenantName, token, expiresAt, maxUses);
    }

    /// <summary>Registers a device's public keys under a tenant (public keys only).</summary>
    public async Task RegisterDeviceAsync(
        string tenantName,
        string deviceId,
        ReadOnlyMemory<byte> ed25519PublicKey,
        ReadOnlyMemory<byte> x25519PublicKey,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(tenantName);
        ArgumentException.ThrowIfNullOrWhiteSpace(deviceId);
        if (ed25519PublicKey.Length != 32 || x25519PublicKey.Length != 32)
        {
            throw new ArgumentException("Device public keys must be 32 bytes each.");
        }

        await using SqliteConnection conn = await OpenAsync(cancellationToken).ConfigureAwait(false);
        long? tenantId = await FindTenantIdAsync(conn, tenantName.Trim(), cancellationToken).ConfigureAwait(false);
        if (tenantId is null)
        {
            throw new InvalidOperationException($"Tenant '{tenantName}' does not exist.");
        }

        long now = timeProvider.GetUtcNow().ToUnixTimeSeconds();
        await using SqliteCommand cmd = conn.CreateCommand();
        cmd.CommandText =
            """
            INSERT INTO devices (device_id, tenant_id, ed25519_pub, x25519_pub, created_at)
            VALUES ($id, $tid, $ed, $x, $now);
            """;
        cmd.Parameters.AddWithValue("$id", deviceId);
        cmd.Parameters.AddWithValue("$tid", tenantId.Value);
        cmd.Parameters.AddWithValue("$ed", ed25519PublicKey.ToArray());
        cmd.Parameters.AddWithValue("$x", x25519PublicKey.ToArray());
        cmd.Parameters.AddWithValue("$now", now);
        await cmd.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Lists registered devices, optionally filtered by tenant name.</summary>
    public async Task<IReadOnlyList<RelayDevice>> ListDevicesAsync(string? tenantName = null, CancellationToken cancellationToken = default)
    {
        var list = new List<RelayDevice>();
        await using SqliteConnection conn = await OpenAsync(cancellationToken).ConfigureAwait(false);
        await using SqliteCommand cmd = conn.CreateCommand();
        cmd.CommandText = tenantName is null
            ? """
              SELECT d.device_id, d.tenant_id, t.name, d.ed25519_pub, d.x25519_pub, d.created_at, d.last_seen_at, d.revoked_at, d.can_invite
              FROM devices d JOIN tenants t ON t.id = d.tenant_id ORDER BY d.created_at;
              """
            : """
              SELECT d.device_id, d.tenant_id, t.name, d.ed25519_pub, d.x25519_pub, d.created_at, d.last_seen_at, d.revoked_at, d.can_invite
              FROM devices d JOIN tenants t ON t.id = d.tenant_id WHERE t.name = $tname ORDER BY d.created_at;
              """;
        if (tenantName is not null)
        {
            cmd.Parameters.AddWithValue("$tname", tenantName.Trim());
        }

        await using SqliteDataReader reader = await cmd.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
        while (await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
        {
            list.Add(new RelayDevice(
                reader.GetString(0),
                reader.GetInt64(1),
                reader.GetString(2),
                (byte[])reader.GetValue(3),
                (byte[])reader.GetValue(4),
                DateTimeOffset.FromUnixTimeSeconds(reader.GetInt64(5)),
                reader.IsDBNull(6) ? null : DateTimeOffset.FromUnixTimeSeconds(reader.GetInt64(6)),
                reader.IsDBNull(7) ? null : DateTimeOffset.FromUnixTimeSeconds(reader.GetInt64(7)),
                reader.GetInt64(8) == 1));
        }

        return list;
    }

    /// <summary>Revokes a device and all of its pair grants.</summary>
    public async Task<bool> RevokeDeviceAsync(string deviceId, string? reason = null, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(deviceId);
        long now = timeProvider.GetUtcNow().ToUnixTimeSeconds();
        await using SqliteConnection conn = await OpenAsync(cancellationToken).ConfigureAwait(false);
        await using SqliteTransaction tx = (SqliteTransaction)await conn.BeginTransactionAsync(cancellationToken).ConfigureAwait(false);

        int affected;
        await using (SqliteCommand cmd = conn.CreateCommand())
        {
            cmd.Transaction = tx;
            cmd.CommandText = "UPDATE devices SET revoked_at = COALESCE(revoked_at, $now) WHERE device_id = $id;";
            cmd.Parameters.AddWithValue("$now", now);
            cmd.Parameters.AddWithValue("$id", deviceId);
            affected = await cmd.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
        }

        if (affected == 0)
        {
            await tx.RollbackAsync(cancellationToken).ConfigureAwait(false);
            return false;
        }

        await using (SqliteCommand grantCmd = conn.CreateCommand())
        {
            grantCmd.Transaction = tx;
            grantCmd.CommandText = "UPDATE pair_grants SET revoked_at = COALESCE(revoked_at, $now) WHERE device_a = $id OR device_b = $id;";
            grantCmd.Parameters.AddWithValue("$now", now);
            grantCmd.Parameters.AddWithValue("$id", deviceId);
            await grantCmd.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
        }

        await using (SqliteCommand revCmd = conn.CreateCommand())
        {
            revCmd.Transaction = tx;
            revCmd.CommandText = "INSERT INTO revocations (target_type, target_id, revoked_at, reason) VALUES ('device', $id, $now, $reason);";
            revCmd.Parameters.AddWithValue("$id", deviceId);
            revCmd.Parameters.AddWithValue("$now", now);
            revCmd.Parameters.AddWithValue("$reason", (object?)reason ?? DBNull.Value);
            await revCmd.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
        }

        await tx.CommitAsync(cancellationToken).ConfigureAwait(false);
        return true;
    }

    /// <summary>Creates a pair grant row between two devices.</summary>
    public async Task CreateGrantAsync(string deviceA, string deviceB, long tenantId, CancellationToken cancellationToken = default)
    {
        (string a, string b) = CanonicalPair(deviceA, deviceB);
        long now = timeProvider.GetUtcNow().ToUnixTimeSeconds();
        await using SqliteConnection conn = await OpenAsync(cancellationToken).ConfigureAwait(false);
        await using SqliteCommand cmd = conn.CreateCommand();
        cmd.CommandText =
            """
            INSERT INTO pair_grants (device_a, device_b, tenant_id, created_at, revoked_at)
            VALUES ($a, $b, $tid, $now, NULL)
            ON CONFLICT(device_a, device_b) DO UPDATE SET revoked_at = NULL, created_at = $now;
            """;
        cmd.Parameters.AddWithValue("$a", a);
        cmd.Parameters.AddWithValue("$b", b);
        cmd.Parameters.AddWithValue("$tid", tenantId);
        cmd.Parameters.AddWithValue("$now", now);
        await cmd.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Lists all pair grants.</summary>
    public async Task<IReadOnlyList<RelayPairGrant>> ListGrantsAsync(CancellationToken cancellationToken = default)
    {
        var list = new List<RelayPairGrant>();
        await using SqliteConnection conn = await OpenAsync(cancellationToken).ConfigureAwait(false);
        await using SqliteCommand cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT device_a, device_b, tenant_id, created_at, revoked_at FROM pair_grants ORDER BY created_at;";
        await using SqliteDataReader reader = await cmd.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
        while (await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
        {
            list.Add(new RelayPairGrant(
                reader.GetString(0),
                reader.GetString(1),
                reader.GetInt64(2),
                DateTimeOffset.FromUnixTimeSeconds(reader.GetInt64(3)),
                reader.IsDBNull(4) ? null : DateTimeOffset.FromUnixTimeSeconds(reader.GetInt64(4))));
        }

        return list;
    }

    /// <summary>Revokes a pair grant between <paramref name="deviceA"/> and <paramref name="deviceB"/>.</summary>
    public async Task<bool> RevokeGrantAsync(string deviceA, string deviceB, CancellationToken cancellationToken = default)
    {
        (string a, string b) = CanonicalPair(deviceA, deviceB);
        long now = timeProvider.GetUtcNow().ToUnixTimeSeconds();
        await using SqliteConnection conn = await OpenAsync(cancellationToken).ConfigureAwait(false);
        await using SqliteCommand cmd = conn.CreateCommand();
        cmd.CommandText = "UPDATE pair_grants SET revoked_at = COALESCE(revoked_at, $now) WHERE device_a = $a AND device_b = $b;";
        cmd.Parameters.AddWithValue("$now", now);
        cmd.Parameters.AddWithValue("$a", a);
        cmd.Parameters.AddWithValue("$b", b);
        int affected = await cmd.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
        return affected > 0;
    }

    /// <summary>Looks up a registered device by <paramref name="deviceId"/>, or <see langword="null"/> if not found.</summary>
    public async Task<RelayDevice?> GetDeviceAsync(string deviceId, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(deviceId);
        await using SqliteConnection conn = await OpenAsync(cancellationToken).ConfigureAwait(false);
        await using SqliteCommand cmd = conn.CreateCommand();
        cmd.CommandText =
            """
            SELECT d.device_id, d.tenant_id, t.name, d.ed25519_pub, d.x25519_pub, d.created_at, d.last_seen_at, d.revoked_at, d.can_invite
            FROM devices d JOIN tenants t ON t.id = d.tenant_id
            WHERE d.device_id = $id;
            """;
        cmd.Parameters.AddWithValue("$id", deviceId);
        await using SqliteDataReader reader = await cmd.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
        if (!await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
        {
            return null;
        }

        return new RelayDevice(
            reader.GetString(0),
            reader.GetInt64(1),
            reader.GetString(2),
            (byte[])reader.GetValue(3),
            (byte[])reader.GetValue(4),
            DateTimeOffset.FromUnixTimeSeconds(reader.GetInt64(5)),
            reader.IsDBNull(6) ? null : DateTimeOffset.FromUnixTimeSeconds(reader.GetInt64(6)),
            reader.IsDBNull(7) ? null : DateTimeOffset.FromUnixTimeSeconds(reader.GetInt64(7)),
            reader.GetInt64(8) == 1);
    }

    /// <summary>Updates <c>last_seen_at</c> for an authenticated device.</summary>
    public async Task TouchDeviceLastSeenAsync(string deviceId, CancellationToken cancellationToken = default)
    {
        long now = timeProvider.GetUtcNow().ToUnixTimeSeconds();
        await using SqliteConnection conn = await OpenAsync(cancellationToken).ConfigureAwait(false);
        await using SqliteCommand cmd = conn.CreateCommand();
        cmd.CommandText = "UPDATE devices SET last_seen_at = $now WHERE device_id = $id;";
        cmd.Parameters.AddWithValue("$now", now);
        cmd.Parameters.AddWithValue("$id", deviceId);
        await cmd.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Atomically validates and consumes a one-time (or bounded-use) enrollment invite and registers the device's public keys.
    /// Returns the registered <see cref="RelayDevice"/>, or <see langword="null"/> if the invite is invalid, expired, or exhausted.
    /// </summary>
    public async Task<RelayDevice?> TryEnrollWithInviteAsync(
        string inviteToken,
        ReadOnlyMemory<byte> ed25519PublicKey,
        ReadOnlyMemory<byte> x25519PublicKey,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(inviteToken) || ed25519PublicKey.Length != 32 || x25519PublicKey.Length != 32)
        {
            return null;
        }

        (string deviceId, _) = DeviceIdentity.ComputeIds(x25519PublicKey.Span, ed25519PublicKey.Span);
        byte[] tokenHash = SHA256.HashData(Encoding.ASCII.GetBytes(inviteToken));
        long now = timeProvider.GetUtcNow().ToUnixTimeSeconds();

        await using SqliteConnection conn = await OpenAsync(cancellationToken).ConfigureAwait(false);
        await using SqliteTransaction tx = (SqliteTransaction)await conn.BeginTransactionAsync(cancellationToken).ConfigureAwait(false);

        long tenantId;
        string tenantName;
        bool canInvite;
        await using (SqliteCommand findCmd = conn.CreateCommand())
        {
            findCmd.Transaction = tx;
            findCmd.CommandText =
                """
                SELECT i.tenant_id, t.name, i.created_by IS NULL
                FROM invites i JOIN tenants t ON t.id = i.tenant_id
                WHERE i.token_hash = $hash AND i.expires_at > $now AND i.uses < i.max_uses;
                """;
            findCmd.Parameters.AddWithValue("$hash", tokenHash);
            findCmd.Parameters.AddWithValue("$now", now);
            await using SqliteDataReader r = await findCmd.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
            if (!await r.ReadAsync(cancellationToken).ConfigureAwait(false))
            {
                await tx.RollbackAsync(cancellationToken).ConfigureAwait(false);
                return null;
            }

            tenantId = r.GetInt64(0);
            tenantName = r.GetString(1);
            canInvite = r.GetInt64(2) == 1;
        }

        // Atomically consume one use.
        await using (SqliteCommand useCmd = conn.CreateCommand())
        {
            useCmd.Transaction = tx;
            useCmd.CommandText = "UPDATE invites SET uses = uses + 1 WHERE token_hash = $hash AND uses < max_uses AND expires_at > $now;";
            useCmd.Parameters.AddWithValue("$hash", tokenHash);
            useCmd.Parameters.AddWithValue("$now", now);
            if (await useCmd.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false) != 1)
            {
                await tx.RollbackAsync(cancellationToken).ConfigureAwait(false);
                return null;
            }
        }

        // Reject re-enrolling an already-registered device ID.
        await using (SqliteCommand existsCmd = conn.CreateCommand())
        {
            existsCmd.Transaction = tx;
            existsCmd.CommandText = "SELECT 1 FROM devices WHERE device_id = $id;";
            existsCmd.Parameters.AddWithValue("$id", deviceId);
            if (await existsCmd.ExecuteScalarAsync(cancellationToken).ConfigureAwait(false) is not null)
            {
                await tx.RollbackAsync(cancellationToken).ConfigureAwait(false);
                return null;
            }
        }

        await using (SqliteCommand insertCmd = conn.CreateCommand())
        {
            insertCmd.Transaction = tx;
            insertCmd.CommandText =
                """
                INSERT INTO devices (device_id, tenant_id, ed25519_pub, x25519_pub, created_at, can_invite)
                VALUES ($id, $tid, $ed, $x, $now, $canInvite);
                """;
            insertCmd.Parameters.AddWithValue("$id", deviceId);
            insertCmd.Parameters.AddWithValue("$tid", tenantId);
            insertCmd.Parameters.AddWithValue("$ed", ed25519PublicKey.ToArray());
            insertCmd.Parameters.AddWithValue("$x", x25519PublicKey.ToArray());
            insertCmd.Parameters.AddWithValue("$now", now);
            insertCmd.Parameters.AddWithValue("$canInvite", canInvite ? 1 : 0);
            await insertCmd.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
        }

        await tx.CommitAsync(cancellationToken).ConfigureAwait(false);
        return new RelayDevice(deviceId, tenantId, tenantName, ed25519PublicKey.ToArray(), x25519PublicKey.ToArray(), DateTimeOffset.FromUnixTimeSeconds(now), null, null, canInvite);
    }

    /// <summary>
    /// Checks whether an active (non-revoked) pair grant exists between <paramref name="deviceA"/> and <paramref name="deviceB"/>,
    /// that neither device is revoked, and that both belong to the same tenant unless <paramref name="allowCrossTenant"/> is true.
    /// </summary>
    public async Task<bool> HasActiveGrantAsync(
        string deviceA,
        string deviceB,
        bool allowCrossTenant,
        CancellationToken cancellationToken = default)
    {
        (string a, string b) = CanonicalPair(deviceA, deviceB);
        await using SqliteConnection conn = await OpenAsync(cancellationToken).ConfigureAwait(false);
        await using SqliteCommand cmd = conn.CreateCommand();
        cmd.CommandText =
            """
            SELECT da.tenant_id, db.tenant_id
            FROM pair_grants g
            JOIN devices da ON da.device_id = g.device_a
            JOIN devices db ON db.device_id = g.device_b
            WHERE g.device_a = $a AND g.device_b = $b
              AND g.revoked_at IS NULL
              AND da.revoked_at IS NULL
              AND db.revoked_at IS NULL;
            """;
        cmd.Parameters.AddWithValue("$a", a);
        cmd.Parameters.AddWithValue("$b", b);
        await using SqliteDataReader reader = await cmd.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
        if (!await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
        {
            return false;
        }

        return allowCrossTenant || reader.GetInt64(0) == reader.GetInt64(1);
    }

    /// <summary>Returns all active granted peer device IDs for <paramref name="deviceId"/> (for presence updates).</summary>
    public async Task<IReadOnlyList<string>> ListGrantedPeersAsync(string deviceId, bool allowCrossTenant, CancellationToken cancellationToken = default)
    {
        var peers = new List<string>();
        await using SqliteConnection conn = await OpenAsync(cancellationToken).ConfigureAwait(false);
        await using SqliteCommand cmd = conn.CreateCommand();
        cmd.CommandText =
            """
            SELECT CASE WHEN g.device_a = $id THEN g.device_b ELSE g.device_a END AS peer_id,
                   da.tenant_id, db.tenant_id
            FROM pair_grants g
            JOIN devices da ON da.device_id = g.device_a
            JOIN devices db ON db.device_id = g.device_b
            WHERE (g.device_a = $id OR g.device_b = $id)
              AND g.revoked_at IS NULL
              AND da.revoked_at IS NULL
              AND db.revoked_at IS NULL;
            """;
        cmd.Parameters.AddWithValue("$id", deviceId);
        await using SqliteDataReader reader = await cmd.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
        while (await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
        {
            if (allowCrossTenant || reader.GetInt64(1) == reader.GetInt64(2))
            {
                peers.Add(reader.GetString(0));
            }
        }

        return peers;
    }

    private static (string A, string B) CanonicalPair(string deviceA, string deviceB)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(deviceA);
        ArgumentException.ThrowIfNullOrWhiteSpace(deviceB);
        return string.CompareOrdinal(deviceA, deviceB) <= 0 ? (deviceA, deviceB) : (deviceB, deviceA);
    }

    private static async Task<long?> FindTenantIdAsync(SqliteConnection conn, string name, CancellationToken cancellationToken)
    {
        await using SqliteCommand cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT id FROM tenants WHERE name = $name;";
        cmd.Parameters.AddWithValue("$name", name);
        object? result = await cmd.ExecuteScalarAsync(cancellationToken).ConfigureAwait(false);
        return result is null or DBNull ? null : Convert.ToInt64(result, System.Globalization.CultureInfo.InvariantCulture);
    }

    private async Task<SqliteConnection> OpenAsync(CancellationToken cancellationToken)
    {
        var conn = new SqliteConnection(connectionString);
        await conn.OpenAsync(cancellationToken).ConfigureAwait(false);
        await using SqliteCommand pragma = conn.CreateCommand();
        pragma.CommandText = "PRAGMA busy_timeout = 5000; PRAGMA foreign_keys = ON;";
        await pragma.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
        return conn;
    }
}


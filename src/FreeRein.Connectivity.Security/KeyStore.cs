namespace FreeRein.Connectivity.Security;

/// <summary>
/// Stores this device's identity (its private keys) at rest. Implementations: DPAPI on Windows
/// (<c>FreeRein.Connectivity.Security.Windows</c>), Android Keystore wrapping on the phone (Phase 4), and
/// <see cref="InMemoryKeyStore"/> for tests.
/// </summary>
public interface IKeyStore
{
    /// <summary>Loads the stored identity, or returns <see langword="null"/> when none is stored. Throws when the stored data is corrupt or cannot be unprotected.</summary>
    ValueTask<DeviceIdentity?> LoadAsync(CancellationToken cancellationToken);

    /// <summary>Stores the identity, replacing any previous one.</summary>
    ValueTask SaveAsync(DeviceIdentity identity, CancellationToken cancellationToken);

    /// <summary>Deletes the stored identity (factory reset). Does nothing when none is stored.</summary>
    ValueTask DeleteAsync(CancellationToken cancellationToken);
}

/// <summary>Helpers for <see cref="IKeyStore"/>.</summary>
public static class KeyStoreExtensions
{
    /// <summary>Loads the identity, or creates and stores a new one on first run.</summary>
    public static async ValueTask<DeviceIdentity> LoadOrCreateAsync(this IKeyStore store, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(store);
        DeviceIdentity? existing = await store.LoadAsync(cancellationToken).ConfigureAwait(false);
        if (existing is not null)
        {
            return existing;
        }

        DeviceIdentity created = DeviceIdentity.Generate();
        try
        {
            await store.SaveAsync(created, cancellationToken).ConfigureAwait(false);
            return created;
        }
        catch
        {
            created.Dispose();
            throw;
        }
    }
}

/// <summary>Not persistent. Keeps the secret form in memory, so tests exercise the same export and import as real stores.</summary>
public sealed class InMemoryKeyStore : IKeyStore, IDisposable
{
    private byte[]? blob;

    /// <inheritdoc />
    public ValueTask<DeviceIdentity?> LoadAsync(CancellationToken cancellationToken)
    {
        if (blob is null)
        {
            return ValueTask.FromResult<DeviceIdentity?>(null);
        }

        return ValueTask.FromResult<DeviceIdentity?>(DeviceIdentity.ImportSecret(blob) ?? throw new InvalidDataException("stored identity is corrupt"));
    }

    /// <inheritdoc />
    public ValueTask SaveAsync(DeviceIdentity identity, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(identity);
        byte[] next = GC.AllocateArray<byte>(DeviceIdentity.SecretBlobLength, pinned: true);
        identity.ExportSecret(next);
        Clear();
        blob = next;
        return ValueTask.CompletedTask;
    }

    /// <inheritdoc />
    public ValueTask DeleteAsync(CancellationToken cancellationToken)
    {
        Clear();
        return ValueTask.CompletedTask;
    }

    /// <inheritdoc />
    public void Dispose() => Clear();

    /// <inheritdoc />
    public override string ToString() => $"InMemoryKeyStore ({(blob is null ? "empty" : "identity stored, hidden")})";

    private void Clear()
    {
        if (blob is not null)
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(blob);
            blob = null;
        }
    }
}

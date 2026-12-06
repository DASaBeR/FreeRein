using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;

namespace FreeRein.Connectivity.Security.Windows;

/// <summary>
/// Stores the device identity with DPAPI (<see cref="DataProtectionScope.CurrentUser"/>, with app entropy) in
/// <c>%LOCALAPPDATA%\FreeRein\keys\device.key</c> (pairing doc section 2). The directory and file are restricted to the current
/// user (inheritance removed). This protects against offline theft of the file; it does not protect against malware running
/// as the same user (documented residual risk).
/// <para>
/// The file is written to a temporary name and then moved into place, so a crash never leaves a half-written key. Plaintext
/// key buffers are pinned and zeroed after use.
/// </para>
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class DpapiKeyStore : IKeyStore
{
    private static readonly byte[] Entropy = "FreeRein-KeyStore/1"u8.ToArray();
    private readonly string directory;
    private readonly string path;

    /// <summary>Uses the default location under <c>%LOCALAPPDATA%</c>.</summary>
    public DpapiKeyStore()
        : this(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "FreeRein", "keys"))
    {
    }

    /// <summary>Uses a specific directory (tests).</summary>
    public DpapiKeyStore(string keyDirectory)
    {
        ArgumentException.ThrowIfNullOrEmpty(keyDirectory);
        directory = keyDirectory;
        path = Path.Combine(keyDirectory, "device.key");
    }

    /// <summary>The key file path.</summary>
    public string FilePath => path;

    /// <inheritdoc />
    public async ValueTask<DeviceIdentity?> LoadAsync(CancellationToken cancellationToken)
    {
        if (!File.Exists(path))
        {
            return null;
        }

        byte[] protectedBytes = await File.ReadAllBytesAsync(path, cancellationToken).ConfigureAwait(false);
        byte[] plain;
        try
        {
            plain = ProtectedData.Unprotect(protectedBytes, Entropy, DataProtectionScope.CurrentUser);
        }
        catch (CryptographicException ex)
        {
            // Another user's file, a different machine, or tampering. Never fall back to creating a new identity silently:
            // that would break every pairing. The caller reports it (diagnostic) and offers a reset.
            throw new InvalidDataException("the stored device key cannot be unprotected", ex);
        }

        try
        {
            return DeviceIdentity.ImportSecret(plain) ?? throw new InvalidDataException("the stored device key is corrupt");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plain);
        }
    }

    /// <inheritdoc />
    public async ValueTask SaveAsync(DeviceIdentity identity, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(identity);
        EnsureDirectory();

        byte[] plain = GC.AllocateArray<byte>(DeviceIdentity.SecretBlobLength, pinned: true);
        byte[] protectedBytes;
        try
        {
            identity.ExportSecret(plain);
            protectedBytes = ProtectedData.Protect(plain, Entropy, DataProtectionScope.CurrentUser);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plain);
        }

        string temp = path + ".tmp";
        var options = new FileStreamOptions { Mode = FileMode.Create, Access = FileAccess.Write, Share = FileShare.None };
        await using (var stream = new FileStream(temp, options))
        {
            await stream.WriteAsync(protectedBytes, cancellationToken).ConfigureAwait(false);
            await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
        }

        RestrictToCurrentUser(new FileInfo(temp));
        File.Move(temp, path, overwrite: true);
    }

    /// <inheritdoc />
    public ValueTask DeleteAsync(CancellationToken cancellationToken)
    {
        File.Delete(path);
        return ValueTask.CompletedTask;
    }

    /// <inheritdoc />
    public override string ToString() => $"DpapiKeyStore ({path})";

    /// <summary>The access rules of a file or directory, for tests: (identity, rights) pairs.</summary>
    internal static IReadOnlyList<(SecurityIdentifier Identity, FileSystemRights Rights)> ReadRules(FileSystemSecurity security) =>
        security.GetAccessRules(includeExplicit: true, includeInherited: true, typeof(SecurityIdentifier))
            .Cast<FileSystemAccessRule>()
            .Select(r => ((SecurityIdentifier)r.IdentityReference, r.FileSystemRights))
            .ToList();

    private static SecurityIdentifier CurrentUser()
    {
        using WindowsIdentity identity = WindowsIdentity.GetCurrent();
        return identity.User ?? throw new InvalidOperationException("no current user SID");
    }

    private static void RestrictToCurrentUser(FileInfo file)
    {
        var security = new FileSecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.SetOwner(CurrentUser());
        security.AddAccessRule(new FileSystemAccessRule(CurrentUser(), FileSystemRights.FullControl, AccessControlType.Allow));
        file.SetAccessControl(security);
    }

    private void EnsureDirectory()
    {
        var info = new DirectoryInfo(directory);
        if (!info.Exists)
        {
            info.Create();
        }

        var security = new DirectorySecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.SetOwner(CurrentUser());
        security.AddAccessRule(new FileSystemAccessRule(
            CurrentUser(),
            FileSystemRights.FullControl,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
            PropagationFlags.None,
            AccessControlType.Allow));
        info.SetAccessControl(security);
    }
}

using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using FreeRein.Connectivity.Security.Noise;
using FreeRein.Connectivity.Security.Windows;

namespace FreeRein.Connectivity.Security.Tests;

public class IdentityAndKeyStoreTests
{
    [Theory]
    [InlineData("", "")]
    [InlineData("f", "MY")]
    [InlineData("fo", "MZXQ")]
    [InlineData("foo", "MZXW6")]
    [InlineData("foob", "MZXW6YQ")]
    [InlineData("fooba", "MZXW6YTB")]
    [InlineData("foobar", "MZXW6YTBOI")]
    public void Base32_MatchesRfc4648WithoutPadding(string input, string expected) =>
        Assert.Equal(expected, Base32.Encode(Encoding.ASCII.GetBytes(input)));

    [Fact]
    public void DeviceId_AndFingerprint_FollowTheDocumentedDerivation()
    {
        byte[] x = Enumerable.Range(0, 32).Select(i => (byte)i).ToArray();
        byte[] ed = Enumerable.Range(32, 32).Select(i => (byte)i).ToArray();
        byte[] digest = SHA256.HashData([.. "FreeRein-DeviceId/1"u8, .. x, .. ed]);

        (string id, string fingerprint) = DeviceIdentity.ComputeIds(x, ed);

        Assert.Equal(26, id.Length);
        Assert.Matches("^[A-Z2-7]{26}$", id);
        Assert.Equal(Base32.Encode(digest)[..26], id);
        Assert.Matches("^[0-9A-F]{4}(-[0-9A-F]{4}){4}$", fingerprint);
        Assert.Equal(Convert.ToHexString(digest)[..20], fingerprint.Replace("-", "", StringComparison.Ordinal));
        Assert.True(HeaderRulesAccept(id)); // usable as dst/src in the outer header
    }

    [Fact]
    public void Identity_SignsAndVerifies_AndRejectsOtherDataOrKeys()
    {
        using DeviceIdentity a = DeviceIdentity.Generate();
        using DeviceIdentity b = DeviceIdentity.Generate();
        byte[] sig = a.Sign("pair statement"u8);
        Assert.True(DeviceIdentity.Verify(a.SigningPublicKey.Span, "pair statement"u8, sig));
        Assert.False(DeviceIdentity.Verify(a.SigningPublicKey.Span, "pair statemenT"u8, sig));
        Assert.False(DeviceIdentity.Verify(b.SigningPublicKey.Span, "pair statement"u8, sig));
        Assert.NotEqual(a.DeviceId, b.DeviceId);
    }

    [Fact]
    public async Task InMemoryKeyStore_RoundTripsTheIdentity()
    {
        using var store = new InMemoryKeyStore();
        Assert.Null(await store.LoadAsync(default));
        using DeviceIdentity created = await store.LoadOrCreateAsync(default);
        using DeviceIdentity? loaded = await store.LoadAsync(default);
        AssertSameIdentity(created, loaded);
        await store.DeleteAsync(default);
        Assert.Null(await store.LoadAsync(default));
    }

    [Fact]
    public void SecretBlob_RejectsAWrongMagicOrLength()
    {
        Assert.Null(DeviceIdentity.ImportSecret(new byte[68]));
        Assert.Null(DeviceIdentity.ImportSecret(new byte[67]));
        using DeviceIdentity id = DeviceIdentity.Generate();
        byte[] blob = new byte[DeviceIdentity.SecretBlobLength];
        id.ExportSecret(blob);
        using DeviceIdentity? back = DeviceIdentity.ImportSecret(blob);
        AssertSameIdentity(id, back);
    }

    [SkippableWindowsFact]
    [SupportedOSPlatform("windows")]
    public async Task DpapiKeyStore_RoundTrips_AndRestrictsTheFileToTheCurrentUser()
    {
        string dir = Path.Combine(Path.GetTempPath(), "freerein-keystore-test-" + Guid.NewGuid().ToString("N"));
        try
        {
            var store = new DpapiKeyStore(dir);
            Assert.Null(await store.LoadAsync(default));
            using DeviceIdentity created = await store.LoadOrCreateAsync(default);
            using DeviceIdentity? loaded = await store.LoadAsync(default);
            AssertSameIdentity(created, loaded);

            // The file is DPAPI-protected: neither private key appears in it.
            byte[] fileBytes = await File.ReadAllBytesAsync(store.FilePath);
            byte[] secret = new byte[DeviceIdentity.SecretBlobLength];
            created.ExportSecret(secret);
            Assert.False(Contains(fileBytes, secret.AsSpan(4, 32)));
            Assert.False(Contains(fileBytes, secret.AsSpan(36, 32)));
            Assert.False(File.Exists(store.FilePath + ".tmp"));

            // Only the current user has access, with inheritance removed.
            SecurityIdentifier me = WindowsIdentity.GetCurrent().User!;
            FileSecurity security = new FileInfo(store.FilePath).GetAccessControl();
            Assert.True(security.AreAccessRulesProtected);
            IReadOnlyList<(SecurityIdentifier Identity, FileSystemRights Rights)> rules = DpapiKeyStore.ReadRules(security);
            Assert.NotEmpty(rules);
            Assert.All(rules, r => Assert.Equal(me, r.Identity));

            // A changed file is detected, never silently replaced by a new identity.
            fileBytes[^1] ^= 0x01;
            await File.WriteAllBytesAsync(store.FilePath, fileBytes);
            await Assert.ThrowsAsync<InvalidDataException>(async () => await store.LoadAsync(default));
            await Assert.ThrowsAsync<InvalidDataException>(async () => await store.LoadOrCreateAsync(default));

            await store.DeleteAsync(default);
            Assert.Null(await store.LoadAsync(default));
        }
        finally
        {
            if (Directory.Exists(dir))
            {
                Directory.Delete(dir, recursive: true);
            }
        }
    }

    private static bool HeaderRulesAccept(string id) => FreeRein.Connectivity.Protocol.HeaderRules.IsValidIdentifier(id);

    private static void AssertSameIdentity(DeviceIdentity expected, DeviceIdentity? actual)
    {
        Assert.NotNull(actual);
        Assert.Equal(expected.DeviceId, actual.DeviceId);
        Assert.Equal(expected.StaticPublicKey.ToArray(), actual.StaticPublicKey.ToArray());
        Assert.Equal(expected.SigningPublicKey.ToArray(), actual.SigningPublicKey.ToArray());

        // The private keys work: a handshake between the two copies' keys and a signature check.
        Assert.True(DeviceIdentity.Verify(expected.SigningPublicKey.Span, "x"u8, actual.Sign("x"u8)));
        using NoiseKeyPair peer = NoiseKeyPair.Generate();
        Span<byte> s1 = stackalloc byte[32];
        Span<byte> s2 = stackalloc byte[32];
        expected.StaticKeyPair.Agree(peer.PublicKey.Span, s1);
        actual.StaticKeyPair.Agree(peer.PublicKey.Span, s2);
        Assert.True(s1.SequenceEqual(s2));
    }

    private static bool Contains(byte[] haystack, ReadOnlySpan<byte> needle) => haystack.AsSpan().IndexOf(needle) >= 0;
}

/// <summary>A fact that runs only on Windows (DPAPI and NTFS ACLs).</summary>
public sealed class SkippableWindowsFactAttribute : FactAttribute
{
    public SkippableWindowsFactAttribute()
    {
        if (!OperatingSystem.IsWindows())
        {
            Skip = "Windows only (DPAPI)";
        }
    }
}

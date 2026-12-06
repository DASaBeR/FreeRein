using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using FreeRein.Connectivity.Protocol;
using FreeRein.Connectivity.Security.Windows;
using Xunit;

namespace FreeRein.Connectivity.Security.Tests;

public sealed class PairingAndPairStoreTests
{
    [Fact]
    public void PairingUri_RoundTrip_ValidatesKeysEndpointsAndRedactsToString()
    {
        using var pc = DeviceIdentity.Generate();
        byte[] psk = RandomNumberGenerator.GetBytes(32);
        var now = new DateTimeOffset(2026, 12, 6, 12, 0, 0, TimeSpan.Zero);
        var clock = new FakeTimeProvider(now);
        long exp = now.AddSeconds(120).ToUnixTimeSeconds();

        using var payload = new PairingQrPayload(
            1,
            pc.DeviceId,
            pc.StaticPublicKey.Span,
            pc.SigningPublicKey.Span,
            psk,
            exp,
            ["192.168.1.10:47321", "[fe80::1]:47321"],
            "wss://relay.example.test/ws",
            "rv-abc_123");

        string uri = PairingUri.Encode(payload);
        Assert.StartsWith("freerein://pair?v=1&", uri, StringComparison.Ordinal);

        Assert.True(PairingUri.TryParse(uri, clock, out PairingQrPayload? parsed, out ProtocolError err));
        Assert.NotNull(parsed);
        using (parsed!)
        {
            Assert.Equal(pc.DeviceId, parsed.PcDeviceId);
            Assert.True(pc.StaticPublicKey.Span.SequenceEqual(parsed.PcStaticPublicKey.Span));
            Assert.True(pc.SigningPublicKey.Span.SequenceEqual(parsed.PcSigningPublicKey.Span));
            Assert.Equal(exp, parsed.ExpiresAtUnixSeconds);
            Assert.Equal(["192.168.1.10:47321", "[fe80::1]:47321"], parsed.LanEndpoints);
            Assert.Equal("wss://relay.example.test/ws", parsed.RelayUrl);
            Assert.Equal("rv-abc_123", parsed.RendezvousId);

            byte[] parsedPsk = parsed.CopyPsk();
            try
            {
                Assert.Equal(psk, parsedPsk);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(parsedPsk);
            }

            string text = parsed.ToString();
            Assert.DoesNotContain(Base64Url.Encode(psk), text, StringComparison.Ordinal);
            Assert.Contains("psk=[redacted]", text, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void PairingUri_RejectsExpiredWrongVersionMismatchedIdAndMalformed()
    {
        using var pc = DeviceIdentity.Generate();
        using var other = DeviceIdentity.Generate();
        byte[] psk = RandomNumberGenerator.GetBytes(32);
        var now = new DateTimeOffset(2026, 12, 6, 12, 0, 0, TimeSpan.Zero);
        var clock = new FakeTimeProvider(now);
        long exp = now.AddSeconds(60).ToUnixTimeSeconds();

        using var payload = new PairingQrPayload(1, pc.DeviceId, pc.StaticPublicKey.Span, pc.SigningPublicKey.Span, psk, exp);
        string uri = PairingUri.Encode(payload);

        // Expired
        clock.Advance(TimeSpan.FromSeconds(61));
        Assert.False(PairingUri.TryParse(uri, clock, out _, out ProtocolError expiredErr));
        Assert.Equal(ProtocolErrorCode.PairingExpired, expiredErr.Code);

        // Wrong version
        var freshClock = new FakeTimeProvider(now);
        string v2 = uri.Replace("?v=1&", "?v=2&", StringComparison.Ordinal);
        Assert.False(PairingUri.TryParse(v2, freshClock, out _, out ProtocolError verErr));
        Assert.Equal(ProtocolErrorCode.ProtocolVersion, verErr.Code);

        // Mismatched pc deviceId vs public keys
        string wrongId = uri.Replace($"&pc={pc.DeviceId}&", $"&pc={other.DeviceId}&", StringComparison.Ordinal);
        Assert.False(PairingUri.TryParse(wrongId, freshClock, out _, out ProtocolError idErr));
        Assert.Equal(ProtocolErrorCode.AuthFailed, idErr.Code);

        // Duplicate parameter
        Assert.False(PairingUri.TryParse(uri + "&v=1", freshClock, out _, out ProtocolError dupErr));
        Assert.Equal(ProtocolErrorCode.MalformedFrame, dupErr.Code);

        // relay without rv
        Assert.False(PairingUri.TryParse(uri + "&relay=wss%3A%2F%2Fr.test", freshClock, out _, out ProtocolError relayErr));
        Assert.Equal(ProtocolErrorCode.MalformedFrame, relayErr.Code);
    }

    [Fact]
    public void PairStatement_CanonicalSignVerifyAndConfirmBodyRoundTrip()
    {
        using var pc = DeviceIdentity.Generate();
        using var mobile = DeviceIdentity.Generate();
        byte[] hh = RandomNumberGenerator.GetBytes(32);
        var stmt = new PairStatement(1, pc.DeviceId, mobile.DeviceId, hh, 1765000000);

        byte[] canonical = PairStatementCodec.EncodeCanonical(stmt);
        string text = Encoding.ASCII.GetString(canonical);
        Assert.Equal(
            $"{{\"v\":1,\"a\":\"{pc.DeviceId}\",\"b\":\"{mobile.DeviceId}\",\"hh\":\"{Base64Url.Encode(hh)}\",\"iat\":1765000000}}",
            text);

        SignedPairStatement signedByPc = PairStatementCodec.Sign(pc, stmt);
        Assert.True(PairStatementCodec.Verify(pc.SigningPublicKey.Span, signedByPc));
        Assert.False(PairStatementCodec.Verify(mobile.SigningPublicKey.Span, signedByPc));

        // Tampered iat fails verification
        var tampered = new PairStatement(1, pc.DeviceId, mobile.DeviceId, hh, 1765000001);
        Assert.False(PairStatementCodec.Verify(pc.SigningPublicKey.Span, new SignedPairStatement(tampered, signedByPc.Signature)));

        // pair.confirm JSON round-trip
        var body = PairStatementCodec.ToConfirmBody(signedByPc);
        Assert.True(PairStatementCodec.TryParseConfirmBody(body, out SignedPairStatement? parsed, out _));
        Assert.NotNull(parsed);
        Assert.True(PairStatementCodec.Verify(pc.SigningPublicKey.Span, parsed!));
    }

    [Fact]
    public void PairingMessage3Payload_RoundTripAndValidation()
    {
        using var mobile = DeviceIdentity.Generate();
        var msg3 = new PairingMessage3Payload("Redmi 9T", mobile.SigningPublicKey, "android");
        byte[] encoded = msg3.Encode();

        Assert.True(PairingMessage3Payload.TryDecode(encoded, out PairingMessage3Payload? decoded, out _));
        Assert.NotNull(decoded);
        Assert.Equal("Redmi 9T", decoded!.DeviceName);
        Assert.Equal("android", decoded.Platform);
        Assert.True(mobile.SigningPublicKey.Span.SequenceEqual(decoded.SigningPublicKey.Span));

        // Oversized rejected
        Assert.False(PairingMessage3Payload.TryDecode(new byte[PairingMessage3Payload.MaxEncodedBytes + 1], out _, out _));

        // Duplicate key rejected
        byte[] dup = Encoding.UTF8.GetBytes($"{{\"deviceName\":\"A\",\"deviceName\":\"B\",\"ed25519Pub\":\"{Base64Url.Encode(mobile.SigningPublicKey.Span)}\",\"platform\":\"android\"}}");
        Assert.False(PairingMessage3Payload.TryDecode(dup, out _, out _));

        // Control char in name rejected
        Assert.Throws<ArgumentException>(() => new PairingMessage3Payload("Phone\nEvil", mobile.SigningPublicKey, "android"));
    }

    [Fact]
    public async Task DpapiPairStore_RoundTripAclRevocationAndTamperDetection()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        string dir = Path.Combine(Path.GetTempPath(), "freerein-pairstore-" + Guid.NewGuid().ToString("N"));
        try
        {
            using var mobile = DeviceIdentity.Generate();
            var pairedAt = new DateTimeOffset(2026, 12, 6, 10, 0, 0, TimeSpan.Zero);
            var record = new PairedDeviceRecord(
                mobile.DeviceId,
                mobile.StaticPublicKey,
                mobile.SigningPublicKey,
                "Redmi 9T",
                "android",
                pairedAt);

            using (var store = new DpapiPairStore(dir))
            {
                await store.UpsertAsync(record, CancellationToken.None);
            }

            // Verify user-only ACL with inheritance removed
            using WindowsIdentity currentUser = WindowsIdentity.GetCurrent();
            var fileSecurity = new FileInfo(Path.Combine(dir, "pairs.dat")).GetAccessControl();
            Assert.True(fileSecurity.AreAccessRulesProtected);
            var rules = fileSecurity.GetAccessRules(true, true, typeof(SecurityIdentifier))
                .Cast<FileSystemAccessRule>()
                .ToList();
            Assert.Single(rules);
            Assert.Equal(currentUser.User, rules[0].IdentityReference);

            // Reload from a fresh instance and revoke
            using (var store2 = new DpapiPairStore(dir))
            {
                PairedDeviceRecord? loaded = await store2.GetAsync(mobile.DeviceId, CancellationToken.None);
                Assert.NotNull(loaded);
                Assert.Equal("Redmi 9T", loaded!.DisplayName);
                Assert.False(loaded.IsRevoked);

                PairedDeviceRecord? byKey = await store2.FindByStaticKeyAsync(mobile.StaticPublicKey, CancellationToken.None);
                Assert.NotNull(byKey);
                Assert.Equal(mobile.DeviceId, byKey!.DeviceId);

                Assert.True(await store2.RevokeAsync(mobile.DeviceId, pairedAt.AddMinutes(5), CancellationToken.None));
            }

            using (var store3 = new DpapiPairStore(dir))
            {
                PairedDeviceRecord? revoked = await store3.GetAsync(mobile.DeviceId, CancellationToken.None);
                Assert.NotNull(revoked);
                Assert.True(revoked!.IsRevoked);
            }

            // Tampering with the file must throw InvalidDataException, never silently reset
            string filePath = Path.Combine(dir, "pairs.dat");
            byte[] raw = await File.ReadAllBytesAsync(filePath);
            raw[^1] ^= 0xFF;
            await File.WriteAllBytesAsync(filePath, raw);

            using var store4 = new DpapiPairStore(dir);
            await Assert.ThrowsAsync<InvalidDataException>(async () =>
            {
                if (OperatingSystem.IsWindows())
                {
                    await store4.ListAsync(CancellationToken.None);
                }
            });
        }
        finally
        {
            if (Directory.Exists(dir))
            {
                Directory.Delete(dir, recursive: true);
            }
        }
    }

    private sealed class FakeTimeProvider : TimeProvider
    {
        private DateTimeOffset now;
        public FakeTimeProvider(DateTimeOffset start) => now = start;
        public override DateTimeOffset GetUtcNow() => now;
        public void Advance(TimeSpan delta) => now += delta;
    }
}

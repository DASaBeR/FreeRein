// Verifies vectors.json (produced from the phone's JS library) with .NET: NSec (libsodium) for X25519,
// System.Security.Cryptography.ChaCha20Poly1305 for the AEAD. Also checks the same RFC vectors the phone checks.
using System.Security.Cryptography;
using System.Text.Json;
using NSec.Cryptography;

static byte[] H(string s) => Convert.FromHexString(s);
static string X(byte[] b) => Convert.ToHexString(b).ToLowerInvariant();
int fail = 0, pass = 0;
void Check(string name, bool ok, string detail = "") { if (ok) pass++; else { fail++; Console.WriteLine($"FAIL {name} {detail}"); } }

var x25519 = KeyAgreementAlgorithm.X25519;
byte[] Shared(byte[] priv, byte[] peerPub)
{
    using var k = Key.Import(x25519, priv, KeyBlobFormat.RawPrivateKey, new KeyCreationParameters { ExportPolicy = KeyExportPolicies.AllowPlaintextExport });
    var pub = PublicKey.Import(x25519, peerPub, KeyBlobFormat.RawPublicKey);
    using var s = x25519.Agree(k, pub, new SharedSecretCreationParameters { ExportPolicy = KeyExportPolicies.AllowPlaintextExport })!;
    return s.Export(SharedSecretBlobFormat.RawSharedSecret);
}

// RFC 7748 section 5.2 first vector and 6.1 (same as the on-device check)
Check("RFC7748 5.2", X(Shared(H("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4"), H("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c")))
      == "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552");
Check("RFC7748 6.1", X(Shared(H("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"), H("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")))
      == "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");

// RFC 8439 section 2.8.2 (same as the on-device check)
{
    var key = H("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
    var nonce = H("070000004041424344454647");
    var aad = H("50515253c0c1c2c3c4c5c6c7");
    var pt = System.Text.Encoding.ASCII.GetBytes("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.");
    var ct = new byte[pt.Length]; var tag = new byte[16];
    new System.Security.Cryptography.ChaCha20Poly1305(key).Encrypt(nonce, pt, ct, tag, aad);
    Check("RFC8439 2.8.2 head", X(ct)[..32] == "d31a8d34648e60db7b86afbc53ef7ec2");
    Check("RFC8439 2.8.2 tag", X(tag) == "1ae10b594f09e26a7e902ecbd0600691");
}

// Cross-library vectors generated from the phone's JS library
var path = args.Length > 0 ? args[0] : "vectors.json";
using var doc = JsonDocument.Parse(File.ReadAllText(path));
int nx = 0, na = 0, ntamper = 0;
foreach (var c in doc.RootElement.GetProperty("x25519").EnumerateArray())
{
    Check("x25519 case " + nx, X(Shared(H(c.GetProperty("priv").GetString()!), H(c.GetProperty("peerPub").GetString()!))) == c.GetProperty("shared").GetString());
    nx++;
}
foreach (var c in doc.RootElement.GetProperty("aead").EnumerateArray())
{
    var key = H(c.GetProperty("key").GetString()!); var nonce = H(c.GetProperty("nonce").GetString()!);
    var aad = H(c.GetProperty("aad").GetString()!); var pt = H(c.GetProperty("pt").GetString()!);
    var wire = H(c.GetProperty("ct").GetString()!); // ciphertext || tag (noble layout)
    using var aead = new System.Security.Cryptography.ChaCha20Poly1305(key);
    var ct = new byte[pt.Length]; var tag = new byte[16];
    aead.Encrypt(nonce, pt, ct, tag, aad);
    Check("aead encrypt " + na, X(ct) + X(tag) == X(wire));
    var back = new byte[pt.Length];
    try { aead.Decrypt(nonce, wire.AsSpan(0, pt.Length), wire.AsSpan(pt.Length, 16), back, aad); // .NET decrypts what noble produced
          Check("aead decrypt " + na, back.SequenceEqual(pt)); }
    catch (CryptographicException) { Check("aead decrypt " + na, false, "tag mismatch"); continue; }
    wire[^1] ^= 1; // tamper: .NET must reject
    try { aead.Decrypt(nonce, wire.AsSpan(0, pt.Length), wire.AsSpan(pt.Length, 16), back, aad); Check("tamper " + na, false, "accepted"); }
    catch (CryptographicException) { ntamper++; }
    na++;
}
Console.WriteLine($"X25519 cases: {nx}, AEAD cases: {na} (tamper rejected: {ntamper}), checks passed: {pass}, failed: {fail}");
return fail == 0 && ntamper == na ? 0 : 1;

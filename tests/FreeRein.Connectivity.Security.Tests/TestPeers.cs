using FreeRein.Connectivity.Security.Noise;

namespace FreeRein.Connectivity.Security.Tests;

/// <summary>Builds handshakes between a Mobile (initiator) and a PC (responder) the way the product does.</summary>
internal static class TestPeers
{
    public static readonly byte[] Psk = Enumerable.Range(1, 32).Select(i => (byte)i).ToArray();

    public static NoiseHandshake PairingMobile(NoiseKeyPair mobile, ReadOnlyMemory<byte> pinnedPc, byte[]? psk = null, NoiseMode mode = NoiseMode.Direct) => new(new NoiseHandshakeOptions
    {
        Pattern = NoisePattern.XXpsk3,
        Initiator = true,
        Prologue = FreeReinNoise.Prologue(mode),
        LocalStatic = mobile,
        RemoteStatic = pinnedPc.ToArray(),
        Psk = psk ?? Psk,
    });

    public static NoiseHandshake PairingPc(NoiseKeyPair pc, byte[]? psk = null, NoiseMode mode = NoiseMode.Direct) => new(new NoiseHandshakeOptions
    {
        Pattern = NoisePattern.XXpsk3,
        Initiator = false,
        Prologue = FreeReinNoise.Prologue(mode),
        LocalStatic = pc,
        Psk = psk ?? Psk,
    });

    public static NoiseHandshake Reconnect(NoiseKeyPair local, ReadOnlyMemory<byte> remote, bool initiator, NoiseMode mode = NoiseMode.Relay) => new(new NoiseHandshakeOptions
    {
        Pattern = NoisePattern.KK,
        Initiator = initiator,
        Prologue = FreeReinNoise.Prologue(mode),
        LocalStatic = local,
        RemoteStatic = remote.ToArray(),
    });

    /// <summary>Runs the handshake to the end, with empty payloads except the pairing message 3 payload.</summary>
    public static (NoiseHandshakeResult Initiator, NoiseHandshakeResult Responder) Run(NoiseHandshake initiator, NoiseHandshake responder, byte[]? lastPayload = null)
    {
        bool initiatorTurn = true;
        while (!initiator.IsFinished)
        {
            (NoiseHandshake w, NoiseHandshake r) = initiatorTurn ? (initiator, responder) : (responder, initiator);
            byte[] payload = lastPayload is not null && IsLast(w) ? lastPayload : [];
            byte[] got = r.ReadMessage(w.WriteMessage(payload));
            Assert.Equal(payload, got);
            initiatorTurn = !initiatorTurn;
        }

        Assert.True(responder.IsFinished);
        return (initiator.Complete(), responder.Complete());
    }

    public static (NoiseTransportSession Mobile, NoiseTransportSession Pc) Sessions((NoiseHandshakeResult I, NoiseHandshakeResult R) results, RekeyPolicy? policy = null, TimeProvider? time = null) =>
        (new NoiseTransportSession(results.I, policy, time), new NoiseTransportSession(results.R, policy, time));

    private static bool IsLast(NoiseHandshake writer) => writer.ToString().Contains("message 2", StringComparison.Ordinal);
}

/// <summary>A clock the test moves by hand.</summary>
internal sealed class ManualTimeProvider : TimeProvider
{
    private long ticks;

    public override long TimestampFrequency => TimeSpan.TicksPerSecond;

    public override long GetTimestamp() => ticks;

    public void Advance(TimeSpan by) => ticks += by.Ticks;
}

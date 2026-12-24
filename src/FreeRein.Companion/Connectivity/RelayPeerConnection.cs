using System.Threading.Channels;
using FreeRein.Connectivity;
using FreeRein.Connectivity.Protocol;
using FreeRein.Connectivity.Transport;

namespace FreeRein.Companion.Connectivity;

/// <summary>
/// One phone's share of the PC's single Relay connection (remote access plan 10B). The hub writes the frames the Relay
/// delivered from that phone (<c>src</c>) into it; outbound frames already carry <c>dst</c>, because the Noise channel runs
/// in Relay mode, so they go straight to the shared <see cref="RelayClient"/>. Closing it never closes the Relay connection.
/// </summary>
internal sealed class RelayPeerConnection : ITransportConnection
{
    /// <summary>Frames buffered per phone before the phone is cut off for flooding.</summary>
    internal const int InboundCapacity = 256;

    private readonly RelayClient client;
    private readonly Channel<byte[]> inbound = Channel.CreateBounded<byte[]>(
        new BoundedChannelOptions(InboundCapacity) { SingleReader = true, SingleWriter = true, FullMode = BoundedChannelFullMode.Wait });

    private int closed;

    public RelayPeerConnection(RelayClient client, string peerDeviceId, string? channelId, int maxFrameBytes)
    {
        this.client = client;
        PeerDeviceId = peerDeviceId;
        ChannelId = channelId;
        MaxFrameBytes = maxFrameBytes;
    }

    public string PeerDeviceId { get; }

    /// <summary>Noise channel id of the handshake that opened this connection (a new id means the phone started over).</summary>
    public string? ChannelId { get; }

    public EndpointKind Kind => EndpointKind.Relay;

    public int MaxFrameBytes { get; }

    public ProtocolErrorCode? CloseReason { get; private set; }

    public bool IsClosed => Volatile.Read(ref closed) != 0;

    /// <summary>Hands a frame from the Relay to the session. Returns <see langword="false"/> when closed or flooded.</summary>
    public bool TryDeliver(byte[] frame) => !IsClosed && inbound.Writer.TryWrite(frame);

    public ValueTask SendAsync(ReadOnlyMemory<byte> frame, CancellationToken cancellationToken)
    {
        if (IsClosed)
        {
            throw new ProtocolException(new ProtocolError(CloseReason ?? ProtocolErrorCode.AuthFailed, "relay peer connection closed"));
        }

        return client.SendFrameAsync(frame, cancellationToken);
    }

    public async ValueTask<byte[]?> ReceiveAsync(CancellationToken cancellationToken)
    {
        try
        {
            return await inbound.Reader.ReadAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (ChannelClosedException)
        {
            return null;
        }
    }

    public ValueTask CloseAsync(ProtocolErrorCode? reason, CancellationToken cancellationToken)
    {
        if (Interlocked.Exchange(ref closed, 1) == 0)
        {
            CloseReason = reason;
            inbound.Writer.TryComplete();
        }

        return ValueTask.CompletedTask;
    }

    public ValueTask DisposeAsync() => CloseAsync(CloseReason, CancellationToken.None);
}

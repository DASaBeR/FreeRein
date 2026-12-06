namespace FreeRein.Spike.Common;

public static class RelayUri
{
    /// <summary>Builds ws(s)://host[:port]/ws?room=..&amp;role=.. from a base relay URL.</summary>
    public static Uri Build(Uri relay, string room, string role)
    {
        var b = new UriBuilder(relay);
        if (!b.Path.EndsWith("/ws", StringComparison.Ordinal)) b.Path = b.Path.TrimEnd('/') + "/ws";
        b.Query = $"room={Uri.EscapeDataString(room)}&role={role}";
        return b.Uri;
    }
}

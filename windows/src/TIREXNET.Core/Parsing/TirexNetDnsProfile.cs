using TIREXNET.Core.Models;

namespace TIREXNET.Core.Parsing;

/// <summary>
/// TIREXNET DNS profiles: <c>tirexnet://&lt;base64url(JSON)&gt;#tirexnet</c> configs for the built-in
/// <see cref="global::TirexNet.Dns.TirexNetDnsEngine"/>. This is a different link type from the
/// <c>tirexnet://share/v1/…</c> share links (<see cref="TirexShare"/>): a share link wraps another
/// profile, a TIREXNET DNS link <em>is</em> the profile. The two are told apart by the
/// <c>share/</c> path segment, exactly like the Android app.
/// </summary>
public static class TirexNetDnsProfile
{
    public const string Scheme = "tirexnet://";
    public const string ProtocolName = "tirexnetdns";

    /// <summary>True for a TIREXNET DNS config link (never for a tirexnet://share/… share link).</summary>
    public static bool IsScheme(string? raw) =>
        raw != null
        && raw.TrimStart().StartsWith(Scheme, StringComparison.OrdinalIgnoreCase)
        && !TirexShare.IsShare(raw);

    /// <summary>
    /// The engine's URI parser requires the lower-case scheme; chat apps and browsers may
    /// upper-case it. Only the scheme is normalised, the payload is case-sensitive.
    /// </summary>
    public static string Normalize(string raw)
    {
        var trimmed = raw.Trim();
        return trimmed.StartsWith(Scheme, StringComparison.OrdinalIgnoreCase)
            ? Scheme + trimmed[Scheme.Length..]
            : trimmed;
    }

    public static bool TryDecode(string raw, out global::TirexNet.Dns.TirexNetDnsConfig? config, out string error)
    {
        config = null;
        if (!IsScheme(raw))
        {
            error = "Not a TIREXNET DNS profile.";
            return false;
        }
        try
        {
            config = global::TirexNet.Dns.TirexNetDnsEngine.ParseUri(Normalize(raw));
            error = "";
            return true;
        }
        catch (Exception ex) when (ex is ArgumentException or FormatException or System.Text.Json.JsonException)
        {
            error = "TIREXNET DNS config is invalid. Check the tirexnet:// link.";
            return false;
        }
    }

    public static bool TryCreate(string raw, out Profile? profile, out string error)
    {
        profile = null;
        if (!TryDecode(raw, out var config, out error) || config == null) return false;

        var name = config.Name.Trim();
        if (name.Length == 0) name = "TIREXNET DNS";
        if (name.Length > 80) name = name[..80];

        profile = new Profile
        {
            Name = name,
            Engine = EngineKind.TirexNetDns,
            Protocol = ProtocolName,
            // The tunnel domain identifies the profile in lists; there is no single
            // TCP endpoint to ping (queries go to the configured resolvers), so Port
            // stays 0 like the other DNS tunnel profiles.
            Server = config.Domain,
            Raw = Normalize(raw),
        };
        error = "";
        return true;
    }
}

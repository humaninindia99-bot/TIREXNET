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
        && raw.Contains(Scheme, StringComparison.OrdinalIgnoreCase)
        && !raw.Contains("tirexnet://share/", StringComparison.OrdinalIgnoreCase)
        && !raw.Contains("tirexnet://feed/", StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// The engine's URI parser requires the lower-case scheme; chat apps and browsers may
    /// upper-case it. Only the scheme is normalised, the payload is case-sensitive.
    /// </summary>
    public static string Normalize(string raw)
    {
        // Configs copied from Telegram/browsers arrive mangled: line wraps,
        // spaces, RTL/zero-width marks, backticks, quotes, angle brackets and
        // percent-encoding. Clean all of that so the same config that works
        // on Android also imports on Windows.
        var cleaned = new string((raw ?? "").Where(c =>
            !char.IsWhiteSpace(c) && c is not ('\u200b' or '\u200c' or '\u200d' or '\ufeff'
                or '\u200e' or '\u200f' or '\u202a' or '\u202b' or '\u202c' or '\u2066' or '\u2067' or '\u2069'
                or '`' or '"' or '\'' or '<' or '>' or '(' or ')' or '[' or ']')).ToArray());
        var at = cleaned.IndexOf(Scheme, StringComparison.OrdinalIgnoreCase);
        if (at < 0) return cleaned;
        var body = cleaned[(at + Scheme.Length)..];
        var hash = body.IndexOf('#');
        if (hash >= 0) body = body[..hash];
        try { body = Uri.UnescapeDataString(body); } catch (UriFormatException) { }
        body = body.Replace('+', '-').Replace('/', '_').TrimEnd('=');
        // Keep only base64url payload characters (drops trailing punctuation).
        var end = 0;
        while (end < body.Length && (char.IsAsciiLetterOrDigit(body[end]) || body[end] is '-' or '_')) end++;
        body = body[..end];
        return Scheme + body + "#tirexnet";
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

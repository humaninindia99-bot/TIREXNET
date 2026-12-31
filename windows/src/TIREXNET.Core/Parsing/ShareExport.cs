using TIREXNET.Core.Models;

namespace TIREXNET.Core.Parsing;

/// <summary>Creates tirexnet://share/v1/ links (the Android format) from a stored profile: "Normal share" or "Protected share" (app-level lock).</summary>
public static class ShareExport
{
    /// <summary>Largest link that still makes a reliably scannable QR code (same limit as the Android app).</summary>
    public const int QrMaxChars = 2000;

    /// <summary>Null when the profile may be shared; otherwise the reason it may not.</summary>
    public static string? WhyNotShareable(Profile p)
    {
        if (p.Protected) return "This is a protected profile. It cannot be edited, copied or shared.";
        if (p.ReadOnly || !string.Equals(p.Source, "local", StringComparison.OrdinalIgnoreCase))
            return "Profiles synced from your account cannot be shared directly.";
        if (string.IsNullOrWhiteSpace(p.Raw)) return "This profile has no configuration to share.";
        // A TIREXNET DNS config (tirexnet://…#tirexnet) may be shared; a share link may not wrap another share link.
        if (p.Raw.Contains("tirexnet://share/", StringComparison.OrdinalIgnoreCase)) return "A share link cannot contain another share link.";
        return null;
    }

    /// <summary>The Android <c>ConfigEngine</c> name for this profile.</summary>
    public static string AndroidEngineName(Profile p)
    {
        if (!string.IsNullOrWhiteSpace(p.AndroidEngine)) return p.AndroidEngine;
        return p.Engine switch
        {
            EngineKind.WireGuard => "WIREGUARD",
            EngineKind.AmneziaWG => "AMNEZIAWG",
            EngineKind.OpenVpn => "OPENVPN",
            EngineKind.SlipNet => "SLIPNET",
            EngineKind.MasterDns => "MASTERDNS",
            EngineKind.CottenDns => "COTTENDNS",
            EngineKind.StormDns => "STORMDNS",
            EngineKind.Mhrv => "MHRV",
            EngineKind.TirexNetDns => "TIREXNET_DNS",
            EngineKind.DnsChanger => "DNS_CHANGER",
            EngineKind.TheFeed => "THEFEED",
            _ => p.Protocol == SniSpoofProfile.ProtocolName ? "SNI_SPOOF" : "XRAY",
        };
    }

    /// <exception cref="ShareException">The link would be too large.</exception>
    /// <exception cref="InvalidOperationException">The profile may not be shared.</exception>
    public static string CreateLink(Profile p, bool protectedShare)
    {
        var why = WhyNotShareable(p);
        if (why != null) throw new InvalidOperationException(why);
        var payload = new TirexShare.Payload
        {
            Name = string.IsNullOrWhiteSpace(p.Name) ? "Profile" : p.Name,
            Engine = AndroidEngineName(p),
            Raw = p.Raw,
            Origin = string.IsNullOrWhiteSpace(p.Origin) || p.Origin == "PROTECTED_IMPORT" ? "MANUAL" : p.Origin,
            DnsResolvers = p.DnsResolvers.ToList(),
            SelectedResolver = p.SelectedResolver,
            CustomSettings = new Dictionary<string, string>(p.CustomSettings),
            Country = p.Country,
            Protected = protectedShare,
        };
        return TirexShare.Encode(payload);
    }
}

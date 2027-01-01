using TIREXNET.Core.Models;
using TIREXNET.Core.Parsing;

namespace TIREXNET.Core.Engines;

/// <summary>What one engine is, what it needs and which modes it supports.</summary>
public sealed record EngineInfo(EngineKind Kind, string Name, string Protocols, bool SupportsProxy, bool SupportsVpn, string Runtime, string Driver);

/// <summary>Single place that answers "which engine, which mode, is it installed, does it need administrator rights".</summary>
public static class EngineCatalog
{
    public static readonly IReadOnlyList<EngineInfo> All = new[]
    {
        new EngineInfo(EngineKind.Xray, "Xray", "VLESS, VMess, Trojan, Shadowsocks, SOCKS5, HTTP/HTTPS proxy, Xray JSON (TCP, WebSocket, gRPC, HTTP/2, xhttp, TLS, Reality)", true, true,
            "Xray-core (XTLS)", "Wintun via tun2socks (VPN mode)"),
        new EngineInfo(EngineKind.WireGuard, "WireGuard", "WireGuard", false, true, "wireguard-windows tunnel service", "Wintun (inside wireguard.exe)"),
        new EngineInfo(EngineKind.AmneziaWG, "AmneziaWG", "AmneziaWG (WireGuard + Jc/Jmin/Jmax, S1-S4, H1-H4, I1-I5)", false, true,
            "amneziawg-windows-client tunnel service", "Wintun (wintun.dll next to amneziawg.exe)"),
        new EngineInfo(EngineKind.OpenVpn, "TIREXNET Secure", "TIREXNET Secure tunnel (.ovpn profiles)", false, true,
            "TIREXNET secure tunnel runtime (signed, hidden)", "Wintun (inside the tunnel runtime)"),
        new EngineInfo(EngineKind.SlipNet, "SlipNet", "SlipNet: DNSTT, NoizDNS, VayDNS, SSH, SOCKS5, VLESS, DoH", true, true,
            "SlipNet command-line client (upstream, built from a pinned commit)", "Wintun via tun2socks (VPN mode)"),
        new EngineInfo(EngineKind.Mhrv, "MHRV", "MHRV (Google Apps Script relay)", true, true,
            "MasterHttpRelayVPN (Rust) client", "Wintun via tun2socks (VPN mode)"),
        new EngineInfo(EngineKind.MasterDns, "MasterDNS", "Encrypted DNS tunnel", true, false,
            "MasterDnsVPN Windows client", "Local SOCKS5 proxy"),
        new EngineInfo(EngineKind.CottenDns, "CottenDNS", "Encrypted DNS tunnel · CottenMax", true, false,
            "CottenDNS Windows client", "Local SOCKS5 proxy"),
        new EngineInfo(EngineKind.StormDns, "StormDNS", "Encrypted DNS tunnel", true, false,
            "StormDNS Windows client", "Local SOCKS5 proxy"),
        new EngineInfo(EngineKind.DnsChanger, "DNS Changer", "System DNS resolvers (dnschanger://)", false, true,
            "Built-in (Windows netsh)", "Adapter DNS settings"),
        new EngineInfo(EngineKind.TirexNetDns, "TIREXNET DNS", "Encrypted DNS tunnel · tirexnet:// (built-in engine)", true, false,
            "Built-in TIREXNET DNS engine (no external runtime)", "Local SOCKS5 proxy"),
        new EngineInfo(EngineKind.TheFeed, "Telegram", "TheFeed: feed channels, Mirror, chat and Telegram over DNS (thefeed://)", false, false,
            "TheFeed client (MIT, sartoopjj/thefeed, built from a pinned commit)", "Encrypted DNS TXT via resolver bank"),
    };

    public static EngineInfo Get(EngineKind kind) =>
        All.FirstOrDefault(e => e.Kind == kind)
        ?? new EngineInfo(kind, kind.ToString(), "", false, false, "unavailable", "—");

    public static bool IsRuntimeAvailable(EngineKind kind) => kind switch
    {
        EngineKind.Xray => XrayEngine.IsRuntimeAvailable,
        EngineKind.WireGuard => WireGuardEngine.IsRuntimeAvailable,
        EngineKind.AmneziaWG => AmneziaWgEngine.IsRuntimeAvailable,
        EngineKind.OpenVpn => OpenVpnEngine.IsRuntimeAvailable,
        EngineKind.SlipNet => SlipNetEngine.IsRuntimeAvailable,
        EngineKind.Mhrv => MhrvEngine.IsRuntimeAvailable,
        EngineKind.MasterDns => File.Exists(AppPaths.MasterDnsExe),
        EngineKind.CottenDns => File.Exists(AppPaths.CottenDnsExe),
        EngineKind.StormDns => File.Exists(AppPaths.StormDnsExe),
        EngineKind.TirexNetDns => true, // built into the app: TirexNet.Dns.TirexNetDnsEngine
        EngineKind.DnsChanger => DnsChangerEngine.IsRuntimeAvailable,
        EngineKind.TheFeed => File.Exists(AppPaths.TheFeedExe),
        _ => false,
    };

    public static bool IsTun2SocksAvailable => File.Exists(AppPaths.Tun2SocksExe) && File.Exists(AppPaths.WintunDll);

    /// <summary>Engines with a native tunnel always run as a full-device VPN; Xray and SlipNet follow the selected mode.</summary>
    public static ConnectionMode EffectiveMode(Profile p, AppSettings s) =>
        p.Engine is EngineKind.MasterDns or EngineKind.CottenDns or EngineKind.StormDns or EngineKind.TirexNetDns or EngineKind.TheFeed
            ? ConnectionMode.Proxy
            : p.Engine is EngineKind.Xray or EngineKind.SlipNet or EngineKind.Mhrv ? s.Mode : ConnectionMode.Vpn;

    public static bool NeedsAdmin(Profile p, AppSettings s) =>
        p.Engine != EngineKind.TheFeed && EffectiveMode(p, s) == ConnectionMode.Vpn;

    /// <summary>A readable reason why this profile cannot be connected with the current installation, or null.</summary>
    public static string? UnavailableReason(Profile p, AppSettings s)
    {
        var info = Get(p.Engine);
        if (!IsRuntimeAvailable(p.Engine))
            return $"{info.Name} runtime is missing from this installation ({MissingPath(p.Engine)}). " +
                   "Use the Setup/Portable package (engines folder next to TIREXNET.exe), or reconnect while online so TIREXNET can download the engine.";
        if (p.Engine == EngineKind.SlipNet && Parsing.SlipNetProfile.TryGetSoar(p.Raw) != null && !File.Exists(AppPaths.SoarExe))
            return $"Soar runtime is missing from this installation ({AppPaths.SoarExe}). " +
                   "Use the Setup/Portable package (engines folder next to TIREXNET.exe), or reconnect while online so TIREXNET can download the engine.";
        if (p.Engine == EngineKind.Xray && p.Protocol == SniSpoofProfile.ProtocolName && !File.Exists(AppPaths.SnispfExe))
            return "The Patterniha relay (SNISPF) is missing from this installation. Reinstall TIREXNET.";
        if (p.Engine is EngineKind.Xray or EngineKind.SlipNet or EngineKind.Mhrv && s.Mode == ConnectionMode.Vpn && !IsTun2SocksAvailable)
            return "VPN mode runtime is missing: tun2socks and Wintun are not installed in this build.";
        return null;
    }

    private static string MissingPath(EngineKind kind) => kind switch
    {
        EngineKind.SlipNet => AppPaths.SlipNetExe,
        EngineKind.MasterDns => AppPaths.MasterDnsExe,
        EngineKind.CottenDns => AppPaths.CottenDnsExe,
        EngineKind.StormDns => AppPaths.StormDnsExe,
        EngineKind.TheFeed => AppPaths.TheFeedExe,
        EngineKind.Xray => AppPaths.XrayExe,
        _ => AppPaths.EnginesDir,
    };

    public static string Describe(Profile p, AppSettings s)
    {
        var info = Get(p.Engine);
        if (p.Engine == EngineKind.TheFeed) return "Telegram · TheFeed over DNS";
        var mode = EffectiveMode(p, s);
        return mode == ConnectionMode.Vpn ? $"{info.Name} VPN" : $"Proxy mode · SOCKS5 127.0.0.1:{s.SocksPort}";
    }

    public static IEngine Create(EngineKind kind) => kind switch
    {
        EngineKind.WireGuard => new WireGuardEngine(),
        EngineKind.AmneziaWG => new AmneziaWgEngine(),
        EngineKind.OpenVpn => new OpenVpnEngine(),
        EngineKind.SlipNet => new SlipNetEngine(),
        EngineKind.Mhrv => new MhrvEngine(),
        EngineKind.MasterDns or EngineKind.CottenDns or EngineKind.StormDns => new DnsTunnelEngine(kind),
        EngineKind.TirexNetDns => new TirexNetDnsAuxEngine(),
        EngineKind.DnsChanger => new DnsChangerEngine(),
        EngineKind.TheFeed => new TheFeedEngine(),
        _ => new XrayEngine(),
    };

    /// <summary>One line per engine for the Settings page and the diagnostics report.</summary>
    public static IEnumerable<string> StatusLines()
    {
        foreach (var e in All)
        {
            var ok = IsRuntimeAvailable(e.Kind);
            var modes = e.Kind == EngineKind.TheFeed ? "Telegram page" : e.SupportsProxy ? (e.SupportsVpn ? "Proxy + VPN" : "Proxy") : "VPN";
            yield return $"• {e.Name} ({e.Protocols}) · {modes}: {(ok ? "available" : "not installed")}";
        }
        yield return $"• VPN mode for Xray, SlipNet and MHRV (tun2socks + Wintun): {(IsTun2SocksAvailable ? "available" : "not installed")}";
    }
}


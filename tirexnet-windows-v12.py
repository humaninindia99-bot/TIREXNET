import os, json, base64, getpass, re, sys
from pathlib import Path
from urllib.request import Request, urlopen
from urllib.error import HTTPError

REPO = "HRMPMADEUA/HRMP-AETHER"
BRANCH = "main"
ROOT = Path.home() / "HRMP-AETHER"
os.chdir(ROOT)

def patch(path, old, new):
    p = ROOT / path
    s = p.read_text()
    if old not in s:
        raise RuntimeError("Patch anchor not found: " + path + "\n" + old[:120])
    p.write_text(s.replace(old, new, 1))
    changed.add(path)

changed = set()

# 1. Append-only engine identifiers and profile labels
patch("windows/src/TIREXNET.Core/Models/Models.cs",
"public enum EngineKind { Xray = 0, WireGuard = 1, AmneziaWG = 2, OpenVpn = 3, SlipNet = 4 }",
"public enum EngineKind { Xray = 0, WireGuard = 1, AmneziaWG = 2, OpenVpn = 3, SlipNet = 4, MasterDns = 5, CottenDns = 6, StormDns = 7 }")

patch("windows/src/TIREXNET.Core/Models/Models.cs",
'        "slipnet" => "SN",\n        _ => "TX",',
'        "slipnet" => "SN",\n        "masterdns" => "MD",\n        "cottendns" => "CD",\n        "stormdns" => "SD",\n        _ => "TX",')

patch("windows/src/TIREXNET.Core/Models/Models.cs",
'        EngineKind.SlipNet => "SlipNet",\n        _ => "Xray",',
'        EngineKind.SlipNet => "SlipNet",\n        EngineKind.MasterDns => "MasterDNS",\n        EngineKind.CottenDns => "CottenDNS",\n        EngineKind.StormDns => "StormDNS",\n        _ => "Xray",')

# 2. Runtime paths
patch("windows/src/TIREXNET.Core/Util/AppPaths.cs",
'    public static string SlipNetExe => Path.Combine(SlipNetDir, "slipnet.exe");',
'''    public static string SlipNetExe => Path.Combine(SlipNetDir, "slipnet.exe");
    public static string MasterDnsDir => Path.Combine(EnginesDir, "masterdns");
    public static string MasterDnsExe => Path.Combine(MasterDnsDir, "masterdnsvpn-client.exe");
    public static string CottenDnsDir => Path.Combine(EnginesDir, "cottendns");
    public static string CottenDnsExe => Path.Combine(CottenDnsDir, "cottendns-client.exe");
    public static string StormDnsDir => Path.Combine(EnginesDir, "stormdns");
    public static string StormDnsExe => Path.Combine(StormDnsDir, "stormdns-client.exe");''')

# 3. Engine catalog
patch("windows/src/TIREXNET.Core/Engines/EngineCatalog.cs",
'''        new EngineInfo(EngineKind.SlipNet, "SlipNet", "SlipNet: DNSTT, NoizDNS, VayDNS, SSH, SOCKS5, VLESS, DoH", true, true,
            "SlipNet command-line client (upstream, built from a pinned commit)", "Wintun via tun2socks (VPN mode)"),''',
'''        new EngineInfo(EngineKind.SlipNet, "SlipNet", "SlipNet: DNSTT, NoizDNS, VayDNS, SSH, SOCKS5, VLESS, DoH", true, true,
            "SlipNet command-line client (upstream, built from a pinned commit)", "Wintun via tun2socks (VPN mode)"),
        new EngineInfo(EngineKind.MasterDns, "MasterDNS", "Encrypted DNS tunnel", true, false,
            "MasterDnsVPN Windows client", "Local SOCKS5 proxy"),
        new EngineInfo(EngineKind.CottenDns, "CottenDNS", "Encrypted DNS tunnel · CottenMax", true, false,
            "CottenDNS Windows client", "Local SOCKS5 proxy"),
        new EngineInfo(EngineKind.StormDns, "StormDNS", "Encrypted DNS tunnel", true, false,
            "StormDNS Windows client", "Local SOCKS5 proxy"),''')

patch("windows/src/TIREXNET.Core/Engines/EngineCatalog.cs",
'''        EngineKind.SlipNet => SlipNetEngine.IsRuntimeAvailable,
        _ => false,''',
'''        EngineKind.SlipNet => SlipNetEngine.IsRuntimeAvailable,
        EngineKind.MasterDns => File.Exists(AppPaths.MasterDnsExe),
        EngineKind.CottenDns => File.Exists(AppPaths.CottenDnsExe),
        EngineKind.StormDns => File.Exists(AppPaths.StormDnsExe),
        _ => false,''')

patch("windows/src/TIREXNET.Core/Engines/EngineCatalog.cs",
'''    public static ConnectionMode EffectiveMode(Profile p, AppSettings s) =>
        p.Engine is EngineKind.Xray or EngineKind.SlipNet ? s.Mode : ConnectionMode.Vpn;''',
'''    public static ConnectionMode EffectiveMode(Profile p, AppSettings s) =>
        p.Engine is EngineKind.MasterDns or EngineKind.CottenDns or EngineKind.StormDns
            ? ConnectionMode.Proxy
            : p.Engine is EngineKind.Xray or EngineKind.SlipNet ? s.Mode : ConnectionMode.Vpn;''')

patch("windows/src/TIREXNET.Core/Engines/EngineCatalog.cs",
'''        EngineKind.SlipNet => new SlipNetEngine(),
        _ => new XrayEngine(),''',
'''        EngineKind.SlipNet => new SlipNetEngine(),
        EngineKind.MasterDns or EngineKind.CottenDns or EngineKind.StormDns => new DnsTunnelEngine(kind),
        _ => new XrayEngine(),''')

patch("windows/src/TIREXNET.Core/Engines/EngineCatalog.cs",
'var modes = e.SupportsProxy && e.SupportsVpn ? "Proxy + VPN" : "VPN";',
'var modes = e.SupportsProxy ? (e.SupportsVpn ? "Proxy + VPN" : "Proxy") : "VPN";')

# 4. Profile URI detection
patch("windows/src/TIREXNET.Core/Parsing/ProfileParser.cs",
'private static readonly string[] UriSchemes = { "vless://", "vmess://", "trojan://", "ss://" };',
'private static readonly string[] UriSchemes = { "vless://", "vmess://", "trojan://", "ss://", "masterdns://", "cottendns://", "stormdns://" };')

patch("windows/src/TIREXNET.Core/Parsing/ProfileParser.cs",
'''    public static bool TryParseUri(string uri, out Profile? profile, out string error)
    {
        profile = null;''',
'''    public static bool TryParseUri(string uri, out Profile? profile, out string error)
    {
        profile = null;
        if (DnsTunnelProfile.IsDnsScheme(uri))
            return DnsTunnelProfile.TryCreate(uri, out profile, out error);''')

# 5. DNS profile decoder and validator
dns_profile = r'''using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using TIREXNET.Core.Models;

namespace TIREXNET.Core.Parsing;

public sealed record DnsTunnelData(
    string Name, string Config, string Resolvers, int Port,
    string Executable, string WorkingDirectory, string Host);

public static class DnsTunnelProfile
{
    public static bool IsDnsScheme(string raw) =>
        raw.TrimStart().StartsWith("masterdns://", StringComparison.OrdinalIgnoreCase) ||
        raw.TrimStart().StartsWith("cottendns://", StringComparison.OrdinalIgnoreCase) ||
        raw.TrimStart().StartsWith("stormdns://", StringComparison.OrdinalIgnoreCase);

    public static bool TryCreate(string raw, out Profile? profile, out string error)
    {
        profile = null;
        if (!TryDecode(raw, out var data, out error) || data == null) return false;

        var engine = raw.TrimStart().StartsWith("masterdns://", StringComparison.OrdinalIgnoreCase)
            ? EngineKind.MasterDns
            : raw.TrimStart().StartsWith("cottendns://", StringComparison.OrdinalIgnoreCase)
                ? EngineKind.CottenDns : EngineKind.StormDns;

        profile = new Profile
        {
            Name = data.Name,
            Engine = engine,
            Protocol = engine switch
            {
                EngineKind.MasterDns => "masterdns",
                EngineKind.CottenDns => "cottendns",
                _ => "stormdns"
            },
            Server = data.Host,
            Raw = raw.Trim()
        };
        return true;
    }

    public static bool TryDecode(string raw, out DnsTunnelData? data, out string error)
    {
        data = null;
        error = "Invalid DNS tunnel profile.";
        try
        {
            raw = raw.Trim();
            string scheme;
            string exe, dir;
            if (raw.StartsWith("masterdns://", StringComparison.OrdinalIgnoreCase))
            {
                scheme = "masterdns://";
                exe = TIREXNET.Core.AppPaths.MasterDnsExe;
                dir = TIREXNET.Core.AppPaths.MasterDnsDir;
            }
            else if (raw.StartsWith("cottendns://", StringComparison.OrdinalIgnoreCase))
            {
                scheme = "cottendns://";
                exe = TIREXNET.Core.AppPaths.CottenDnsExe;
                dir = TIREXNET.Core.AppPaths.CottenDnsDir;
            }
            else if (raw.StartsWith("stormdns://", StringComparison.OrdinalIgnoreCase))
            {
                scheme = "stormdns://";
                exe = TIREXNET.Core.AppPaths.StormDnsExe;
                dir = TIREXNET.Core.AppPaths.StormDnsDir;
            }
            else return false;

            var token = raw[scheme.Length..].Trim();
            if (token.Length == 0 || token.Length > 160000) return false;
            if (!ProfileParser.TryDecodeBase64(token, out var jsonText)) return false;

            using var doc = JsonDocument.Parse(jsonText);
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object) return false;

            string Get(string key, string fallback = "") =>
                root.TryGetProperty(key, out var v) && v.ValueKind == JsonValueKind.String
                    ? v.GetString() ?? fallback : fallback;
            int Number(string key, int fallback) =>
                root.TryGetProperty(key, out var v) && v.TryGetInt32(out var n) ? n : fallback;

            var name = Get("name", "DNS Tunnel").Trim();
            if (name.Length == 0) name = "DNS Tunnel";
            name = name[..Math.Min(name.Length, 80)];

            string config;
            string resolvers;
            int port;

            if (scheme == "masterdns://")
            {
                var domains = Split(Get("domains"));
                resolvers = CleanResolvers(Get("resolvers"));
                int method = Number("encryption_method", -1);
                int workers = Number("workers", 4);
                int mtu = Number("mtu", 1280);
                port = Number("listen_port", 18000);
                string key = Get("encryption_key").Trim();
                string log = Get("log_level", "WARN").ToUpperInvariant();

                if (domains.Count == 0 || domains.Count > 32 ||
                    domains.Any(x => !ValidDomain(x))) return Fail("MasterDNS tunnel domains are invalid.", out error);
                if (method is < 0 or > 5 || (method != 0 && key.Length == 0) ||
                    key.Length > 1024 || key.Contains('\n'))
                    return Fail("MasterDNS encryption settings are invalid.", out error);
                if (resolvers.Length == 0 || workers is < 1 or > 32 ||
                    mtu is < 576 or > 9000 || port is < 1024 or > 65535)
                    return Fail("MasterDNS resolver, worker, MTU or port settings are invalid.", out error);
                if (log is not ("ERROR" or "WARN" or "INFO" or "DEBUG")) log = "WARN";

                config =
                    "DOMAINS = [" + string.Join(", ", domains.Select(Toml)) + "]\n" +
                    "DATA_ENCRYPTION_METHOD = " + method + "\n" +
                    "ENCRYPTION_KEY = " + Toml(key) + "\n" +
                    "PROTOCOL_TYPE = \"SOCKS5\"\n" +
                    "LISTEN_IP = \"127.0.0.1\"\n" +
                    "LISTEN_PORT = " + port + "\n" +
                    "SOCKS5_AUTH = false\n" +
                    "RX_TX_WORKERS = " + workers + "\n" +
                    "TUNNEL_PROCESS_WORKERS = " + workers + "\n" +
                    "MIN_UPLOAD_MTU = " + mtu + "\nMAX_UPLOAD_MTU = " + mtu + "\n" +
                    "MIN_DOWNLOAD_MTU = " + mtu + "\nMAX_DOWNLOAD_MTU = " + mtu + "\n" +
                    "LOG_LEVEL = \"" + log + "\"\n";
            }
            else
            {
                config = Get("client_config").Trim();
                resolvers = CleanResolvers(Get("resolvers"));
                if (config.Length == 0 || resolvers.Length == 0 ||
                    !Regex.IsMatch(config, @"(?im)^\s*DOMAINS\s*=") ||
                    !Regex.IsMatch(config, @"(?im)^\s*ENCRYPTION_KEY\s*=") ||
                    !Regex.IsMatch(config, @"(?im)^\s*DATA_ENCRYPTION_METHOD\s*="))
                    return Fail("DNS tunnel config or resolver list is incomplete.", out error);

                var match = Regex.Match(config, @"(?im)^\s*LISTEN_PORT\s*=\s*(\d+)");
                port = match.Success && int.TryParse(match.Groups[1].Value, out var parsed) ? parsed : 18000;
                if (port is < 1024 or > 65535) return Fail("DNS tunnel SOCKS port is invalid.", out error);

                config = SetToml(config, "LISTEN_IP", "\"127.0.0.1\"");
                config = SetToml(config, "PROTOCOL_TYPE", "\"SOCKS5\"");
                config = SetToml(config, "STARTUP_MODE", "\"resolvers\"");
            }

            var host = ResolverHost(resolvers.Split('\n')[0]);
            data = new DnsTunnelData(name, config, resolvers, port, exe, dir, host);
            error = "";
            return true;
        }
        catch (Exception ex) when (ex is JsonException or FormatException or ArgumentException)
        {
            error = "DNS tunnel profile could not be decoded: " + ex.Message;
            return false;
        }
    }

    private static bool Fail(string message, out string error)
    {
        error = message;
        return false;
    }

    private static List<string> Split(string value) =>
        value.Split(new[] { '\r', '\n', ',', ';' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Where(x => !x.StartsWith("#")).Distinct(StringComparer.OrdinalIgnoreCase).ToList();

    private static string CleanResolvers(string value)
    {
        var lines = Split(value);
        if (lines.Count == 0 || lines.Count > 100 ||
            lines.Any(x => x.Length > 160 || x.Any(char.IsWhiteSpace)))
            return "";
        return string.Join("\n", lines);
    }

    private static bool ValidDomain(string value) =>
        value.Length is > 0 and <= 253 &&
        !value.Contains('/') && !value.Contains(':') &&
        value.Split('.').All(p => p.Length is > 0 and <= 63 &&
            p[0] != '-' && p[^1] != '-' &&
            p.All(c => char.IsLetterOrDigit(c) || c == '-'));

    private static string ResolverHost(string value)
    {
        value = value.Trim();
        if (value.StartsWith("[")) return value.TrimStart('[').Split(']')[0];
        if (IPAddress.TryParse(value, out _)) return value;
        var slash = value.IndexOf('/');
        if (slash >= 0) value = value[..slash];
        if (value.Count(c => c == ':') > 1) return value;
        return value.Split(':')[0];
    }

    private static string Toml(string value) =>
        "\"" + value.Replace("\\", "\\\\").Replace("\"", "\\\"")
            .Replace("\r", "").Replace("\n", "\\n") + "\"";

    private static string SetToml(string config, string key, string value)
    {
        var rx = new Regex(@"(?im)^\s*" + Regex.Escape(key) + @"\s*=.*$");
        var line = key + " = " + value;
        return rx.IsMatch(config) ? rx.Replace(config, line, 1) : config + "\n" + line + "\n";
    }
}
'''
p = ROOT / "windows/src/TIREXNET.Core/Parsing/DnsTunnelProfile.cs"
p.write_text(dns_profile)
changed.add(str(p.relative_to(ROOT)))

# 6. Runtime process lifecycle
dns_engine = r'''using System.Net;
using System.Net.Sockets;
using TIREXNET.Core.Models;
using TIREXNET.Core.Parsing;

namespace TIREXNET.Core.Engines;

/// <summary>Runs the official MasterDNS, CottenDNS or StormDNS Windows client as a loopback SOCKS5 tunnel.</summary>
public sealed class DnsTunnelEngine : IEngine
{
    private readonly EngineKind _kind;
    private ManagedProcess? _process;
    private string? _configPath;
    private string? _resolverPath;
    private bool _stopping;

    public DnsTunnelEngine(EngineKind kind) => _kind = kind;

    public string Name => _kind switch
    {
        EngineKind.MasterDns => "MasterDNS",
        EngineKind.CottenDns => "CottenDNS",
        _ => "StormDNS"
    };

    public event Action<string>? Failed;

    public async Task StartAsync(Profile profile, AppSettings settings, CancellationToken ct)
    {
        _stopping = false;
        if (!DnsTunnelProfile.TryDecode(profile.Raw, out var data, out var error) || data == null)
            throw new EngineException(error);

        if (!File.Exists(data.Executable))
            throw new EngineException($"{Name} runtime is missing. Reinstall TIREXNET.");

        var work = Path.Combine(TIREXNET.Core.AppPaths.RunDir, _kind.ToString().ToLowerInvariant());
        Directory.CreateDirectory(work);
        _configPath = Path.Combine(work, "client_config.toml");
        _resolverPath = Path.Combine(work, "client_resolvers.txt");

        try
        {
            await File.WriteAllTextAsync(_configPath, data.Config, new System.Text.UTF8Encoding(false), ct);
            await File.WriteAllTextAsync(_resolverPath, data.Resolvers + "\n", new System.Text.UTF8Encoding(false), ct);

            _process = ManagedProcess.Start(Name, data.Executable,
                new[] { "--config", _configPath, "--resolvers", _resolverPath },
                data.WorkingDirectory);

            _process.UnexpectedExit += code =>
            {
                if (!_stopping)
                    Failed?.Invoke($"{Name} stopped unexpectedly (exit code {code}). {_process?.LastLines()}");
            };

            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(TimeSpan.FromSeconds(20));

            while (!timeout.IsCancellationRequested)
            {
                if (_process == null || !_process.IsRunning)
                    throw new EngineException($"{Name} exited during startup. {_process?.LastLines()}");

                try
                {
                    using var client = new TcpClient();
                    await client.ConnectAsync(IPAddress.Loopback, data.Port, timeout.Token);
                    Log.Info($"{Name} SOCKS5 is listening on 127.0.0.1:{data.Port}.");
                    return;
                }
                catch (SocketException) { }
                await Task.Delay(200, timeout.Token);
            }

            throw new EngineException($"{Name} did not open its local SOCKS5 port {data.Port}.");
        }
        catch
        {
            await StopAsync();
            throw;
        }
    }

    public async Task StopAsync()
    {
        _stopping = true;
        if (_process != null)
        {
            await _process.StopAsync();
            _process.Dispose();
            _process = null;
        }

        foreach (var path in new[] { _configPath, _resolverPath })
        {
            if (path != null)
            {
                try { if (File.Exists(path)) File.Delete(path); }
                catch (IOException ex) { Log.Warn($"{Name} temporary file cleanup: {ex.Message}"); }
            }
        }
        _configPath = null;
        _resolverPath = null;
    }

    public Task<(long Upload, long Download)> QueryTotalsAsync() =>
        Task.FromResult((0L, 0L));
}
'''
p = ROOT / "windows/src/TIREXNET.Core/Engines/DnsTunnelEngine.cs"
p.write_text(dns_engine)
changed.add(str(p.relative_to(ROOT)))

# 7. Config validation
patch("windows/src/TIREXNET.Core/Parsing/ConfigValidator.cs",
'''        else if (p.Engine == EngineKind.SlipNet) errors.AddRange(SlipNetProfile.Validate(p.Raw));
        else if (p.Protocol == "xray-json") ValidateXrayJson(p.Raw, errors);''',
'''        else if (p.Engine == EngineKind.SlipNet) errors.AddRange(SlipNetProfile.Validate(p.Raw));
        else if (p.Engine is EngineKind.MasterDns or EngineKind.CottenDns or EngineKind.StormDns)
        {
            if (!DnsTunnelProfile.TryDecode(p.Raw, out _, out var dnsError)) errors.Add(dnsError);
        }
        else if (p.Protocol == "xray-json") ValidateXrayJson(p.Raw, errors);''')

# 8. Commit only these files directly to GitHub
token = getpass.getpass("GitHub Token: ").strip()
if not token:
    sys.exit("Token missing.")

def api(method, path, body=None):
    req = Request("https://api.github.com" + path,
        data=json.dumps(body).encode() if body is not None else None,
        method=method,
        headers={
            "Authorization": "Bearer " + token,
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28"
        })
    try:
        with urlopen(req, timeout=90) as response:
            raw = response.read()
            return json.loads(raw) if raw else {}
    except HTTPError as e:
        raise RuntimeError(f"GitHub {e.code}: {e.read().decode(errors='replace')}")

ref = api("GET", f"/repos/{REPO}/git/ref/heads/{BRANCH}")
parent = ref["object"]["sha"]
base_tree = api("GET", f"/repos/{REPO}/git/commits/{parent}")["tree"]["sha"]

entries = []
for path in sorted(changed):
    content = (ROOT / path).read_bytes()
    blob = api("POST", f"/repos/{REPO}/git/blobs", {
        "content": base64.b64encode(content).decode(),
        "encoding": "base64"
    })
    entries.append({
        "path": path,
        "mode": "100644",
        "type": "blob",
        "sha": blob["sha"]
    })
    print("[READY]", path)

tree = api("POST", f"/repos/{REPO}/git/trees", {
    "base_tree": base_tree,
    "tree": entries
})
commit = api("POST", f"/repos/{REPO}/git/commits", {
    "message": "TIREXNET Windows V12: integrate MasterDNS CottenDNS StormDNS [skip ci]",
    "tree": tree["sha"],
    "parents": [parent]
})

latest = api("GET", f"/repos/{REPO}/git/ref/heads/{BRANCH}")
if latest["object"]["sha"] != parent:
    raise RuntimeError("main changed during upload; commit was not pushed.")

api("PATCH", f"/repos/{REPO}/git/refs/heads/{BRANCH}", {
    "sha": commit["sha"],
    "force": False
})

print("\nV12 SUCCESS:", commit["sha"])
print("https://github.com/" + REPO + "/commit/" + commit["sha"])
print("No build, tests or workflow run started.")

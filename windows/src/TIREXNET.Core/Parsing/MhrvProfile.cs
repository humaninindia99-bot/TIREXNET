using System.Text;
using System.Text.Json;
using TIREXNET.Core.Models;

namespace TIREXNET.Core.Parsing;

public sealed record MhrvData(string Name, string Mode, IReadOnlyList<string> ScriptIds, string AuthKey, string GoogleIp, string FrontDomain, IReadOnlyList<string> SniHosts);

/// <summary>Decoded <c>mhrv-rs://</c> profile for the bundled MasterHttpRelayVPN (Rust) client.</summary>
public static class MhrvProfile
{
    public const string Scheme = "mhrv-rs://";

    public static bool IsScheme(string raw) => raw.TrimStart().StartsWith(Scheme, StringComparison.OrdinalIgnoreCase);

    public static bool TryDecode(string raw, out MhrvData? data, out string error)
    {
        data = null;
        error = "MHRV profile is invalid or incomplete.";
        try
        {
            raw = raw.Trim();
            if (!IsScheme(raw)) return false;
            if (!ProfileParser.TryDecodeBase64(raw[Scheme.Length..].Trim(), out var json)) return false;
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object) return false;
            var cfg = root.TryGetProperty("config", out var c) && c.ValueKind == JsonValueKind.Object ? c : root;
            string S(string k) => cfg.TryGetProperty(k, out var v) && v.ValueKind == JsonValueKind.String ? (v.GetString() ?? "").Trim() : "";
            var mode = S("mode");
            if (mode.Length == 0) mode = "apps_script";
            if (mode is not ("apps_script" or "direct" or "full")) { error = "Unsupported MHRV mode: " + mode; return false; }
            var ids = new List<string>();
            if (cfg.TryGetProperty("script_ids", out var arr) && arr.ValueKind == JsonValueKind.Array)
                foreach (var e in arr.EnumerateArray()) if (e.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(e.GetString())) ids.Add(e.GetString()!.Trim());
            if (S("script_id") is { Length: > 0 } single) ids.Add(single);
            var key = S("auth_key");
            if (mode != "direct" && (ids.Count == 0 || key.Length < 8)) { error = "MHRV needs an Apps Script deployment ID and an authentication key."; return false; }
            var ip = S("google_ip");
            var front = S("front_domain");
            if (ip.Length == 0 || front.Length == 0) { error = "MHRV needs a Google edge address and a front domain."; return false; }
            var sni = new List<string>();
            if (cfg.TryGetProperty("sni_hosts", out var sh) && sh.ValueKind == JsonValueKind.Array)
                foreach (var e in sh.EnumerateArray()) if (e.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(e.GetString())) sni.Add(e.GetString()!.Trim());
            var name = root.TryGetProperty("name", out var n) && n.ValueKind == JsonValueKind.String ? (n.GetString() ?? "").Trim() : "";
            if (name.Length == 0) name = "MHRV";
            data = new MhrvData(name.Length > 80 ? name[..80] : name, mode, ids, key, ip, front, sni);
            return true;
        }
        catch (JsonException) { return false; }
        catch (FormatException) { return false; }
    }

    public static bool TryCreate(string raw, out Profile? profile, out string error)
    {
        profile = null;
        if (!TryDecode(raw, out var data, out error) || data == null) return false;
        profile = new Profile { Name = data.Name, Engine = EngineKind.Mhrv, Protocol = "mhrv", Server = data.GoogleIp, Port = 443, Raw = raw.Trim() };
        return true;
    }

    private static string Q(string s) => "\"" + s.Replace("\\", "\\\\").Replace("\"", "\\\"") + "\"";

    /// <summary>The TOML file the upstream client reads (see its guide: [relay], [network], [logging]).</summary>
    public static string BuildToml(MhrvData d, string listenHost, int httpPort, int socksPort)
    {
        var sb = new StringBuilder();
        sb.Append("[relay]\nmode = ").Append(Q(d.Mode)).Append('\n');
        if (d.Mode != "direct")
        {
            sb.Append("script_id = ").Append(d.ScriptIds.Count == 1 ? Q(d.ScriptIds[0]) : "[" + string.Join(", ", d.ScriptIds.Select(Q)) + "]").Append('\n');
            sb.Append("auth_key = ").Append(Q(d.AuthKey)).Append('\n');
        }
        if (d.SniHosts.Count > 0) sb.Append("sni_hosts = [").Append(string.Join(", ", d.SniHosts.Select(Q))).Append("]\n");
        sb.Append("\n[network]\ngoogle_ip = ").Append(Q(d.GoogleIp)).Append("\nfront_domain = ").Append(Q(d.FrontDomain)).Append('\n');
        sb.Append("listen_host = ").Append(Q(listenHost)).Append("\nlisten_port = ").Append(httpPort).Append("\nsocks5_port = ").Append(socksPort).Append("\nverify_ssl = true\n");
        sb.Append("\n[logging]\nlog_level = \"info\"\n");
        return sb.ToString();
    }

    public static IEnumerable<string> Secrets(string raw)
    {
        if (TryDecode(raw, out var d, out _) && d != null)
        {
            if (d.AuthKey.Length > 0) yield return d.AuthKey;
            foreach (var id in d.ScriptIds) yield return id;
        }
    }
}

using System.Text.Json;
using System.Text.Json.Nodes;

namespace TIREXNET.Core.Services;

/// <summary>Live status of a TirexNet Feed server (the owner's server by default).</summary>
public sealed record TirexNetFeedStatus(
    string Name, string Version, string Domain, string ApiBase,
    bool Feed, bool Mirror, bool Chat, bool TelegramMtproto, bool ResolverBank,
    string Attribution)
{
    public string Summary =>
        $"{Name} v{Version} · {Domain} · feed {(Feed ? "on" : "off")}, mirror {(Mirror ? "on" : "off")}, " +
        $"chat {(Chat ? "on" : "off")}, Telegram MTProto-over-DNS {(TelegramMtproto ? "on" : "off on this server")}, " +
        $"resolver bank {(ResolverBank ? "on" : "off")}";
}

/// <summary>
/// Reads /api/v1/meta from a TirexNet Feed server (original TirexNet server,
/// inspired by TheFeed — MIT, Copyright (c) 2026 Sarto). Real data only:
/// capabilities are exactly what the server reports, including Telegram
/// MTProto-over-DNS being off until its subdomain is delegated.
/// </summary>
public static class TirexNetFeedApi
{
    public static async Task<TirexNetFeedStatus> GetStatusAsync(string apiBase, CancellationToken ct = default)
    {
        var baseUri = (apiBase ?? "").Trim().TrimEnd('/');
        if (!Uri.TryCreate(baseUri, UriKind.Absolute, out var uri) || uri.Scheme is not ("http" or "https"))
            throw new ArgumentException("The TirexNet Feed server address must start with http:// or https://.");
        using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(12) };
        using var resp = await http.GetAsync(baseUri + "/api/v1/meta", ct).ConfigureAwait(false);
        var text = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        if (!resp.IsSuccessStatusCode)
            throw new InvalidOperationException($"Server answered {(int)resp.StatusCode} for /api/v1/meta.");
        JsonObject root;
        try { root = JsonNode.Parse(text) as JsonObject ?? throw new JsonException("not an object"); }
        catch (JsonException ex) { throw new InvalidOperationException("The server did not answer TirexNet Feed metadata: " + ex.Message); }
        var caps = root["capabilities"] as JsonObject;
        bool Cap(string key) => caps?[key]?.GetValue<bool>() ?? false;
        return new TirexNetFeedStatus(
            root["name"]?.GetValue<string>() ?? "TirexNet Feed",
            root["version"]?.GetValue<string>() ?? "?",
            root["domain"]?.GetValue<string>() ?? uri.Host,
            root["api_base"]?.GetValue<string>() ?? baseUri,
            Cap("feed"), Cap("mirror"), Cap("chat"),
            Cap("telegram_mtproto_over_dns"), Cap("resolver_bank"),
            root["attribution"]?.GetValue<string>() ?? "");
    }
}

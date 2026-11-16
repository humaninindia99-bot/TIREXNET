using System.Text;
using System.Text.Json.Nodes;
using TIREXNET.Core;
using TIREXNET.Core.Parsing;
using Xunit;

namespace TIREXNET.Tests;

/// <summary>The profile field editor rebuilds a share link from decoded fields; nothing may be lost or changed on the way.</summary>
public class FormatEndpointTests
{
    private static XrayEndpoint Parse(string uri)
    {
        Assert.True(ProfileParser.TryParseEndpoint(uri, out var ep, out var err), err);
        return Assert.IsType<XrayEndpoint>(ep);
    }

    private static void AssertSame(XrayEndpoint a, XrayEndpoint b)
    {
        Assert.Equal(a.Protocol, b.Protocol);
        Assert.Equal(a.Host, b.Host);
        Assert.Equal(a.Port, b.Port);
        Assert.Equal(a.Id, b.Id);
        Assert.Equal(a.Method, b.Method);
        Assert.Equal(a.Flow, b.Flow);
        Assert.Equal(a.Encryption, b.Encryption);
        Assert.Equal(a.Network, b.Network);
        Assert.Equal(a.Security, b.Security);
        Assert.Equal(a.Sni, b.Sni);
        Assert.Equal(a.Alpn, b.Alpn);
        Assert.Equal(a.Fingerprint, b.Fingerprint);
        Assert.Equal(a.PublicKey, b.PublicKey);
        Assert.Equal(a.ShortId, b.ShortId);
        Assert.Equal(a.SpiderX, b.SpiderX);
        Assert.Equal(a.Path, b.Path);
        Assert.Equal(a.HostHeader, b.HostHeader);
        Assert.Equal(a.ServiceName, b.ServiceName);
        Assert.Equal(a.Mode, b.Mode);
        Assert.Equal(a.Extra, b.Extra);
        Assert.Equal(a.Seed, b.Seed);
        Assert.Equal(a.AllowInsecure, b.AllowInsecure);
        Assert.Equal(a.Name, b.Name);
    }

    private static XrayEndpoint RoundTrip(string uri)
    {
        var original = Parse(uri);
        var rebuilt = ProfileParser.FormatEndpoint(original);
        var again = Parse(rebuilt);
        AssertSame(original, again);
        return again;
    }

    [Fact]
    public void VlessReality_RoundTrips()
    {
        var ep = RoundTrip("vless://11111111-2222-3333-4444-555555555555@203.0.113.10:443?type=tcp&security=reality&sni=example.com&fp=chrome&pbk=PUBLICKEYPUBLICKEYPUBLICKEY&sid=ab12&spx=%2F&flow=xtls-rprx-vision&encryption=none#My%20Server");
        Assert.Equal("reality", ep.Security);
        Assert.Equal("My Server", ep.Name);
        Assert.Equal("xtls-rprx-vision", ep.Flow);
    }

    [Fact]
    public void VlessWebSocketTls_WithEncodedPathAndHost_RoundTrips()
    {
        var ep = RoundTrip("vless://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee@cdn.example.com:443?type=ws&security=tls&sni=cdn.example.com&host=front.example.com&path=%2Fws%3Fed%3D2048&alpn=h2%2Chttp%2F1.1&fp=firefox#ws");
        Assert.Equal("/ws?ed=2048", ep.Path);
        Assert.Equal("h2,http/1.1", ep.Alpn);
    }

    [Fact]
    public void VlessXhttp_KeepsModeAndExtraJson()
    {
        var extra = Uri.EscapeDataString("{\"xPaddingBytes\":\"10-20\"}");
        var ep = RoundTrip($"vless://11111111-2222-3333-4444-555555555555@203.0.113.10:443?type=xhttp&security=tls&sni=example.com&mode=packet-up&path=%2Fx&extra={extra}#x");
        Assert.Equal("packet-up", ep.Mode);
        Assert.Equal("{\"xPaddingBytes\":\"10-20\"}", ep.Extra);
    }

    [Fact]
    public void VlessGrpc_AndKcpSeed_RoundTrip()
    {
        Assert.Equal("svc", RoundTrip("vless://11111111-2222-3333-4444-555555555555@203.0.113.10:443?type=grpc&security=tls&serviceName=svc&sni=example.com#g").ServiceName);
        Assert.Equal("seedvalue", RoundTrip("vless://11111111-2222-3333-4444-555555555555@203.0.113.10:443?type=kcp&seed=seedvalue&headerType=none#k").Seed);
    }

    [Fact]
    public void VlessIpv6Server_GetsBrackets_AndRoundTrips()
    {
        var ep = RoundTrip("vless://11111111-2222-3333-4444-555555555555@[2001:db8::1]:8443?type=tcp&security=none#v6");
        Assert.Equal("2001:db8::1", ep.Host);
        Assert.Contains("@[2001:db8::1]:8443", ProfileParser.FormatEndpoint(ep));
    }

    [Fact]
    public void Trojan_RoundTrips_AndKeepsSpecialCharactersInThePassword()
    {
        var ep = RoundTrip("trojan://p%40ss%3Aw%2Frd@203.0.113.10:443?security=tls&sni=example.com&type=tcp#t");
        Assert.Equal("p@ss:w/rd", ep.Id);
    }

    [Fact]
    public void Shadowsocks_RoundTrips()
    {
        var userinfo = Convert.ToBase64String(Encoding.UTF8.GetBytes("aes-256-gcm:pass-word")).TrimEnd('=');
        var ep = RoundTrip($"ss://{userinfo}@203.0.113.5:8388#ss1");
        Assert.Equal("aes-256-gcm", ep.Method);
        Assert.Equal("pass-word", ep.Id);
    }

    [Fact]
    public void Vmess_RoundTrips()
    {
        var json = new JsonObject
        {
            ["v"] = "2", ["ps"] = "vm", ["add"] = "203.0.113.20", ["port"] = "443",
            ["id"] = "11111111-2222-3333-4444-555555555555", ["aid"] = "0", ["scy"] = "auto",
            ["net"] = "ws", ["type"] = "none", ["host"] = "h.example.com", ["path"] = "/p", ["tls"] = "tls", ["sni"] = "h.example.com",
        }.ToJsonString();
        var ep = RoundTrip("vmess://" + Convert.ToBase64String(Encoding.UTF8.GetBytes(json)));
        Assert.Equal("ws", ep.Network);
        Assert.Equal("/p", ep.Path);
    }

    [Fact]
    public void EditingTheFields_ChangesOnlyTheEditedValues()
    {
        var original = "vless://11111111-2222-3333-4444-555555555555@203.0.113.10:443?type=ws&security=tls&sni=example.com&path=%2Fws#Home";
        var ep = Parse(original);
        ep.Host = "198.51.100.9";
        ep.Port = 8443;
        ep.Name = "Edited";
        var edited = Parse(ProfileParser.FormatEndpoint(ep));
        Assert.Equal("198.51.100.9", edited.Host);
        Assert.Equal(8443, edited.Port);
        Assert.Equal("Edited", edited.Name);
        Assert.Equal("/ws", edited.Path);
        Assert.Equal("example.com", edited.Sni);
        Assert.Equal("11111111-2222-3333-4444-555555555555", edited.Id);
    }

    [Fact]
    public void FormatEndpoint_RejectsNull() => Assert.Throws<ArgumentNullException>(() => ProfileParser.FormatEndpoint(null!));
}

public class ServerResolverTests
{
    [Fact]
    public async Task IpLiteral_IsReturnedWithoutAnyLookup()
    {
        var r = await NetUtil.ResolveIpv4AddressesAsync("203.0.113.7", CancellationToken.None);
        Assert.Equal("203.0.113.7", Assert.Single(r).ToString());
    }

    [Fact]
    public async Task Ipv6Literal_GivesNoIpv4Address()
    {
        Assert.Empty(await NetUtil.ResolveIpv4AddressesAsync("2001:db8::1", CancellationToken.None));
    }

    [Fact]
    public async Task Cancellation_IsHonoured()
    {
        using var cts = new CancellationTokenSource();
        cts.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => NetUtil.ResolveIpv4AddressesAsync("example.invalid", cts.Token));
    }
}

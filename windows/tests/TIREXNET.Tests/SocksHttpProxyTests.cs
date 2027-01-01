using System.Text;
using System.Text.Json.Nodes;
using TIREXNET.Core;
using TIREXNET.Core.Engines;
using TIREXNET.Core.Models;
using TIREXNET.Core.Parsing;
using Xunit;

namespace TIREXNET.Tests;

/// <summary>SOCKS5 and HTTP/HTTPS proxy configs: import, decode/edit, round-trip, share and the real Xray outbound.</summary>
public class SocksHttpProxyTests
{
    private static XrayEndpoint Parse(string uri)
    {
        Assert.True(ProfileParser.TryParseEndpoint(uri, out var ep, out var err), err);
        return Assert.IsType<XrayEndpoint>(ep);
    }

    private static Profile Import(string uri)
    {
        var r = ProfileParser.ParseText(uri);
        Assert.Empty(r.Errors);
        var p = Assert.Single(r.Profiles);
        Assert.Equal(EngineKind.Xray, p.Engine);
        Assert.Empty(ConfigValidator.Validate(p));
        return p;
    }

    [Theory]
    [InlineData("socks://user:pass@203.0.113.10:1080#S1", "socks", "socks", 1080)]
    [InlineData("socks5://user:pass@203.0.113.10:1080#S1", "socks", "socks5", 1080)]
    [InlineData("socks5h://203.0.113.10:9050#Tor", "socks", "socks5h", 9050)]
    [InlineData("http://user:pass@proxy.example.com:8080#H1", "http", "http", 8080)]
    [InlineData("https://user:pass@proxy.example.com:8443#H2", "http", "https", 8443)]
    public void ProxyLinks_Import(string uri, string protocol, string scheme, int port)
    {
        var p = Import(uri);
        Assert.Equal(protocol, p.Protocol);
        Assert.Equal(port, p.Port);
        var ep = Parse(uri);
        Assert.Equal(scheme, ep.Scheme);
        Assert.Equal(protocol == "http" && scheme == "https" ? "tls" : "none", ep.Security);
    }

    [Fact]
    public void Socks_NoAuth_AndDefaultPort_AndIpv6()
    {
        var ep = Parse("socks5://203.0.113.10#plain");
        Assert.Equal(1080, ep.Port);
        Assert.Equal("", ep.Id);
        Assert.Equal("", ep.Password);
        var v6 = Parse("http://[2001:db8::1]:3128#v6");
        Assert.Equal("2001:db8::1", v6.Host);
        Assert.Contains("@[2001:db8::1]:3128", ProfileParser.FormatEndpoint(
            Parse("http://u:p@[2001:db8::1]:3128#v6")));
    }

    [Fact]
    public void Socks_V2rayNBase64Userinfo_AndQueryCredentials()
    {
        var b64 = Convert.ToBase64String(Encoding.UTF8.GetBytes("alice:s3cret")).TrimEnd('=');
        var ep = Parse($"socks://{b64}@203.0.113.10:1080#v2rayn");
        Assert.Equal("alice", ep.Id);
        Assert.Equal("s3cret", ep.Password);
        var q = Parse("socks5://203.0.113.10:1080?username=bob&password=hunter2#q");
        Assert.Equal("bob", q.Id);
        Assert.Equal("hunter2", q.Password);
    }

    [Theory]
    [InlineData("socks5://user:p%40ss%3Aw%2Frd@203.0.113.10:1080?udp=1#My%20Socks")]
    [InlineData("socks://203.0.113.10:1080#noauth")]
    [InlineData("http://user:pass@proxy.example.com:8080?host=front.example.com&header.X-Custom=abc#H")]
    [InlineData("https://user:pass@proxy.example.com:8443?sni=proxy.example.com&fp=chrome&allowInsecure=1#HS")]
    public void ProxyLinks_RoundTrip(string uri)
    {
        var a = Parse(uri);
        var b = Parse(ProfileParser.FormatEndpoint(a));
        Assert.Equal(a.Protocol, b.Protocol);
        Assert.Equal(a.Scheme, b.Scheme);
        Assert.Equal(a.Host, b.Host);
        Assert.Equal(a.Port, b.Port);
        Assert.Equal(a.Id, b.Id);
        Assert.Equal(a.Password, b.Password);
        Assert.Equal(a.Security, b.Security);
        Assert.Equal(a.Sni, b.Sni);
        Assert.Equal(a.Fingerprint, b.Fingerprint);
        Assert.Equal(a.AllowInsecure, b.AllowInsecure);
        Assert.Equal(a.Udp, b.Udp);
        Assert.Equal(a.HostHeader, b.HostHeader);
        Assert.Equal(a.Headers, b.Headers);
        Assert.Equal(a.Name, b.Name);
    }

    [Fact]
    public void Decoder_EditsEveryField_AndPreservesUnknownQuery()
    {
        var raw = "socks5://user:pass@203.0.113.10:1080?customFlag=keepme&x-provider=acme#Old";
        Assert.True(StructuredDecoder.TryDecode(raw, null, out var d, out var err), err);
        Assert.Equal("socks", d!.ProtocolId);
        Assert.Equal("user", d.Values["username"]);
        Assert.Equal("pass", d.Values["password"]);
        Assert.Equal("keepme", d.Values["preserved:query:customFlag"]);

        var values = new Dictionary<string, string>(d.Values)
        {
            ["host"] = "198.51.100.7",
            ["port"] = "1081",
            ["username"] = "newuser",
            ["password"] = "newpass",
            ["name"] = "New",
        };
        var rebuilt = d.Rebuild(values);
        Assert.True(rebuilt.Ok, rebuilt.Error);
        Assert.Contains("customFlag=keepme", rebuilt.Raw);
        Assert.Contains("x-provider=acme", rebuilt.Raw);
        var ep = Parse(rebuilt.Raw!);
        Assert.Equal("198.51.100.7", ep.Host);
        Assert.Equal(1081, ep.Port);
        Assert.Equal("newuser", ep.Id);
        Assert.Equal("newpass", ep.Password);
        Assert.Equal("New", ep.Name);
    }

    [Fact]
    public void Decoder_HttpsProxy_KeepsTlsAndHeaders()
    {
        var raw = "https://u:p@proxy.example.com:8443?sni=s.example.com&header.X-A=1&unknown=z#HS";
        Assert.True(StructuredDecoder.TryDecode(raw, null, out var d, out var err), err);
        Assert.Equal("http", d!.ProtocolId);
        Assert.Equal("tls", d.Values["security"]);
        Assert.Contains("X-A: 1", d.Values["headers"]);
        var rebuilt = d.Rebuild(new Dictionary<string, string>(d.Values));
        Assert.True(rebuilt.Ok, rebuilt.Error);
        Assert.StartsWith("https://", rebuilt.Raw);
        Assert.Contains("unknown=z", rebuilt.Raw);
        Assert.Contains("header.X-A=1", rebuilt.Raw);
    }

    [Fact]
    public void ManualBuild_SocksAndHttp()
    {
        var socks = ManualProfile.Build("socks", new Dictionary<string, string>
        {
            ["name"] = "Manual Socks", ["host"] = "203.0.113.10", ["port"] = "1080",
            ["scheme"] = "socks5", ["username"] = "u", ["password"] = "p", ["security"] = "none",
        });
        Assert.True(socks.Ok, socks.Error);
        Assert.StartsWith("socks5://u:p@203.0.113.10:1080", socks.Raw);

        var http = ManualProfile.Build("http", new Dictionary<string, string>
        {
            ["name"] = "Manual Https", ["host"] = "proxy.example.com", ["port"] = "8443",
            ["username"] = "u", ["password"] = "p", ["security"] = "tls", ["sni"] = "proxy.example.com",
        });
        Assert.True(http.Ok, http.Error);
        Assert.StartsWith("https://u:p@proxy.example.com:8443", http.Raw);

        var noAuth = ManualProfile.Build("http", new Dictionary<string, string>
        {
            ["host"] = "proxy.example.com", ["port"] = "8080", ["security"] = "none",
        });
        Assert.True(noAuth.Ok, noAuth.Error);
        Assert.StartsWith("http://proxy.example.com:8080", noAuth.Raw);
    }

    private static JsonObject OutboundOf(Profile p)
    {
        var json = XrayConfigBuilder.Build(p, new AppSettings(), apiPort: 19090);
        var root = JsonNode.Parse(json) as JsonObject;
        Assert.NotNull(root);
        var outbound = (root!["outbounds"] as JsonArray)![0] as JsonObject;
        Assert.NotNull(outbound);
        return outbound!;
    }

    [Fact]
    public void XrayOutbound_Socks_IsRealSocksOutboundWithUsers()
    {
        var outbound = OutboundOf(Import("socks5://user:pass@203.0.113.10:1080#S"));
        Assert.Equal("socks", outbound["protocol"]!.GetValue<string>());
        var server = ((outbound["settings"] as JsonObject)!["servers"] as JsonArray)![0] as JsonObject;
        Assert.Equal("203.0.113.10", server!["address"]!.GetValue<string>());
        Assert.Equal(1080, server["port"]!.GetValue<int>());
        var user = (server["users"] as JsonArray)![0] as JsonObject;
        Assert.Equal("user", user!["user"]!.GetValue<string>());
        Assert.Equal("pass", user["pass"]!.GetValue<string>());
        Assert.Null(outbound["streamSettings"]);   // plain SOCKS5: no TLS wrapper
    }

    [Fact]
    public void XrayOutbound_Https_IsHttpOutboundWithTlsStreamAndHeaders()
    {
        var outbound = OutboundOf(Import(
            "https://user:pass@proxy.example.com:8443?sni=proxy.example.com&host=front.example.com&header.X-Custom=abc#HS"));
        Assert.Equal("http", outbound["protocol"]!.GetValue<string>());
        var server = ((outbound["settings"] as JsonObject)!["servers"] as JsonArray)![0] as JsonObject;
        var headers = server!["headers"] as JsonObject;
        Assert.Equal("front.example.com", headers!["Host"]!.GetValue<string>());
        Assert.Equal("abc", headers["X-Custom"]!.GetValue<string>());
        var stream = outbound["streamSettings"] as JsonObject;
        Assert.Equal("tls", stream!["security"]!.GetValue<string>());
        Assert.Equal("proxy.example.com",
            (stream["tlsSettings"] as JsonObject)!["serverName"]!.GetValue<string>());
    }

    [Fact]
    public void XrayOutbound_PlainHttpNoAuth_HasNoUsers()
    {
        var outbound = OutboundOf(Import("http://proxy.example.com:8080#H"));
        Assert.Equal("http", outbound["protocol"]!.GetValue<string>());
        var server = ((outbound["settings"] as JsonObject)!["servers"] as JsonArray)![0] as JsonObject;
        Assert.Null(server!["users"]);
        Assert.Null(outbound["streamSettings"]);
    }

    [Fact]
    public void Share_NormalAndProtected_RoundTrip()
    {
        var p = Import("socks5://user:pass@203.0.113.10:1080#Shared Socks");
        foreach (var protectedShare in new[] { false, true })
        {
            var link = ShareExport.CreateLink(p, protectedShare);
            var r = ProfileParser.ParseText(link);
            Assert.Empty(r.Errors);
            var imported = Assert.Single(r.Profiles);
            Assert.Equal("socks", imported.Protocol);
            Assert.Equal(p.Raw, imported.Raw);
            Assert.Equal(protectedShare, imported.Protected);
        }
    }

    [Fact]
    public void Subscription_Base64WithProxyLines_Imports()
    {
        var body = Convert.ToBase64String(Encoding.UTF8.GetBytes(
            "socks5://u:p@203.0.113.10:1080#A\nhttp://proxy.example.com:8080#B\n"));
        var r = ProfileParser.ParseText(body);
        Assert.Equal(2, r.Profiles.Count);
        Assert.Contains(r.Profiles, p => p.Protocol == "socks");
        Assert.Contains(r.Profiles, p => p.Protocol == "http");
    }

    [Fact]
    public void XrayJson_SocksOutbound_DecodesAndRebuilds()
    {
        var raw = """
            {"remarks":"JSON Socks","outbounds":[{"tag":"proxy","protocol":"socks",
            "settings":{"servers":[{"address":"203.0.113.10","port":1080,
            "users":[{"user":"ju","pass":"jp"}]}]},"mux":{"enabled":true}}]}
            """;
        var p = Import(raw);
        Assert.Equal("xray-json", p.Protocol);
        Assert.Equal("203.0.113.10", p.Server);
        Assert.True(StructuredDecoder.TryDecode(raw, null, out var d, out var err), err);
        Assert.Equal("socks", d!.Values["protocol"]);
        Assert.Equal("ju", d.Values["id"]);
        Assert.Equal("jp", d.Values["password"]);
        var values = new Dictionary<string, string>(d.Values) { ["port"] = "1081" };
        var rebuilt = d.Rebuild(values);
        Assert.True(rebuilt.Ok, rebuilt.Error);
        Assert.Contains("\"port\": 1081", rebuilt.Raw);
        Assert.Contains("\"user\": \"ju\"", rebuilt.Raw);
        Assert.Contains("\"mux\"", rebuilt.Raw);   // unmapped parts preserved
    }

    [Fact]
    public void ManualXrayJson_HttpOutbound()
    {
        var built = ManualProfile.Build("xray-json", new Dictionary<string, string>
        {
            ["name"] = "JSON HTTP", ["protocol"] = "http", ["host"] = "proxy.example.com",
            ["port"] = "8080", ["id"] = "u", ["password"] = "p", ["proxyTls"] = "false",
            ["network"] = "tcp", ["security"] = "tls",
        });
        Assert.True(built.Ok, built.Error);
        Assert.Contains("\"protocol\": \"http\"", built.Raw);
        Assert.Contains("\"user\": \"u\"", built.Raw);
        Assert.DoesNotContain("streamSettings", built.Raw);
    }

    [Fact]
    public void HttpsProxy_CertPin_RoundTrips_AndAllowInsecureIsNeverEmittedToXray()
    {
        var pin = new string('a', 64);
        var uri = $"https://user:pass@proxy.example.com:8443?sni=proxy.example.com&allowInsecure=1&pcs={pin}&vcn=proxy.example.com#HS";
        var ep = Parse(uri);
        Assert.Equal(pin, ep.PinnedPeerCertSha256);
        Assert.Equal("proxy.example.com", ep.VerifyPeerCertByName);
        var again = Parse(ProfileParser.FormatEndpoint(ep));
        Assert.Equal(pin, again.PinnedPeerCertSha256);
        Assert.True(again.AllowInsecure);   // legacy flag preserved in the link…

        var outbound = OutboundOf(Import(uri));
        var tls = (outbound["streamSettings"] as JsonObject)!["tlsSettings"] as JsonObject;
        Assert.Equal(pin, tls!["pinnedPeerCertSha256"]!.GetValue<string>());
        Assert.Equal("proxy.example.com", tls["verifyPeerCertByName"]!.GetValue<string>());
        Assert.Null(tls["allowInsecure"]);  // …but never emitted: Xray refuses the whole config
    }

    [Fact]
    public void Redactor_HidesProxyCredentials_ButKeepsPlainUrls()
    {
        Redactor.Clear();
        var redacted = Redactor.Redact("connect socks5://user:TOPSECRET@203.0.113.10:1080 and http://u:TOPSECRET@proxy.example.com:8080");
        Assert.DoesNotContain("TOPSECRET", redacted);
        Assert.Contains("https://example.com/health", Redactor.Redact("GET https://example.com/health ok"));
    }

    [Fact]
    public void Validator_PasswordWithoutUsername_IsRejected()
    {
        var p = new Profile
        {
            Name = "bad", Engine = EngineKind.Xray, Protocol = "socks",
            Server = "203.0.113.10", Port = 1080,
            Raw = "socks5://203.0.113.10:1080?password=onlypass#bad",
        };
        Assert.NotEmpty(ConfigValidator.Validate(p));
    }
}

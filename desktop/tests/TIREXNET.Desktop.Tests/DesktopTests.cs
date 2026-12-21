using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using TIREXNET.Core;
using TIREXNET.Core.Models;
using TIREXNET.Core.Parsing;
using TIREXNET.Desktop.Engine;
using TIREXNET.Desktop.Platform;
using Xunit;

namespace TIREXNET.Desktop.Tests;

internal static class TestEnv
{
    [ModuleInitializer]
    internal static void Init()
    {
        // Never touch the real user folders from tests.
        Environment.SetEnvironmentVariable("TIREXNET_DATA_DIR", Path.Combine(Path.GetTempPath(), "tirexnet-desktop-tests-" + Environment.ProcessId));
    }
}

public class SecureTests
{
    [Fact]
    public void RoundTrip_Works_And_File_Is_Not_Plaintext()
    {
        var path = Path.Combine(AppPaths.DataDir, "t1.dat");
        Secure.WriteEncrypted(path, "vless://secret-uuid@example.com:443");
        var raw = File.ReadAllText(path, System.Text.Encoding.Latin1);
        Assert.DoesNotContain("secret-uuid", raw);
        Assert.Equal("vless://secret-uuid@example.com:443", Secure.ReadEncrypted(path, out var corrupt));
        Assert.False(corrupt);
    }

    [Fact]
    public void Tampered_File_Is_Reported_Corrupt_And_Moved_Aside()
    {
        var path = Path.Combine(AppPaths.DataDir, "t2.dat");
        Secure.WriteEncrypted(path, "hello");
        var bytes = File.ReadAllBytes(path);
        bytes[^1] ^= 0x55;
        File.WriteAllBytes(path, bytes);
        Assert.Null(Secure.ReadEncrypted(path, out var corrupt));
        Assert.True(corrupt);
        Assert.True(File.Exists(path + ".unreadable"));
    }

    [Fact]
    public void Garbage_Throws_CryptographicException()
    {
        Assert.Throws<CryptographicException>(() => Secure.Unprotect(new byte[] { 1, 2, 3 }));
    }

    [Fact]
    public void Key_File_Is_Owner_Only_On_Unix()
    {
        Secure.Protect(new byte[] { 1 });
        if (OperatingSystem.IsWindows()) return;
        var mode = File.GetUnixFileMode(Path.Combine(AppPaths.DataDir, "master.key"));
        Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, mode);
    }
}

public class PathTests
{
    [Fact]
    public void Xray_Executable_Has_No_Windows_Suffix()
    {
        Assert.False(AppPaths.XrayExe.EndsWith(".exe", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void Data_Dir_Honours_Override()
    {
        Assert.Contains("tirexnet-desktop-tests-", AppPaths.DataDir);
    }
}

public class SystemProxyParsingTests
{
    [Fact]
    public void ParseServices_Skips_Notice_And_Disabled_Services()
    {
        const string output = "An asterisk (*) denotes that a network service is disabled.\nWi-Fi\n*Thunderbolt Bridge\nEthernet Adapter (en4)\n";
        Assert.Equal(new[] { "Wi-Fi", "Ethernet Adapter (en4)" }, DesktopSystemProxy.ParseServices(output));
    }

    [Fact]
    public void ParseGetProxy_Reads_State_Server_Port()
    {
        Assert.Equal("1|10.0.0.5|8080", DesktopSystemProxy.ParseGetProxy("Enabled: Yes\nServer: 10.0.0.5\nPort: 8080\nAuthenticated Proxy Enabled: 0\n"));
        Assert.Equal("0||0", DesktopSystemProxy.ParseGetProxy("Enabled: No\nServer: \nPort: 0\n"));
    }
}

public class XrayRunnerTests
{
    [Fact]
    public void ParseStats_Sums_Outbounds_And_Skips_Internal()
    {
        const string json = "{\"stat\":[{\"name\":\"outbound>>>proxy>>>traffic>>>uplink\",\"value\":\"100\"},{\"name\":\"outbound>>>proxy>>>traffic>>>downlink\",\"value\":2000},{\"name\":\"outbound>>>api>>>traffic>>>uplink\",\"value\":999}]}";
        Assert.Equal((100L, 2000L), XrayRunner.ParseStats(json));
    }

    [Fact]
    public void ParseStats_Tolerates_Garbage()
    {
        Assert.Equal((0L, 0L), XrayRunner.ParseStats("not json"));
    }

    [Fact]
    public void WireGuard_Profiles_Are_Reported_As_Unsupported_Here()
    {
        var p = new Profile { Engine = EngineKind.WireGuard, Protocol = "wireguard" };
        Assert.NotNull(XrayRunner.UnsupportedReason(p));
    }

    [Fact]
    public void Plain_Xray_Profiles_Are_Supported()
    {
        var p = new Profile { Engine = EngineKind.Xray, Protocol = "vless" };
        Assert.Null(XrayRunner.UnsupportedReason(p));
    }
}

public class LinkedCoreTests
{
    [Fact]
    public void Linked_Parser_Reads_A_Vless_Link()
    {
        var r = ProfileParser.ParseText("vless://11111111-2222-3333-4444-555555555555@example.com:443?security=tls&sni=example.com&type=tcp#Test");
        Assert.Single(r.Profiles);
        Assert.Equal("example.com", r.Profiles[0].Server);
        Assert.Equal(443, r.Profiles[0].Port);
    }

    [Fact]
    public void Linked_Config_Builder_Produces_Json_With_The_Local_Ports()
    {
        var p = ProfileParser.ParseText("vless://11111111-2222-3333-4444-555555555555@example.com:443?security=tls&sni=example.com&type=tcp#Test").Profiles[0];
        var json = TIREXNET.Core.Engines.XrayConfigBuilder.Build(p, new AppSettings(), 12345);
        Assert.Contains("10880", json);
        Assert.Contains("example.com", json);
    }

    [Fact]
    public void Production_Api_Endpoint_Is_Unchanged()
    {
        Assert.Equal("https://netherrap.extraservices.ir:8444", TIREXNET.Core.Services.ApiClient.DefaultBaseUrl);
    }
}

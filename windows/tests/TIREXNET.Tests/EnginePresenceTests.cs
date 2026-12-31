using System.Runtime.InteropServices;
using System.Text;
using TIREXNET.Core;
using TIREXNET.Core.Engines;
using TIREXNET.Core.Models;
using TIREXNET.Core.Parsing;
using Xunit;

namespace TIREXNET.Tests;

/// <summary>
/// Engine-presence fix: soar/cotten/master whitedns.profile samples must map to
/// a real bundled engine (not "engine missing"), and a missing runtime must be
/// restorable from the official portable package. Keys are synthetic.
/// </summary>
public class EnginePresenceTests
{
    private static string B64Url(string text) =>
        Convert.ToBase64String(Encoding.UTF8.GetBytes(text)).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private static readonly string FakeKey =
        Convert.ToBase64String(Enumerable.Range(1, 32).Select(i => (byte)i).ToArray());

    private static string WhiteDns(string scheme) =>
        scheme + "://" + B64Url(
            "{\"profile\":{\"name\":\"Sample\",\"server\":{\"domain\":\"t.example.com\",\"public_key\":\"" +
            FakeKey + "\"},\"settings\":{\"mtu\":1280,\"workers\":4,\"listen_port\":18000}," +
            "\"resolvers\":[{\"address\":\"1.1.1.1\",\"port\":53},\"8.8.8.8\"]," +
            "\"encryption\":{\"method\":1,\"key\":\"synthetic-shared-key\"}}," +
            "\"schema\":\"whitedns.profile\",\"version\":1}") + "#Sample";

    [Theory]
    [InlineData("soar", EngineKind.SlipNet, "tirex-soar.exe")]
    [InlineData("cottendns", EngineKind.CottenDns, "cottendns-client.exe")]
    [InlineData("masterdns", EngineKind.MasterDns, "masterdnsvpn-client.exe")]
    public void WhiteDnsSample_ConnectPath_HasRealEngine(string scheme, EngineKind kind, string exe)
    {
        var parsed = ProfileParser.ParseText(WhiteDns(scheme));
        var profile = Assert.Single(parsed.Profiles);
        Assert.Equal(kind, profile.Engine);
        Assert.Empty(ConfigValidator.Validate(profile));
        Assert.IsAssignableFrom<IEngine>(EngineCatalog.Create(profile.Engine));
        Assert.True(EngineBootstrap.CanRestore(profile.Engine));

        if (scheme == "soar")
        {
            // soar:// converts to the SlipNet soar record tirex-soar.exe runs.
            Assert.NotNull(SlipNetProfile.TryGetSoar(profile.Raw));
            Assert.EndsWith(exe, AppPaths.SoarExe);
        }
        else
        {
            Assert.True(DnsTunnelProfile.TryDecode(profile.Raw, out var data, out var err), err);
            Assert.EndsWith(exe, data!.Executable);
            Assert.Contains("t.example.com", data.Config);
        }
    }

    [Theory]
    [InlineData(Architecture.X64, "x64")]
    [InlineData(Architecture.X86, "x86")]
    [InlineData(Architecture.Arm64, "arm64")]
    public void Bootstrap_ArchAndUrl(Architecture arch, string token)
    {
        Assert.Equal(token, EngineBootstrap.ArchToken(arch));
        Assert.Equal(
            $"https://github.com/humaninindia99-bot/TIREXNET/releases/download/windows-latest/TIREXNET-Windows-{token}-Portable.zip",
            EngineBootstrap.PortableUrl(token));
    }

    [Theory]
    [InlineData("TIREXNET/engines/slipnet/tirex-soar.exe", true, "slipnet/tirex-soar.exe")]
    [InlineData("engines/masterdns/masterdnsvpn-client.exe", true, "masterdns/masterdnsvpn-client.exe")]
    [InlineData("TIREXNET/TIREXNET.exe", false, "")]
    [InlineData("TIREXNET/engines/../evil.exe", false, "")]
    [InlineData("TIREXNET/engines/", false, "")]
    public void Bootstrap_OnlyEngineEntries(string entry, bool ok, string rel)
    {
        Assert.Equal(ok, EngineBootstrap.IsEngineEntry(entry, out var got));
        if (ok) Assert.Equal(rel, got);
    }
}

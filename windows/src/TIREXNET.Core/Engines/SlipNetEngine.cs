using System.Net;
using System.Net.NetworkInformation;
using TIREXNET.Core.Models;
using TIREXNET.Core.Parsing;

namespace TIREXNET.Core.Engines;

/// <summary>
/// SlipNet through its upstream Go command-line client (built for Windows from a pinned commit): the client provides a local
/// SOCKS5 proxy for the DNSTT / NoizDNS / VayDNS / SSH / SOCKS5 / VLESS / DoH tunnels. VPN mode puts tun2socks + Wintun on top.
/// </summary>
public sealed class SlipNetEngine : IEngine
{
    private ManagedProcess? _proc;
    private ManagedProcess? _sshHop;
    private VpnTunnel? _tunnel;
    private bool _stopping;
    private bool _vpn;

    public string Name => "SlipNet";
    public event Action<string>? Failed;

    public static bool IsRuntimeAvailable => File.Exists(AppPaths.SlipNetExe);

    /// <summary>The upstream client prints this when the tunnel is established and the local proxy accepts connections.</summary>
    internal const string ReadyMarker = "Connected! SOCKS5 proxy listening";

    // Always bind the upstream CLI proxy to localhost only. No separate GUI / desktop app is launched.
    // The process runs hidden under TIREXNET (CreateNoWindow); the app UI is the only front-end.
    internal static string[] BuildArgs(string link, int port) => new[] { "--host", "127.0.0.1", "--port", port.ToString(System.Globalization.CultureInfo.InvariantCulture), link };

    internal static string[] BuildSoarArgs(SlipNetProfile.SoarData d, int port, string? upstreamSocks = null)
    {
        var a = new List<string>
        {
            "-zone", d.Zone,
            "-key", d.PublicKey,
            "-listen", "127.0.0.1:" + port.ToString(System.Globalization.CultureInfo.InvariantCulture),
            "-tcp", d.TcpMode,
        };
        if (d.Resolvers.Length > 0) { a.Add("-resolvers"); a.Add(d.Resolvers); }
        if (d.Discovery)
        {
            a.Add("-discovery=true");
            if (d.Country.Length > 0) { a.Add("-country"); a.Add(d.Country); }
            if (d.Candidates.Length > 0) { a.Add("-candidates"); a.Add(d.Candidates); }
        }
        if (!string.IsNullOrEmpty(upstreamSocks))
        {
            a.Add("-upstream-socks");
            a.Add(upstreamSocks);
        }
        return a.ToArray();
    }

    internal static string[] BuildSlipstreamArgs(string domain, IReadOnlyList<string> resolvers, int port)
    {
        var a = new List<string> { "--tcp-listen-host", "127.0.0.1", "--tcp-listen-port", port.ToString(System.Globalization.CultureInfo.InvariantCulture), "--domain", domain };
        foreach (var r in resolvers) { a.Add("--resolver"); a.Add(r); }
        return a.ToArray();
    }

    /// <summary>Build a temporary plain SSH slipnet link so slipnet.exe can open the SSH hop as SOCKS5.</summary>
    internal static string BuildSshHopLink(SlipNetProfile.SshHop hop, string name = "ssh-hop")
    {
        // Minimal v18-style record: type=ssh, name, domain/host, empty resolvers, user/pass/host/port in known slots.
        var f = new string[65];
        for (var i = 0; i < f.Length; i++) f[i] = "";
        f[0] = "18";
        f[1] = "ssh";
        f[2] = name;
        f[3] = hop.Host;
        f[13] = hop.User;
        f[16] = hop.Password;
        f[19] = hop.Host;
        f[20] = hop.Port.ToString(System.Globalization.CultureInfo.InvariantCulture);
        if (!string.IsNullOrEmpty(hop.PrivateKey)) f[62] = hop.PrivateKey;
        var joined = string.Join("|", f);
        return "slipnet://" + Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(joined)).TrimEnd('=');
    }


    internal static string[] ExtraArgs(AppSettings s)
    {
        var a = new List<string>();
        if (s.SlipResolverMode is "fast" or "reliable") { a.Add("--resolver-mode"); a.Add(s.SlipResolverMode); }
        return a.ToArray();
    }

    public async Task StartAsync(Profile profile, AppSettings settings, CancellationToken ct)
    {
        _stopping = false;
        var problems = ConfigValidator.Validate(profile);
        if (problems.Count > 0) throw new EngineException(problems[0]);
        var settingProblems = ConfigValidator.ValidateSettings(settings);
        if (settingProblems.Count > 0) throw new EngineException("Settings are not valid: " + settingProblems[0]);
        if (!IsRuntimeAvailable) throw new EngineException("The SlipNet runtime is missing from this installation. Reinstall TIREXNET.");
        if (SlipNetProfile.TryParse(profile.Raw, out var snEarly, out _) && snEarly != null && SlipNetProfile.IsSlipstream(snEarly.TunnelType))
        {
            if (!File.Exists(AppPaths.SlipstreamExe))
                throw new EngineException("Slipstream runtime (slipstream-client.exe) is missing from this installation. Reinstall TIREXNET / wait for engine fetch.");
        }
        var slipstream = SlipNetProfile.TryGetSlipstream(profile.Raw);
        if (slipstream != null && (slipstream.Value.Domain.Length == 0 || slipstream.Value.Resolvers.Count == 0))
            throw new EngineException("A Slipstream profile needs a domain and at least one resolver.");
        var soar = SlipNetProfile.TryGetSoar(profile.Raw);
        if (soar != null && !File.Exists(AppPaths.SoarExe)) throw new EngineException("The Soar runtime is missing from this installation. Reinstall TIREXNET.");
        if (soar != null && soar.Discovery && settings.Mode == ConnectionMode.Vpn) throw new EngineException("Soar resolver discovery needs Proxy mode on Windows (discovered resolvers cannot be kept outside the VPN).");
        if (soar != null && soar.Resolvers.Length == 0 && !soar.Discovery) throw new EngineException("Add a resolver or enable resolver discovery in this Soar profile.");
        string? upstreamSocks = null;
        if (SlipNetProfile.TryParse(profile.Raw, out var snProf, out _) && snProf != null && SlipNetProfile.IsSoarSsh(snProf.TunnelType))
        {
            var hop = SlipNetProfile.TryGetSshHop(snProf)
                ?? throw new EngineException("Soar+SSH profile is missing SSH host/user fields.");
            var hopPort = await StartSshHopAsync(hop, ct).ConfigureAwait(false);
            upstreamSocks = "127.0.0.1:" + hopPort.ToString(System.Globalization.CultureInfo.InvariantCulture);
            Log.Info("Soar+SSH: SSH hop SOCKS on " + upstreamSocks);
        }

        _vpn = settings.Mode == ConnectionMode.Vpn;
        if (_vpn)
        {
            if (!XrayEngine.IsVpnRuntimeAvailable && !(File.Exists(AppPaths.Tun2SocksExe) && File.Exists(AppPaths.WintunDll)))
                throw new EngineException("VPN mode needs tun2socks and Wintun, which are missing from this installation.");
            if (!Elevation.IsAdministrator()) throw new ElevationRequiredException("VPN mode needs administrator rights to create the network adapter and routes.");
        }
        if (!NetUtil.IsPortFree(settings.SocksPort)) throw new EngineException($"Port {settings.SocksPort} is already in use. Pick another SOCKS5 port in Settings.");
        foreach (var s in SlipNetProfile.Secrets(profile.Raw)) Redactor.AddSecret(s);

        List<IPAddress> serverIps = new();
        if (_vpn) serverIps = await ResolveAsync(SlipNetProfile.ServerHosts(profile.Raw), ct).ConfigureAwait(false);

        Log.Info($"Starting SlipNet ({(_vpn ? "VPN" : "proxy")} mode).");
        var ready = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var proc = slipstream != null
            ? ManagedProcess.Start("Slipstream", AppPaths.SlipstreamExe, BuildSlipstreamArgs(slipstream.Value.Domain, slipstream.Value.Resolvers, settings.SocksPort), AppPaths.SlipNetDir)
            : soar != null
            ? ManagedProcess.Start("Soar", AppPaths.SoarExe, BuildSoarArgs(soar, settings.SocksPort, upstreamSocks), AppPaths.SlipNetDir)
            : ManagedProcess.Start("SlipNet", AppPaths.SlipNetExe, ExtraArgs(settings).Concat(BuildArgs(profile.Raw.Trim(), settings.SocksPort)).ToArray(), AppPaths.SlipNetDir);
        _proc = proc;
        if (slipstream != null)
        {
            var listenPort = settings.SocksPort;
            _ = Task.Run(async () =>
            {
                if (await NetUtil.WaitForPortAsync(listenPort, TimeSpan.FromSeconds(30), () => proc.IsRunning, ct).ConfigureAwait(false)) ready.TrySetResult(true);
            }, CancellationToken.None);
        }
        proc.OutputLine += l =>
        {
            Log.Info("[slipnet] " + l);
            if (l.Contains(ReadyMarker, StringComparison.Ordinal)) ready.TrySetResult(true);
        };
        proc.UnexpectedExit += code =>
        {
            var msg = $"SlipNet stopped unexpectedly (exit code {code}). {proc.LastLines()}";
            if (!ready.TrySetException(new EngineException(msg))) RaiseFailed(msg);
        };
        try
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(Math.Clamp(settings.SlipTimeoutSec, 10, 180)));
            using var r1 = ct.Register(() => ready.TrySetCanceled());
            using var r2 = timeout.Token.Register(() => ready.TrySetException(new EngineException($"SlipNet did not establish its tunnel within {Math.Clamp(settings.SlipTimeoutSec, 10, 180)} seconds. " + proc.LastLines())));
            await ready.Task.ConfigureAwait(false);
            Log.Info($"SlipNet is listening on 127.0.0.1:{settings.SocksPort} (SOCKS5).");
            if (_vpn)
            {
                _tunnel = new VpnTunnel();
                _tunnel.Failed += RaiseFailed;
                await _tunnel.StartAsync(serverIps, settings, ct).ConfigureAwait(false);
            }
        }
        catch
        {
            await StopAsync().ConfigureAwait(false);
            throw;
        }
    }

    private static async Task<List<IPAddress>> ResolveAsync(List<string> hosts, CancellationToken ct)
    {
        var ips = new List<IPAddress>();
        foreach (var host in hosts)
        {
            if (NetUtil.TryParseIp(host, out var ip))
            {
                if (ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork) ips.Add(ip);
                continue;
            }
            try
            {
                var addrs = await NetUtil.ResolveIpv4AddressesAsync(host, ct).ConfigureAwait(false);
                ips.AddRange(addrs.Where(a => a.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork));
            }
            catch (System.Net.Sockets.SocketException ex)
            {
                throw new EngineException($"Could not resolve an IPv4 address for \"{host}\" ({ex.Message.TrimEnd('.')}). Use Proxy mode or check your connection.");
            }
        }
        if (ips.Count == 0) throw new EngineException("VPN mode needs at least one IPv4 server or resolver address in the SlipNet profile. Use Proxy mode instead.");
        return ips.Distinct().ToList();
    }


    private async Task<int> StartSshHopAsync(SlipNetProfile.SshHop hop, CancellationToken ct)
    {
        var hopPort = NetUtil.FindFreePort();
        var link = BuildSshHopLink(hop);
        var args = BuildArgs(link, hopPort).Concat(Array.Empty<string>()).ToArray();
        var proc = ManagedProcess.Start("SlipNet-SSH-Hop", AppPaths.SlipNetExe, args, AppPaths.SlipNetDir);
        proc.OutputLine += l => Log.Info("[ssh-hop] " + l);
        proc.UnexpectedExit += code => RaiseFailed($"SSH hop stopped unexpectedly (exit code {code}). {proc.LastLines()}");
        _sshHop = proc;
        var ready = await NetUtil.WaitForPortAsync(hopPort, TimeSpan.FromSeconds(20), () => proc.IsRunning, ct).ConfigureAwait(false);
        if (!ready)
        {
            await proc.StopAsync().ConfigureAwait(false);
            proc.Dispose();
            _sshHop = null;
            throw new EngineException("SSH hop did not open a local SOCKS port in time. " + proc.LastLines());
        }
        return hopPort;
    }

    private void RaiseFailed(string message)
    {
        if (_stopping) return;
        Failed?.Invoke(message);
    }

    public async Task StopAsync()
    {
        _stopping = true;
        try
        {
            if (_tunnel != null)
            {
                await _tunnel.StopAsync().ConfigureAwait(false);
                _tunnel = null;
            }
        }
        finally
        {
            if (_sshHop != null)
            {
                await _sshHop.StopAsync().ConfigureAwait(false);
                _sshHop.Dispose();
                _sshHop = null;
            }
            if (_proc != null)
            {
                await _proc.StopAsync().ConfigureAwait(false);
                _proc.Dispose();
                _proc = null;
            }
        }
    }

    /// <summary>The SlipNet client has no statistics interface: totals come from the Wintun adapter in VPN mode, and are unavailable in proxy mode.</summary>
    public Task<(long Upload, long Download)> QueryTotalsAsync()
    {
        if (!_vpn) return Task.FromResult((0L, 0L));
        try
        {
            var nic = NetworkInterface.GetAllNetworkInterfaces().FirstOrDefault(n => n.Name == VpnTunnel.AdapterName);
            if (nic == null) return Task.FromResult((0L, 0L));
            var s = nic.GetIPv4Statistics();
            return Task.FromResult((s.BytesSent, s.BytesReceived));
        }
        catch (NetworkInformationException)
        {
            return Task.FromResult((0L, 0L));
        }
    }
}

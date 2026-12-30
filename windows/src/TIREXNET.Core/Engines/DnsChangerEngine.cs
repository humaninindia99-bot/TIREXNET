using System.Diagnostics;
using System.Net.NetworkInformation;
using TIREXNET.Core.Models;
using TIREXNET.Core.Parsing;

namespace TIREXNET.Core.Engines;

/// <summary>
/// DNS Changer on Windows: points every up, non-loopback adapter's DNS at the profile's
/// resolvers (netsh), remembering each adapter's previous static list so Stop restores it
/// exactly (or back to DHCP when there was no static list). Needs administrator rights,
/// like the other full-device modes. No tunnel is created; only name resolution changes.
/// </summary>
public sealed class DnsChangerEngine : IEngine
{
    private sealed record AdapterState(string Name, List<string> PreviousV4, List<string> PreviousV6, bool DhcpV4, bool DhcpV6);

    private readonly List<AdapterState> _changed = new();
    private bool _active;

    public string Name => "DNS Changer";
    public event Action<string>? Failed;

    /// <summary>Built in (netsh ships with Windows): always available.</summary>
    public static bool IsRuntimeAvailable => OperatingSystem.IsWindows();

    /// <summary>The netsh argument lists that apply a profile to one adapter (pure, unit-tested).</summary>
    public static List<string[]> ApplyCommands(string adapter, DnsChangerData data)
    {
        var cmds = new List<string[]>();
        var v4 = new[] { data.Ipv4Primary, data.Ipv4Secondary }.Where(x => x.Length > 0).ToList();
        var v6 = new[] { data.Ipv6Primary, data.Ipv6Secondary }.Where(x => x.Length > 0).ToList();
        if (v4.Count > 0)
        {
            cmds.Add(new[] { "interface", "ipv4", "set", "dnsservers", $"name={adapter}", "static", v4[0], "primary", "validate=no" });
            if (v4.Count > 1)
                cmds.Add(new[] { "interface", "ipv4", "add", "dnsservers", $"name={adapter}", v4[1], "index=2", "validate=no" });
        }
        if (v6.Count > 0)
        {
            cmds.Add(new[] { "interface", "ipv6", "set", "dnsservers", $"name={adapter}", "static", v6[0], "primary", "validate=no" });
            if (v6.Count > 1)
                cmds.Add(new[] { "interface", "ipv6", "add", "dnsservers", $"name={adapter}", v6[1], "index=2", "validate=no" });
        }
        return cmds;
    }

    /// <summary>The netsh argument lists that restore one adapter (pure, unit-tested).</summary>
    public static List<string[]> RestoreCommands(string adapter, IReadOnlyList<string> previousV4, bool dhcpV4,
        IReadOnlyList<string> previousV6, bool dhcpV6)
    {
        var cmds = new List<string[]>();
        void Restore(string family, IReadOnlyList<string> previous, bool dhcp)
        {
            if (dhcp || previous.Count == 0)
            {
                cmds.Add(new[] { "interface", family, "set", "dnsservers", $"name={adapter}", "dhcp" });
                return;
            }
            cmds.Add(new[] { "interface", family, "set", "dnsservers", $"name={adapter}", "static", previous[0], "primary", "validate=no" });
            for (var i = 1; i < previous.Count; i++)
                cmds.Add(new[] { "interface", family, "add", "dnsservers", $"name={adapter}", previous[i], $"index={i + 1}", "validate=no" });
        }
        Restore("ipv4", previousV4, dhcpV4);
        Restore("ipv6", previousV6, dhcpV6);
        return cmds;
    }

    public async Task StartAsync(Profile profile, AppSettings settings, CancellationToken ct)
    {
        if (!DnsChangerProfile.TryDecode(profile.Raw, out var data, out var error) || data == null)
            throw new EngineException(error);
        await StopAsync().ConfigureAwait(false);
        var adapters = NetworkInterface.GetAllNetworkInterfaces()
            .Where(n => n.OperationalStatus == OperationalStatus.Up &&
                        n.NetworkInterfaceType != NetworkInterfaceType.Loopback)
            .ToList();
        if (adapters.Count == 0)
            throw new EngineException("No active network adapter was found, so DNS cannot be changed.");
        try
        {
            foreach (var adapter in adapters)
            {
                ct.ThrowIfCancellationRequested();
                var props = adapter.GetIPProperties();
                var previous = props.DnsAddresses.Select(a => a.ToString()).ToList();
                var state = new AdapterState(
                    adapter.Name,
                    previous.Where(DnsChangerProfile.IsValidIpv4).ToList(),
                    previous.Where(DnsChangerProfile.IsValidIpv6).ToList(),
                    props.GetIPv4Properties()?.IsDhcpEnabled ?? true,
                    // IPv6 has no DHCP flag in the managed API; a static list is restored
                    // verbatim, an empty one goes back to automatic.
                    previous.All(a => !DnsChangerProfile.IsValidIpv6(a)));
                foreach (var cmd in ApplyCommands(adapter.Name, data))
                    await RunNetshAsync(cmd, ct).ConfigureAwait(false);
                _changed.Add(state);
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            await StopAsync().ConfigureAwait(false);
            throw new EngineException(
                "DNS Changer could not change the adapter DNS (administrator rights are required). " + ex.Message, ex);
        }
        _active = true;
        Log.Info($"DNS Changer applied to {_changed.Count} adapter(s): {string.Join(", ", data.Addresses)}.");
    }

    public async Task StopAsync()
    {
        if (_changed.Count == 0) { _active = false; return; }
        var states = _changed.ToList();
        _changed.Clear();
        _active = false;
        foreach (var state in states)
        {
            foreach (var cmd in RestoreCommands(state.Name, state.PreviousV4, state.DhcpV4, state.PreviousV6, state.DhcpV6))
            {
                try { await RunNetshAsync(cmd, CancellationToken.None).ConfigureAwait(false); }
                catch (Exception ex) { Log.Warn($"DNS Changer restore on {state.Name}: {ex.Message}"); }
            }
        }
        Log.Info("DNS Changer restored the previous adapter DNS settings.");
    }

    public Task<(long Upload, long Download)> QueryTotalsAsync()
    {
        // No tunnel, so no traffic counters; report a drop if every adapter vanished.
        if (_active && !NetworkInterface.GetAllNetworkInterfaces()
                .Any(n => n.OperationalStatus == OperationalStatus.Up &&
                          n.NetworkInterfaceType != NetworkInterfaceType.Loopback))
        {
            _active = false;
            Failed?.Invoke("DNS Changer stopped: the network adapter went away.");
        }
        return Task.FromResult((0L, 0L));
    }

    private static async Task RunNetshAsync(string[] args, CancellationToken ct)
    {
        var psi = new ProcessStartInfo("netsh.exe")
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
        };
        foreach (var a in args) psi.ArgumentList.Add(a);
        using var proc = Process.Start(psi) ?? throw new EngineException("netsh could not be started.");
        var stdout = proc.StandardOutput.ReadToEndAsync(ct);
        var stderr = proc.StandardError.ReadToEndAsync(ct);
        await proc.WaitForExitAsync(ct).ConfigureAwait(false);
        var output = (await stdout.ConfigureAwait(false) + await stderr.ConfigureAwait(false)).Trim();
        if (proc.ExitCode != 0)
            throw new EngineException(output.Length > 0 ? output : $"netsh exited with code {proc.ExitCode}.");
    }
}
